//! Android Dalvik Executable (`.dex`) parser with MUTF-8/ULEB128 decoding,
//! framework filtering, JNI native method extraction, and `code_item` instruction lookup.

const DEX_HEADER_SIZE: usize = 112;
const DEX_NO_INDEX: u32 = 0xFFFF_FFFF;
const ACC_NATIVE: u32 = 0x0100;

const MAX_DEX_TABLE_ENTRIES: usize = 200_000;
const MAX_DEX_CLASSES: usize = 32_768;
const MAX_DEX_CLASS_ITEMS: usize = 65_536;
const MAX_DEX_CODE_INSNS: usize = 65_536;
const MAX_SINGLE_STRING_BYTES: usize = 64 * 1024;
const MAX_TOTAL_STRING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DexMethodRef {
    pub class_name: String,
    pub name: String,
    pub proto: String,
    pub access_flags: u32,
    pub is_native: bool,
    pub code_off: u32,
}

#[derive(Debug, Clone)]
pub struct DexClassSummary {
    pub name: String,
    pub super_name: Option<String>,
    pub methods: Vec<DexMethodRef>,
    pub is_framework: bool,
}

#[derive(Debug, Clone)]
pub struct DexRichInfo {
    pub version: String,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub fields: Vec<String>,
    pub methods: Vec<String>,
    pub classes: Vec<DexClassSummary>,
    pub native_methods: Vec<DexMethodRef>,
    pub warnings: Vec<String>,
}

#[inline]
fn u16_le(d: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let b: [u8; 2] = d.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

#[inline]
fn u32_le(d: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let b: [u8; 4] = d.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

/// Returns true if `data` starts with a valid DEX magic (`dex\n035\0` .. `dex\n041\0`) and >= 112-byte header.
pub fn is_dex_magic(data: &[u8]) -> bool {
    data.len() >= DEX_HEADER_SIZE
        && &data[0..4] == b"dex\n"
        && data[4..7].iter().all(|b| b.is_ascii_digit())
        && data[7] == 0
}

fn descriptor_to_dotted(desc: &str) -> String {
    let mut dims = 0usize;
    for b in desc.bytes() {
        if b == b'[' {
            dims += 1;
        } else {
            break;
        }
    }
    let rest = &desc[dims..];
    let base = match rest {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        _ if rest.starts_with('L') && rest.ends_with(';') && rest.len() >= 2 => {
            rest[1..rest.len() - 1].replace('/', ".")
        }
        _ => rest.replace('/', "."),
    };
    if dims == 0 {
        base
    } else {
        let mut out = base;
        for _ in 0..dims {
            out.push_str("[]");
        }
        out
    }
}

const FRAMEWORK_PREFIXES: &[&str] = &[
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "java.",
    "javax.",
    "dalvik.",
    "com.google.",
    "com.android.",
    "org.jetbrains.",
    "okio.",
    "okhttp3.",
    "retrofit2.",
    "io.reactivex.",
    "com.squareup.",
    "org.apache.",
    "com.facebook.",
    "com.tencent.mm.",
];

/// Returns true if the given DEX descriptor (`Landroidx/core/Foo;`) or dotted class name (`androidx.core.Foo`)
/// belongs to a known Android/JVM/third-party library prefix.
pub fn is_framework_class(descriptor_or_dotted: &str) -> bool {
    let dotted = descriptor_to_dotted(descriptor_or_dotted);
    let clean = dotted.trim_end_matches("[]");
    FRAMEWORK_PREFIXES
        .iter()
        .any(|prefix| clean.starts_with(prefix))
}

fn is_framework_with_hint(dotted: &str, app_package_hint: Option<&str>) -> bool {
    let clean_dotted = dotted.trim_end_matches("[]");
    if let Some(hint) = app_package_hint {
        let clean_hint = hint.trim().trim_end_matches('.');
        if !clean_hint.is_empty()
            && (clean_dotted == clean_hint
                || clean_dotted
                    .strip_prefix(clean_hint)
                    .is_some_and(|rest| rest.starts_with('.')))
        {
            return false;
        }
    }
    FRAMEWORK_PREFIXES
        .iter()
        .any(|prefix| clean_dotted.starts_with(prefix))
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    for shift in 0..5 {
        let b = *data.get(*pos)?;
        *pos = pos.checked_add(1)?;
        let low = u32::from(b & 0x7f);
        if shift == 4 && low > 0x0f {
            return None;
        }
        result |= low << (shift * 7);
        if (b & 0x80) == 0 {
            return Some(result);
        }
    }
    None
}

fn decode_mutf8(bytes: &[u8]) -> String {
    if bytes.iter().all(|&b| b < 0x80) {
        return String::from_utf8_lossy(bytes).into_owned();
    }

    let mut units = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let a = bytes[i];
        if a < 0x80 {
            units.push(u16::from(a));
            i += 1;
        } else if (a & 0xe0) == 0xc0 && i + 1 < bytes.len() {
            let b = bytes[i + 1];
            if (b & 0xc0) == 0x80 {
                let ch = ((u16::from(a & 0x1f)) << 6) | u16::from(b & 0x3f);
                units.push(ch);
                i += 2;
            } else {
                units.push(0xfffd);
                i += 1;
            }
        } else if (a & 0xf0) == 0xe0 && i + 2 < bytes.len() {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            if (b & 0xc0) == 0x80 && (c & 0xc0) == 0x80 {
                let ch = ((u16::from(a & 0x0f)) << 12)
                    | ((u16::from(b & 0x3f)) << 6)
                    | u16::from(c & 0x3f);
                units.push(ch);
                i += 3;
            } else {
                units.push(0xfffd);
                i += 1;
            }
        } else if (a & 0xf8) == 0xf0 && i + 3 < bytes.len() {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let d = bytes[i + 3];
            if (b & 0xc0) == 0x80 && (c & 0xc0) == 0x80 && (d & 0xc0) == 0x80 {
                let cp = ((u32::from(a & 0x07)) << 18)
                    | ((u32::from(b & 0x3f)) << 12)
                    | ((u32::from(c & 0x3f)) << 6)
                    | u32::from(d & 0x3f);
                if (0x10000..=0x10_FFFF).contains(&cp) {
                    let adj = cp - 0x10000;
                    units.push((0xD800 + (adj >> 10)) as u16);
                    units.push((0xDC00 + (adj & 0x3FF)) as u16);
                    i += 4;
                    continue;
                }
            }
            units.push(0xfffd);
            i += 1;
        } else {
            units.push(0xfffd);
            i += 1;
        }
    }
    String::from_utf16_lossy(&units)
}

fn capped_table_count(raw: u32, cap: usize, label: &str, warnings: &mut Vec<String>) -> usize {
    let count = raw as usize;
    if count > cap {
        warnings.push(format!(
            "DEX {} count ({}) exceeds safety cap ({}); truncating",
            label, count, cap
        ));
        cap
    } else {
        count
    }
}

/// Parses a DEX binary buffer into structured tables, class summaries, and JNI native method references.
pub fn parse_dex_rich(data: &[u8], app_package_hint: Option<&str>) -> Option<DexRichInfo> {
    if !is_dex_magic(data) {
        return None;
    }
    let endian_tag = u32_le(data, 0x28)?;
    if endian_tag == 0x7856_3412 {
        return None;
    }

    let version = String::from_utf8_lossy(&data[4..7]).into_owned();
    let mut warnings = Vec::new();
    if endian_tag != 0x1234_5678 {
        warnings.push(format!("Non-standard DEX endian_tag 0x{:08x}", endian_tag));
    }

    let string_ids_size = capped_table_count(
        u32_le(data, 0x38).unwrap_or(0),
        MAX_DEX_TABLE_ENTRIES,
        "string_ids",
        &mut warnings,
    );
    let string_ids_off = u32_le(data, 0x3c).unwrap_or(0) as usize;

    let type_ids_size = capped_table_count(
        u32_le(data, 0x40).unwrap_or(0),
        MAX_DEX_TABLE_ENTRIES,
        "type_ids",
        &mut warnings,
    );
    let type_ids_off = u32_le(data, 0x44).unwrap_or(0) as usize;

    let proto_ids_size = capped_table_count(
        u32_le(data, 0x48).unwrap_or(0),
        MAX_DEX_TABLE_ENTRIES,
        "proto_ids",
        &mut warnings,
    );
    let proto_ids_off = u32_le(data, 0x4c).unwrap_or(0) as usize;

    let field_ids_size = capped_table_count(
        u32_le(data, 0x50).unwrap_or(0),
        MAX_DEX_TABLE_ENTRIES,
        "field_ids",
        &mut warnings,
    );
    let field_ids_off = u32_le(data, 0x54).unwrap_or(0) as usize;

    let method_ids_size = capped_table_count(
        u32_le(data, 0x58).unwrap_or(0),
        MAX_DEX_TABLE_ENTRIES,
        "method_ids",
        &mut warnings,
    );
    let method_ids_off = u32_le(data, 0x5c).unwrap_or(0) as usize;

    let class_defs_size = capped_table_count(
        u32_le(data, 0x60).unwrap_or(0),
        MAX_DEX_CLASSES,
        "class_defs",
        &mut warnings,
    );
    let class_defs_off = u32_le(data, 0x64).unwrap_or(0) as usize;

    // 1. Parse string_ids
    let mut strings = Vec::with_capacity(string_ids_size.min(4096));
    let mut total_string_bytes = 0usize;
    let mut warned_single_cap = false;
    for i in 0..string_ids_size {
        if total_string_bytes >= MAX_TOTAL_STRING_BYTES {
            warnings.push(format!(
                "DEX string pool decoded byte budget ({} bytes) exceeded; truncating at string {}",
                MAX_TOTAL_STRING_BYTES, i
            ));
            break;
        }
        let Some(entry_off) = i.checked_mul(4).and_then(|d| string_ids_off.checked_add(d)) else {
            break;
        };
        let Some(str_data_off) = u32_le(data, entry_off).map(|v| v as usize) else {
            warnings.push("DEX string_ids table truncated".to_string());
            break;
        };
        let mut cur = str_data_off;
        if read_uleb128(data, &mut cur).is_none() || cur > data.len() {
            strings.push(String::new());
            continue;
        }
        let remaining_budget = MAX_TOTAL_STRING_BYTES.saturating_sub(total_string_bytes);
        let max_scan = MAX_SINGLE_STRING_BYTES.min(remaining_budget);
        let scan_end = cur.saturating_add(max_scan).min(data.len());
        let window = &data[cur..scan_end];
        let raw_slice = match window.iter().position(|&b| b == 0) {
            Some(rel) => &window[..rel],
            None => {
                if window.len() == MAX_SINGLE_STRING_BYTES && !warned_single_cap {
                    warnings.push(format!(
                        "DEX string exceeded single-string cap ({} bytes) and was truncated",
                        MAX_SINGLE_STRING_BYTES
                    ));
                    warned_single_cap = true;
                }
                window
            }
        };
        let decoded = decode_mutf8(raw_slice);
        total_string_bytes = total_string_bytes.saturating_add(decoded.len());
        strings.push(decoded);
    }

    // 2. Parse type_ids
    let mut types = Vec::with_capacity(type_ids_size.min(4096));
    for i in 0..type_ids_size {
        let Some(entry_off) = i.checked_mul(4).and_then(|d| type_ids_off.checked_add(d)) else {
            break;
        };
        let Some(desc_idx) = u32_le(data, entry_off) else {
            warnings.push("DEX type_ids table truncated".to_string());
            break;
        };
        let label = strings
            .get(desc_idx as usize)
            .map(|s| descriptor_to_dotted(s))
            .unwrap_or_else(|| format!("type#{}", i));
        types.push(label);
    }

    // 3. Parse proto_ids
    let mut protos = Vec::with_capacity(proto_ids_size.min(4096));
    for i in 0..proto_ids_size {
        let Some(entry_off) = i.checked_mul(12).and_then(|d| proto_ids_off.checked_add(d)) else {
            break;
        };
        if entry_off.checked_add(12).is_none_or(|end| end > data.len()) {
            warnings.push("DEX proto_ids table truncated".to_string());
            break;
        }
        let ret_idx = u32_le(data, entry_off + 4).unwrap_or(0) as usize;
        let params_off = u32_le(data, entry_off + 8).unwrap_or(0) as usize;

        let ret_str = types
            .get(ret_idx)
            .cloned()
            .unwrap_or_else(|| format!("type#{}", ret_idx));

        let mut params = Vec::new();
        if params_off != 0 {
            if let Some(param_count) = u32_le(data, params_off).map(|v| v as usize) {
                let capped_params = param_count.min(255);
                for j in 0..capped_params {
                    let Some(p_off) = j
                        .checked_mul(2)
                        .and_then(|d| params_off.checked_add(4 + d))
                    else {
                        break;
                    };
                    let Some(t_idx) = u16_le(data, p_off).map(usize::from) else {
                        break;
                    };
                    params.push(
                        types
                            .get(t_idx)
                            .cloned()
                            .unwrap_or_else(|| format!("type#{}", t_idx)),
                    );
                }
            }
        }
        protos.push(format!("({}) -> {}", params.join(", "), ret_str));
    }

    // 4. Parse field_ids
    let mut fields = Vec::with_capacity(field_ids_size.min(4096));
    for i in 0..field_ids_size {
        let Some(entry_off) = i.checked_mul(8).and_then(|d| field_ids_off.checked_add(d)) else {
            break;
        };
        if entry_off.checked_add(8).is_none_or(|end| end > data.len()) {
            warnings.push("DEX field_ids table truncated".to_string());
            break;
        }
        let cls_idx = u16_le(data, entry_off).unwrap_or(0) as usize;
        let type_idx = u16_le(data, entry_off + 2).unwrap_or(0) as usize;
        let name_idx = u32_le(data, entry_off + 4).unwrap_or(0) as usize;

        let cls = types
            .get(cls_idx)
            .cloned()
            .unwrap_or_else(|| format!("type#{}", cls_idx));
        let ftype = types
            .get(type_idx)
            .cloned()
            .unwrap_or_else(|| format!("type#{}", type_idx));
        let name = strings
            .get(name_idx)
            .cloned()
            .unwrap_or_else(|| format!("str#{}", name_idx));
        fields.push(format!("{}.{}: {}", cls, name, ftype));
    }

    // 5. Parse method_ids
    let mut methods = Vec::with_capacity(method_ids_size.min(4096));
    let mut method_parts: Vec<(String, String, String)> = Vec::with_capacity(method_ids_size.min(4096));
    for i in 0..method_ids_size {
        let Some(entry_off) = i.checked_mul(8).and_then(|d| method_ids_off.checked_add(d)) else {
            break;
        };
        if entry_off.checked_add(8).is_none_or(|end| end > data.len()) {
            warnings.push("DEX method_ids table truncated".to_string());
            break;
        }
        let cls_idx = u16_le(data, entry_off).unwrap_or(0) as usize;
        let proto_idx = u16_le(data, entry_off + 2).unwrap_or(0) as usize;
        let name_idx = u32_le(data, entry_off + 4).unwrap_or(0) as usize;

        let cls = types
            .get(cls_idx)
            .cloned()
            .unwrap_or_else(|| format!("type#{}", cls_idx));
        let proto = protos
            .get(proto_idx)
            .cloned()
            .unwrap_or_else(|| "() -> ?".to_string());
        let name = strings
            .get(name_idx)
            .cloned()
            .unwrap_or_else(|| format!("str#{}", name_idx));

        methods.push(format!("{}.{}{}", cls, name, proto));
        method_parts.push((cls, name, proto));
    }

    // 6. Parse class_defs & class_data_item
    let mut classes = Vec::with_capacity(class_defs_size.min(1024));
    let mut native_methods = Vec::new();

    for i in 0..class_defs_size {
        let Some(entry_off) = i.checked_mul(32).and_then(|d| class_defs_off.checked_add(d)) else {
            break;
        };
        if entry_off.checked_add(32).is_none_or(|end| end > data.len()) {
            warnings.push("DEX class_defs table truncated".to_string());
            break;
        }
        let class_idx = u32_le(data, entry_off).unwrap_or(0) as usize;
        let superclass_idx = u32_le(data, entry_off + 8).unwrap_or(DEX_NO_INDEX);
        let class_data_off = u32_le(data, entry_off + 24).unwrap_or(0) as usize;

        let class_name = types
            .get(class_idx)
            .cloned()
            .unwrap_or_else(|| format!("type#{}", class_idx));
        let super_name = if superclass_idx == DEX_NO_INDEX {
            None
        } else {
            types.get(superclass_idx as usize).cloned()
        };
        let is_framework = is_framework_with_hint(&class_name, app_package_hint);

        let mut class_methods = Vec::new();
        if class_data_off != 0 && class_data_off < data.len() {
            let mut cur = class_data_off;
            if let (Some(sf_cnt), Some(if_cnt), Some(dm_cnt), Some(vm_cnt)) = (
                read_uleb128(data, &mut cur),
                read_uleb128(data, &mut cur),
                read_uleb128(data, &mut cur),
                read_uleb128(data, &mut cur),
            ) {
                let total_fields = (sf_cnt as usize).saturating_add(if_cnt as usize);
                if total_fields > MAX_DEX_CLASS_ITEMS
                    || (dm_cnt as usize) > MAX_DEX_CLASS_ITEMS
                    || (vm_cnt as usize) > MAX_DEX_CLASS_ITEMS
                {
                    warnings.push(format!(
                        "DEX class_data_item counts exceed safety cap ({}) for '{}'; aborting class methods",
                        MAX_DEX_CLASS_ITEMS, class_name
                    ));
                } else {
                    let mut ok = true;
                    // Skip static_fields + instance_fields (2 ULEB128 per field)
                    for _ in 0..total_fields {
                        if read_uleb128(data, &mut cur).is_none()
                            || read_uleb128(data, &mut cur).is_none()
                        {
                            ok = false;
                            break;
                        }
                    }

                    if ok {
                        for method_count in [dm_cnt, vm_cnt] {
                            let mut method_idx = 0u32;
                            for _ in 0..(method_count as usize) {
                                let (Some(diff), Some(flags), Some(code_off)) = (
                                    read_uleb128(data, &mut cur),
                                    read_uleb128(data, &mut cur),
                                    read_uleb128(data, &mut cur),
                                ) else {
                                    ok = false;
                                    break;
                                };
                                method_idx = method_idx.saturating_add(diff);
                                let (m_cls, m_name, m_proto) = method_parts
                                    .get(method_idx as usize)
                                    .cloned()
                                    .unwrap_or_else(|| {
                                        (
                                            class_name.clone(),
                                            format!("method#{}", method_idx),
                                            "() -> ?".to_string(),
                                        )
                                    });
                                let is_native = (flags & ACC_NATIVE) != 0;
                                let m_ref = DexMethodRef {
                                    class_name: m_cls,
                                    name: m_name,
                                    proto: m_proto,
                                    access_flags: flags,
                                    is_native,
                                    code_off,
                                };
                                if is_native {
                                    native_methods.push(m_ref.clone());
                                }
                                class_methods.push(m_ref);
                            }
                            if !ok {
                                break;
                            }
                        }
                    }
                    if !ok {
                        warnings.push(format!("Truncated class_data_item for '{}'", class_name));
                    }
                }
            } else {
                warnings.push(format!("Truncated class_data_item header for '{}'", class_name));
            }
        }

        classes.push(DexClassSummary {
            name: class_name,
            super_name,
            methods: class_methods,
            is_framework,
        });
    }

    Some(DexRichInfo {
        version,
        strings,
        types,
        fields,
        methods,
        classes,
        native_methods,
        warnings,
    })
}

/// Reads the 16-bit Dalvik code units from a DEX `code_item` at `code_off`.
pub fn read_dex_method_insns(data: &[u8], code_off: u32) -> Option<Vec<u16>> {
    if code_off == 0 {
        return None;
    }
    let off = usize::try_from(code_off).ok()?;
    let header_end = off.checked_add(16)?;
    if header_end > data.len() {
        return None;
    }
    let insns_size = u32_le(data, off + 12)? as usize;
    if insns_size > MAX_DEX_CODE_INSNS {
        return None;
    }
    let byte_len = insns_size.checked_mul(2)?;
    let insns_end = header_end.checked_add(byte_len)?;
    let slice = data.get(header_end..insns_end)?;

    let mut out = Vec::with_capacity(insns_size);
    for pair in slice.chunks_exact(2) {
        out.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    Some(out)
}

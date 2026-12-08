//! Android Binary XML (`AndroidManifest.xml` / AXML) parser.

use std::collections::BTreeSet;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const UTF8_FLAG: u32 = 0x0100;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

const NO_INDEX: u32 = 0xFFFF_FFFF;
const MAX_AXML_STRINGS: usize = 200_000;
const MAX_AXML_CHUNKS: usize = 200_000;
const MAX_AXML_ATTRS: usize = 1024;
const MAX_SINGLE_STRING_BYTES: usize = 64 * 1024;
const MAX_TOTAL_STRING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct AxmlManifest {
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<String>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub permissions: Vec<String>,
    pub launcher_activity: Option<String>,
    pub exported_components: Vec<(String, String)>,
    pub all_activities: Vec<String>,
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

fn read_axml_utf8_len(data: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *data.get(*pos)?;
    *pos = pos.checked_add(1)?;
    if (b0 & 0x80) != 0 {
        let b1 = *data.get(*pos)?;
        *pos = pos.checked_add(1)?;
        Some((((b0 & 0x7f) as usize) << 8) | (b1 as usize))
    } else {
        Some(b0 as usize)
    }
}

fn read_axml_utf16_len(data: &[u8], pos: &mut usize) -> Option<usize> {
    let w0 = u16_le(data, *pos)?;
    *pos = pos.checked_add(2)?;
    if (w0 & 0x8000) != 0 {
        let w1 = u16_le(data, *pos)?;
        *pos = pos.checked_add(2)?;
        Some((((w0 & 0x7fff) as usize) << 16) | (w1 as usize))
    } else {
        Some(w0 as usize)
    }
}

fn parse_string_pool(chunk: &[u8], warnings: &mut Vec<String>) -> Vec<String> {
    let Some(header_size) = u16_le(chunk, 2).map(usize::from) else {
        warnings.push("AXML string pool header truncated".to_string());
        return Vec::new();
    };
    if header_size < 28 || header_size > chunk.len() {
        warnings.push("AXML string pool header size out of bounds".to_string());
        return Vec::new();
    }

    let string_count = u32_le(chunk, 8).unwrap_or(0) as usize;
    let flags = u32_le(chunk, 16).unwrap_or(0);
    let strings_start = u32_le(chunk, 20).unwrap_or(0) as usize;
    if strings_start > chunk.len() {
        warnings.push("AXML string pool stringsStart out of bounds".to_string());
        return Vec::new();
    }

    let capped_count = if string_count > MAX_AXML_STRINGS {
        warnings.push(format!(
            "AXML string pool count ({}) exceeds safety cap ({}); truncating",
            string_count, MAX_AXML_STRINGS
        ));
        MAX_AXML_STRINGS
    } else {
        string_count
    };

    let offsets_bytes = chunk.len().saturating_sub(header_size);
    let readable_count = capped_count.min(offsets_bytes / 4);
    if readable_count < capped_count {
        warnings.push("AXML string pool offset table truncated".to_string());
    }

    let is_utf8 = (flags & UTF8_FLAG) != 0;
    let mut out = Vec::with_capacity(readable_count.min(4096));
    let mut total_string_bytes = 0usize;
    let mut warned_single_cap = false;

    for i in 0..readable_count {
        if total_string_bytes >= MAX_TOTAL_STRING_BYTES {
            warnings.push(format!(
                "AXML string pool decoded byte budget ({} bytes) exceeded; truncating at string {}",
                MAX_TOTAL_STRING_BYTES, i
            ));
            break;
        }
        let Some(off_pos) = header_size.checked_add(i * 4) else {
            break;
        };
        let Some(rel_off) = u32_le(chunk, off_pos).map(|v| v as usize) else {
            out.push(String::new());
            continue;
        };
        let Some(mut pos) = strings_start.checked_add(rel_off) else {
            out.push(String::new());
            continue;
        };
        if pos >= chunk.len() {
            out.push(String::new());
            continue;
        }

        if is_utf8 {
            // UTF-8 pool entries store UTF-16 length prefix, then UTF-8 byte length prefix.
            if read_axml_utf8_len(chunk, &mut pos).is_none() {
                out.push(String::new());
                continue;
            }
            let Some(byte_len) = read_axml_utf8_len(chunk, &mut pos) else {
                out.push(String::new());
                continue;
            };
            let remaining_budget = MAX_TOTAL_STRING_BYTES.saturating_sub(total_string_bytes);
            let max_bytes = MAX_SINGLE_STRING_BYTES.min(remaining_budget);
            if byte_len > MAX_SINGLE_STRING_BYTES && !warned_single_cap {
                warnings.push(format!(
                    "AXML string exceeded single-string cap ({} bytes) and was truncated",
                    MAX_SINGLE_STRING_BYTES
                ));
                warned_single_cap = true;
            }
            let end = pos
                .saturating_add(byte_len.min(max_bytes))
                .min(chunk.len());
            let decoded = String::from_utf8_lossy(&chunk[pos..end]).into_owned();
            total_string_bytes = total_string_bytes.saturating_add(decoded.len());
            out.push(decoded);
        } else {
            let Some(char_len) = read_axml_utf16_len(chunk, &mut pos) else {
                out.push(String::new());
                continue;
            };
            let remaining_budget = MAX_TOTAL_STRING_BYTES.saturating_sub(total_string_bytes);
            if char_len > 0 && remaining_budget < 2 {
                warnings.push(format!(
                    "AXML string pool decoded byte budget ({} bytes) exceeded; truncating at string {}",
                    MAX_TOTAL_STRING_BYTES, i
                ));
                break;
            }
            let max_units_budget = (MAX_SINGLE_STRING_BYTES / 2).min(remaining_budget / 2);
            if char_len > (MAX_SINGLE_STRING_BYTES / 2) && !warned_single_cap {
                warnings.push(format!(
                    "AXML string exceeded single-string cap ({} bytes) and was truncated",
                    MAX_SINGLE_STRING_BYTES
                ));
                warned_single_cap = true;
            }
            let max_units = ((chunk.len().saturating_sub(pos)) / 2).min(max_units_budget);
            let count = char_len.min(max_units);
            let mut units = Vec::with_capacity(count);
            for _ in 0..count {
                let Some(u) = u16_le(chunk, pos) else {
                    break;
                };
                units.push(u);
                pos += 2;
            }
            let decoded = String::from_utf16_lossy(&units);
            total_string_bytes = total_string_bytes.saturating_add(decoded.len());
            out.push(decoded);
        }
    }

    out
}

fn parse_resource_map(chunk: &[u8]) -> Vec<u32> {
    let Some(header_size) = u16_le(chunk, 2).map(usize::from) else {
        return Vec::new();
    };
    if header_size < 8 || header_size > chunk.len() {
        return Vec::new();
    }
    let count = (chunk.len() - header_size) / 4;
    let mut ids = Vec::with_capacity(count.min(MAX_AXML_STRINGS));
    for i in 0..count.min(MAX_AXML_STRINGS) {
        if let Some(pos) = header_size.checked_add(i * 4) {
            if let Some(id) = u32_le(chunk, pos) {
                ids.push(id);
            }
        }
    }
    ids
}

fn res_id_to_attr_name(res_id: u32) -> Option<&'static str> {
    match res_id {
        0x0101_0003 => Some("name"),
        0x0101_000f => Some("debuggable"),
        0x0101_0010 => Some("exported"),
        0x0101_0202 => Some("targetActivity"),
        0x0101_020c => Some("minSdkVersion"),
        0x0101_021b => Some("versionCode"),
        0x0101_021c => Some("versionName"),
        0x0101_0270 => Some("targetSdkVersion"),
        0x0101_0280 => Some("allowBackup"),
        _ => None,
    }
}

fn resolve_string(strings: &[String], idx: u32) -> Option<&str> {
    if idx == NO_INDEX {
        return None;
    }
    strings.get(idx as usize).map(String::as_str)
}

fn resolve_attr_name<'a>(strings: &'a [String], res_map: &[u32], name_idx: u32) -> Option<&'a str> {
    if name_idx != NO_INDEX {
        if let Some(&res_id) = res_map.get(name_idx as usize) {
            if let Some(mapped) = res_id_to_attr_name(res_id) {
                return Some(mapped);
            }
        }
    }
    if let Some(s) = resolve_string(strings, name_idx) {
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

struct ParsedAttr<'a> {
    name: &'a str,
    raw_value: u32,
    data_type: u8,
    data: u32,
}

impl<'a> ParsedAttr<'a> {
    fn as_string(&self, strings: &[String]) -> Option<String> {
        match self.data_type {
            TYPE_STRING => resolve_string(strings, self.data)
                .or_else(|| resolve_string(strings, self.raw_value))
                .map(ToString::to_string),
            TYPE_INT_DEC => Some((self.data as i32).to_string()),
            TYPE_INT_HEX => Some(format!("0x{:x}", self.data)),
            TYPE_INT_BOOLEAN => Some(if self.data != 0 {
                "true".to_string()
            } else {
                "false".to_string()
            }),
            _ => resolve_string(strings, self.raw_value).map(ToString::to_string),
        }
    }

    fn as_bool(&self, strings: &[String]) -> Option<bool> {
        match self.data_type {
            TYPE_INT_BOOLEAN | TYPE_INT_DEC | TYPE_INT_HEX => Some(self.data != 0),
            TYPE_STRING => self
                .as_string(strings)
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1"),
            _ => self
                .as_string(strings)
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1"),
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveComponent {
    kind: String,
    name: String,
    exported_attr: Option<bool>,
    has_intent_filter: bool,
    in_intent_filter: bool,
    filter_has_main: bool,
    filter_has_launcher: bool,
    is_launcher: bool,
}

fn finalize_component(
    comp: ActiveComponent,
    manifest: &mut AxmlManifest,
    exported_seen: &mut BTreeSet<(String, String)>,
) {
    let is_launcher =
        comp.is_launcher || (comp.filter_has_main && comp.filter_has_launcher);
    if is_launcher && comp.kind == "activity" && manifest.launcher_activity.is_none() && !comp.name.is_empty() {
        manifest.launcher_activity = Some(comp.name.clone());
    }

    let is_exported = match comp.exported_attr {
        Some(explicit) => explicit,
        None => comp.has_intent_filter,
    };
    if is_exported && !comp.name.is_empty() {
        let key = (comp.kind, comp.name);
        if exported_seen.insert(key.clone()) {
            manifest.exported_components.push(key);
        }
    }
}

/// Parses an Android Binary XML (`AndroidManifest.xml`) buffer into structured manifest metadata.
pub fn parse_axml(data: &[u8]) -> Option<AxmlManifest> {
    if data.len() < 8 {
        return None;
    }
    let root_type = u16_le(data, 0)?;
    if root_type != RES_XML_TYPE {
        return None;
    }
    let root_header_size = u16_le(data, 2)? as usize;
    let root_size = u32_le(data, 4)? as usize;
    if root_header_size < 8 || root_header_size > data.len() {
        return None;
    }

    let mut manifest = AxmlManifest::default();
    let xml_end = if root_size > data.len() {
        manifest
            .warnings
            .push("AXML root chunk size exceeds buffer length; parsing available bytes".to_string());
        data.len()
    } else if root_size < root_header_size {
        manifest
            .warnings
            .push("AXML root chunk size smaller than header; parsing available bytes".to_string());
        data.len()
    } else {
        root_size
    };

    let mut strings: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    let mut permissions_set: BTreeSet<String> = BTreeSet::new();
    let mut activities_seen: BTreeSet<String> = BTreeSet::new();
    let mut exported_seen: BTreeSet<(String, String)> = BTreeSet::new();

    let mut depth: usize = 0;
    let mut active_comp: Option<(usize, ActiveComponent)> = None;

    let mut pos = root_header_size;
    let mut chunk_count = 0usize;

    while pos < xml_end {
        if chunk_count >= MAX_AXML_CHUNKS {
            manifest
                .warnings
                .push("AXML chunk count exceeds safety cap; stopping".to_string());
            break;
        }
        chunk_count += 1;

        let Some(header_end) = pos.checked_add(8) else {
            break;
        };
        if header_end > xml_end {
            manifest
                .warnings
                .push("truncated AXML sub-chunk header".to_string());
            break;
        }

        let chunk_type = u16_le(data, pos)?;
        let chunk_header_size = u16_le(data, pos + 2)? as usize;
        let chunk_size = u32_le(data, pos + 4)? as usize;
        if chunk_size < 8 || chunk_header_size < 8 || chunk_size < chunk_header_size {
            manifest
                .warnings
                .push(format!("invalid AXML chunk header at offset 0x{:x}", pos));
            break;
        }

        let Some(chunk_end) = pos.checked_add(chunk_size) else {
            manifest
                .warnings
                .push("AXML chunk offset overflow".to_string());
            break;
        };
        if chunk_end > xml_end {
            manifest
                .warnings
                .push("truncated AXML chunk payload".to_string());
            break;
        }

        let chunk = &data[pos..chunk_end];
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                strings = parse_string_pool(chunk, &mut manifest.warnings);
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                res_map = parse_resource_map(chunk);
            }
            RES_XML_START_ELEMENT_TYPE => {
                depth += 1;
                if let Some(ext_end) = chunk_header_size.checked_add(20) {
                    if ext_end <= chunk.len() {
                        let name_idx = u32_le(chunk, chunk_header_size + 4).unwrap_or(NO_INDEX);
                        let attr_start =
                            u16_le(chunk, chunk_header_size + 8).unwrap_or(20) as usize;
                        let attr_size =
                            u16_le(chunk, chunk_header_size + 10).unwrap_or(20) as usize;
                        let attr_count =
                            u16_le(chunk, chunk_header_size + 12).unwrap_or(0) as usize;

                        let tag_name = resolve_string(&strings, name_idx).unwrap_or("");
                        let mut attrs = Vec::new();
                        if attr_size >= 20 {
                            if let Some(attrs_base) = chunk_header_size.checked_add(attr_start) {
                                let count = attr_count.min(MAX_AXML_ATTRS);
                                for i in 0..count {
                                    let Some(a_off) =
                                        i.checked_mul(attr_size).and_then(|d| attrs_base.checked_add(d))
                                    else {
                                        break;
                                    };
                                    let Some(a_end) = a_off.checked_add(20) else {
                                        break;
                                    };
                                    if a_end > chunk.len() {
                                        break;
                                    }
                                    let a_name_idx = u32_le(chunk, a_off + 4).unwrap_or(NO_INDEX);
                                    let raw_value = u32_le(chunk, a_off + 8).unwrap_or(NO_INDEX);
                                    let data_type = chunk[a_off + 15];
                                    let val_data = u32_le(chunk, a_off + 16).unwrap_or(0);
                                    if let Some(attr_name) =
                                        resolve_attr_name(&strings, &res_map, a_name_idx)
                                    {
                                        attrs.push(ParsedAttr {
                                            name: attr_name,
                                            raw_value,
                                            data_type,
                                            data: val_data,
                                        });
                                    }
                                }
                            }
                        }

                        let find_str = |key: &str| -> Option<String> {
                            attrs
                                .iter()
                                .find(|a| a.name == key)
                                .and_then(|a| a.as_string(&strings))
                        };
                        let find_bool = |key: &str| -> Option<bool> {
                            attrs
                                .iter()
                                .find(|a| a.name == key)
                                .and_then(|a| a.as_bool(&strings))
                        };

                        match tag_name {
                            "manifest" => {
                                if manifest.package.is_none() {
                                    manifest.package = find_str("package");
                                }
                                if manifest.version_name.is_none() {
                                    manifest.version_name = find_str("versionName");
                                }
                                if manifest.version_code.is_none() {
                                    manifest.version_code = find_str("versionCode");
                                }
                            }
                            "uses-sdk" => {
                                if manifest.min_sdk.is_none() {
                                    manifest.min_sdk = find_str("minSdkVersion");
                                }
                                if manifest.target_sdk.is_none() {
                                    manifest.target_sdk = find_str("targetSdkVersion");
                                }
                            }
                            "uses-permission" | "uses-permission-sdk-23" => {
                                if let Some(perm) = find_str("name") {
                                    if !perm.is_empty() {
                                        permissions_set.insert(perm);
                                    }
                                }
                            }
                            "application" => {
                                if let Some(dbg) = find_bool("debuggable") {
                                    manifest.debuggable = dbg;
                                }
                                if let Some(bak) = find_bool("allowBackup") {
                                    manifest.allow_backup = bak;
                                }
                            }
                            "activity" | "activity-alias" | "service" | "receiver"
                            | "provider" => {
                                if let Some((_, prev)) = active_comp.take() {
                                    finalize_component(prev, &mut manifest, &mut exported_seen);
                                }
                                let comp_name = find_str("name")
                                    .or_else(|| {
                                        if tag_name == "activity-alias" {
                                            find_str("targetActivity")
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or_default();
                                let kind = if tag_name == "activity-alias" {
                                    "activity".to_string()
                                } else {
                                    tag_name.to_string()
                                };
                                if kind == "activity"
                                    && !comp_name.is_empty()
                                    && activities_seen.insert(comp_name.clone())
                                {
                                    manifest.all_activities.push(comp_name.clone());
                                }
                                let exported_attr = find_bool("exported");
                                active_comp = Some((
                                    depth,
                                    ActiveComponent {
                                        kind,
                                        name: comp_name,
                                        exported_attr,
                                        has_intent_filter: false,
                                        in_intent_filter: false,
                                        filter_has_main: false,
                                        filter_has_launcher: false,
                                        is_launcher: false,
                                    },
                                ));
                            }
                            "intent-filter" => {
                                if let Some((_, ref mut comp)) = active_comp {
                                    comp.has_intent_filter = true;
                                    comp.in_intent_filter = true;
                                    comp.filter_has_main = false;
                                    comp.filter_has_launcher = false;
                                }
                            }
                            "action" => {
                                if let Some((_, ref mut comp)) = active_comp {
                                    if comp.in_intent_filter {
                                        if find_str("name").as_deref()
                                            == Some("android.intent.action.MAIN")
                                        {
                                            comp.filter_has_main = true;
                                        }
                                    }
                                }
                            }
                            "category" => {
                                if let Some((_, ref mut comp)) = active_comp {
                                    if comp.in_intent_filter {
                                        if find_str("name").as_deref()
                                            == Some("android.intent.category.LAUNCHER")
                                        {
                                            comp.filter_has_launcher = true;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                if let Some(name_off) = chunk_header_size.checked_add(4) {
                    if let Some(name_idx) = u32_le(chunk, name_off) {
                        let tag_name = resolve_string(&strings, name_idx).unwrap_or("");
                        if tag_name == "intent-filter" {
                            if let Some((_, ref mut comp)) = active_comp {
                                if comp.filter_has_main && comp.filter_has_launcher {
                                    comp.is_launcher = true;
                                }
                                comp.in_intent_filter = false;
                            }
                        }
                    }
                }
                if let Some((comp_depth, _)) = active_comp {
                    if depth == comp_depth {
                        if let Some((_, comp)) = active_comp.take() {
                            finalize_component(comp, &mut manifest, &mut exported_seen);
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
            RES_XML_START_NAMESPACE_TYPE
            | RES_XML_END_NAMESPACE_TYPE
            | RES_XML_CDATA_TYPE => {}
            _ => {}
        }

        pos = chunk_end;
    }

    if let Some((_, comp)) = active_comp.take() {
        finalize_component(comp, &mut manifest, &mut exported_seen);
    }

    manifest.permissions = permissions_set.into_iter().collect();
    Some(manifest)
}

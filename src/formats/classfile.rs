//! Pure-Rust Java `.class` parser (JVMS Constant Pool, fields, methods, `Code`, `SourceFile`).

use std::collections::BTreeSet;

use crate::engine::disasm_x86::format_string_preview;

const MAX_CODE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CLASS_MEMBERS: usize = 16_384;
const MAX_CP_STRINGS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaMethodInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub code: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassRichInfo {
    pub major_version: u16,
    pub minor_version: u16,
    pub jdk_label: String,
    pub this_class: String,
    pub super_class: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub fields: Vec<(String, String)>,
    pub methods: Vec<JavaMethodInfo>,
    pub cp_strings: Vec<String>,
    pub cp_resolved: Vec<String>,
    pub warnings: Vec<String>,
}

/// Checks `0xCAFEBABE` magic and `major_version >= 45` (cleanly disambiguated from Mach-O Fat).
pub fn is_java_class(data: &[u8]) -> bool {
    if data.len() < 10 {
        return false;
    }
    if &data[0..4] != b"\xca\xfe\xba\xbe" {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    major >= 45
}

fn jdk_version_label(major: u16) -> String {
    match major {
        45 => "JDK 1.1".to_string(),
        46 => "JDK 1.2".to_string(),
        47 => "JDK 1.3".to_string(),
        48 => "JDK 1.4".to_string(),
        49 => "Java 5".to_string(),
        50 => "Java 6".to_string(),
        51 => "Java 7".to_string(),
        52 => "Java 8".to_string(),
        53 => "Java 9".to_string(),
        54 => "Java 10".to_string(),
        55 => "Java 11".to_string(),
        56 => "Java 12".to_string(),
        57 => "Java 13".to_string(),
        58 => "Java 14".to_string(),
        59 => "Java 15".to_string(),
        60 => "Java 16".to_string(),
        61 => "Java 17".to_string(),
        62 => "Java 18".to_string(),
        63 => "Java 19".to_string(),
        64 => "Java 20".to_string(),
        65 => "Java 21".to_string(),
        66 => "Java 22".to_string(),
        67 => "Java 23".to_string(),
        68 => "Java 24".to_string(),
        other => format!("Java (major {})", other),
    }
}

#[derive(Debug, Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    MemberRef(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
    Module(u16),
    Package(u16),
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let b: [u8; 2] = self.data.get(self.pos..self.pos + 2)?.try_into().ok()?;
        self.pos += 2;
        Some(u16::from_be_bytes(b))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.data.get(self.pos..self.pos + 4)?.try_into().ok()?;
        self.pos += 4;
        Some(u32::from_be_bytes(b))
    }

    fn read_i32(&mut self) -> Option<i32> {
        self.read_u32().map(|v| v as i32)
    }

    fn read_i64(&mut self) -> Option<i64> {
        let b: [u8; 8] = self.data.get(self.pos..self.pos + 8)?.try_into().ok()?;
        self.pos += 8;
        Some(i64::from_be_bytes(b))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }
}

fn decode_modified_utf8(bytes: &[u8]) -> String {
    if !bytes.windows(2).any(|w| w == [0xc0, 0x80]) {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == 0xc0 && bytes[i + 1] == 0x80 {
            normalized.push(0);
            i += 2;
        } else {
            normalized.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&normalized).into_owned()
}

fn cp_utf8(cp: &[CpEntry], idx: u16) -> String {
    match cp.get(idx as usize) {
        Some(CpEntry::Utf8(s)) => s.clone(),
        _ => format!("#{}", idx),
    }
}

fn cp_class_name(cp: &[CpEntry], idx: u16) -> String {
    match cp.get(idx as usize) {
        Some(CpEntry::Class(name_idx)) => cp_utf8(cp, *name_idx),
        _ => format!("#{}", idx),
    }
}

fn resolve_cp_entry(cp: &[CpEntry], idx: usize, depth: usize) -> String {
    if depth > 8 {
        return format!("#{}", idx);
    }
    match cp.get(idx) {
        Some(CpEntry::Empty) | None => String::new(),
        Some(CpEntry::Utf8(s)) => s.clone(),
        Some(CpEntry::Int(v)) => v.to_string(),
        Some(CpEntry::Float(f)) => format!("{}", f),
        Some(CpEntry::Long(v)) => format!("{}L", v),
        Some(CpEntry::Double(d)) => format!("{}D", d),
        Some(CpEntry::Class(name_idx)) => cp_utf8(cp, *name_idx),
        Some(CpEntry::StringRef(utf8_idx)) => {
            let raw = cp_utf8(cp, *utf8_idx);
            format_string_preview(&raw)
        }
        Some(CpEntry::MemberRef(cls_idx, nat_idx)) => {
            let cls = resolve_cp_entry(cp, *cls_idx as usize, depth + 1);
            let nat = resolve_cp_entry(cp, *nat_idx as usize, depth + 1);
            format!("{}.{}", cls, nat)
        }
        Some(CpEntry::NameAndType(n_idx, d_idx)) => {
            format!("{}:{}", cp_utf8(cp, *n_idx), cp_utf8(cp, *d_idx))
        }
        Some(CpEntry::MethodHandle(kind, ref_idx)) => {
            let kind_name = match kind {
                1 => "getField",
                2 => "getStatic",
                3 => "putField",
                4 => "putStatic",
                5 => "invokeVirtual",
                6 => "invokeStatic",
                7 => "invokeSpecial",
                8 => "newInvokeSpecial",
                9 => "invokeInterface",
                _ => "handle",
            };
            format!(
                "{} {}",
                kind_name,
                resolve_cp_entry(cp, *ref_idx as usize, depth + 1)
            )
        }
        Some(CpEntry::MethodType(d_idx)) => cp_utf8(cp, *d_idx),
        Some(CpEntry::Dynamic(bsm, nat_idx)) => {
            format!(
                "bsm#{} {}",
                bsm,
                resolve_cp_entry(cp, *nat_idx as usize, depth + 1)
            )
        }
        Some(CpEntry::Module(idx)) | Some(CpEntry::Package(idx)) => cp_utf8(cp, *idx),
    }
}

pub fn parse_class_rich(data: &[u8]) -> Option<ClassRichInfo> {
    if !is_java_class(data) {
        return None;
    }
    let mut cur = Cursor { data, pos: 4 };
    let minor_version = cur.read_u16()?;
    let major_version = cur.read_u16()?;
    let jdk_label = jdk_version_label(major_version);
    let cp_count = cur.read_u16()? as usize;
    if cp_count == 0 {
        return None;
    }

    let mut warnings = Vec::new();
    let mut cp = vec![CpEntry::Empty; cp_count];
    let mut i = 1usize;
    let mut cp_broken = false;

    while i < cp_count {
        let Some(tag) = cur.read_u8() else {
            warnings.push("truncated Java constant pool".to_string());
            cp_broken = true;
            break;
        };
        match tag {
            1 => {
                let Some(len) = cur.read_u16().map(|v| v as usize) else {
                    warnings.push("truncated CONSTANT_Utf8".to_string());
                    cp_broken = true;
                    break;
                };
                let Some(bytes) = cur.read_bytes(len) else {
                    warnings.push("truncated CONSTANT_Utf8 bytes".to_string());
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Utf8(decode_modified_utf8(bytes));
                i += 1;
            }
            3 => {
                let Some(v) = cur.read_i32() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Int(v);
                i += 1;
            }
            4 => {
                let Some(bits) = cur.read_u32() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Float(f32::from_bits(bits));
                i += 1;
            }
            5 => {
                let Some(v) = cur.read_i64() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Long(v);
                // Long occupies 2 constant pool slots (i and i + 1)
                i += 2;
            }
            6 => {
                let Some(bits) = cur.read_i64() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Double(f64::from_bits(bits as u64));
                // Double occupies 2 constant pool slots (i and i + 1)
                i += 2;
            }
            7 => {
                let Some(idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Class(idx);
                i += 1;
            }
            8 => {
                let Some(idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::StringRef(idx);
                i += 1;
            }
            9 | 10 | 11 => {
                let Some(cls_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                let Some(nat_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::MemberRef(cls_idx, nat_idx);
                i += 1;
            }
            12 => {
                let Some(n_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                let Some(d_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::NameAndType(n_idx, d_idx);
                i += 1;
            }
            15 => {
                let Some(kind) = cur.read_u8() else {
                    cp_broken = true;
                    break;
                };
                let Some(ref_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::MethodHandle(kind, ref_idx);
                i += 1;
            }
            16 => {
                let Some(d_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::MethodType(d_idx);
                i += 1;
            }
            17 | 18 => {
                let Some(bsm) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                let Some(nat_idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Dynamic(bsm, nat_idx);
                i += 1;
            }
            19 => {
                let Some(idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Module(idx);
                i += 1;
            }
            20 => {
                let Some(idx) = cur.read_u16() else {
                    cp_broken = true;
                    break;
                };
                cp[i] = CpEntry::Package(idx);
                i += 1;
            }
            other => {
                warnings.push(format!("unknown Java constant pool tag {}", other));
                cp_broken = true;
                break;
            }
        }
    }

    let mut cp_resolved = vec![String::new(); cp_count];
    let mut cp_strings_set = BTreeSet::new();
    for idx in 1..cp_count {
        cp_resolved[idx] = resolve_cp_entry(&cp, idx, 0);
        if let Some(CpEntry::StringRef(utf8_idx)) = cp.get(idx) {
            if let Some(CpEntry::Utf8(raw)) = cp.get(*utf8_idx as usize) {
                if !raw.is_empty() && cp_strings_set.len() < MAX_CP_STRINGS {
                    cp_strings_set.insert(raw.clone());
                }
            }
        }
    }

    let mut this_class = String::new();
    let mut super_class = None;
    let mut interfaces = Vec::new();
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut source_file = None;

    if !cp_broken {
        if let (Some(_access_flags), Some(this_idx), Some(super_idx)) =
            (cur.read_u16(), cur.read_u16(), cur.read_u16())
        {
            this_class = cp_class_name(&cp, this_idx);
            if super_idx != 0 {
                super_class = Some(cp_class_name(&cp, super_idx));
            }

            if let Some(ifaces_count) = cur.read_u16() {
                for _ in 0..(ifaces_count as usize).min(MAX_CLASS_MEMBERS) {
                    let Some(idx) = cur.read_u16() else {
                        warnings.push("truncated interfaces table".to_string());
                        break;
                    };
                    interfaces.push(cp_class_name(&cp, idx));
                }
            }

            if let Some(fields_count) = cur.read_u16() {
                for _ in 0..(fields_count as usize).min(MAX_CLASS_MEMBERS) {
                    let (Some(_af), Some(n_idx), Some(d_idx), Some(attrs_cnt)) =
                        (cur.read_u16(), cur.read_u16(), cur.read_u16(), cur.read_u16())
                    else {
                        warnings.push("truncated fields table".to_string());
                        break;
                    };
                    fields.push((cp_utf8(&cp, n_idx), cp_utf8(&cp, d_idx)));
                    for _ in 0..attrs_cnt {
                        let (Some(_an), Some(alen)) = (cur.read_u16(), cur.read_u32()) else {
                            break;
                        };
                        if cur.skip(alen as usize).is_none() {
                            break;
                        }
                    }
                }
            }

            if let Some(methods_count) = cur.read_u16() {
                for _ in 0..(methods_count as usize).min(MAX_CLASS_MEMBERS) {
                    let (Some(access_flags), Some(n_idx), Some(d_idx), Some(attrs_cnt)) =
                        (cur.read_u16(), cur.read_u16(), cur.read_u16(), cur.read_u16())
                    else {
                        warnings.push("truncated methods table".to_string());
                        break;
                    };
                    let name = cp_utf8(&cp, n_idx);
                    let descriptor = cp_utf8(&cp, d_idx);
                    let mut code: Option<Vec<u8>> = None;

                    for _ in 0..attrs_cnt {
                        let (Some(an_idx), Some(alen)) = (cur.read_u16(), cur.read_u32()) else {
                            warnings.push("truncated method attribute".to_string());
                            break;
                        };
                        let Some(attr_bytes) = cur.read_bytes(alen as usize) else {
                            warnings.push("truncated method attribute payload".to_string());
                            break;
                        };
                        if cp_utf8(&cp, an_idx) == "Code" && attr_bytes.len() >= 8 {
                            let code_len = u32::from_be_bytes([
                                attr_bytes[4],
                                attr_bytes[5],
                                attr_bytes[6],
                                attr_bytes[7],
                            ]) as usize;
                            if code_len <= MAX_CODE_BYTES {
                                if let Some(slice) = attr_bytes.get(8..8 + code_len) {
                                    code = Some(slice.to_vec());
                                } else {
                                    warnings.push(format!(
                                        "Code attribute length out of bounds in '{}'",
                                        name
                                    ));
                                }
                            } else {
                                warnings.push(format!(
                                    "Code attribute exceeds safety cap in '{}'",
                                    name
                                ));
                            }
                        }
                    }

                    methods.push(JavaMethodInfo {
                        name,
                        descriptor,
                        access_flags,
                        code,
                    });
                }
            }

            if let Some(cls_attrs) = cur.read_u16() {
                for _ in 0..cls_attrs {
                    let (Some(an_idx), Some(alen)) = (cur.read_u16(), cur.read_u32()) else {
                        break;
                    };
                    let Some(attr_bytes) = cur.read_bytes(alen as usize) else {
                        break;
                    };
                    if cp_utf8(&cp, an_idx) == "SourceFile" && attr_bytes.len() == 2 {
                        let src_idx = u16::from_be_bytes([attr_bytes[0], attr_bytes[1]]);
                        source_file = Some(cp_utf8(&cp, src_idx));
                    }
                }
            }
        } else {
            warnings.push("truncated Java class body after constant pool".to_string());
        }
    }

    Some(ClassRichInfo {
        major_version,
        minor_version,
        jdk_label,
        this_class,
        super_class,
        interfaces,
        source_file,
        fields,
        methods,
        cp_strings: cp_strings_set.into_iter().collect(),
        cp_resolved,
        warnings,
    })
}

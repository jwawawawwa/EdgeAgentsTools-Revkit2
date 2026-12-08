//! Safe WebAssembly (WASM) binary module parser.

use crate::formats::{FormatInfo, ImportEntry, ParsedBinary, SectionInfo, MAX_EXPORTS, MAX_IMPORTS};

fn read_leb_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for _ in 0..5 {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u32).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_wasm_str(data: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_leb_u32(data, pos)? as usize;
    let slice = data.get(*pos..(*pos).checked_add(len)?)?;
    *pos += len;
    Some(String::from_utf8_lossy(slice).into_owned())
}

pub fn parse_wasm(data: &[u8]) -> ParsedBinary {
    let mut warnings = Vec::new();
    let version = if data.len() >= 8 {
        u32::from_le_bytes([data[4], data[5], data[6], data[7]])
    } else {
        0
    };

    let mut sections = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut pos = 8usize;

    while pos < data.len() {
        let sec_id = data[pos];
        pos += 1;
        let Some(sec_len) = read_leb_u32(data, &mut pos) else {
            warnings.push("Truncated WASM section length".to_string());
            break;
        };
        let sec_start = pos;
        let Some(sec_end) = sec_start.checked_add(sec_len as usize) else {
            warnings.push("WASM section length overflow".to_string());
            break;
        };
        if sec_end > data.len() {
            warnings.push("WASM section extends past EOF".to_string());
            break;
        }
        let sec_bytes = &data[sec_start..sec_end];

        let sec_name = match sec_id {
            0 => {
                let mut cpos = 0;
                let cname = read_wasm_str(sec_bytes, &mut cpos).unwrap_or_else(|| "custom".into());
                format!("custom:{}", cname)
            }
            1 => "type".to_string(),
            2 => {
                parse_wasm_imports(sec_bytes, &mut imports);
                "import".to_string()
            }
            3 => "function".to_string(),
            4 => "table".to_string(),
            5 => "memory".to_string(),
            6 => "global".to_string(),
            7 => {
                parse_wasm_exports(sec_bytes, &mut exports);
                "export".to_string()
            }
            8 => "start".to_string(),
            9 => "element".to_string(),
            10 => "code".to_string(),
            11 => "data".to_string(),
            12 => "datacount".to_string(),
            other => format!("section_{}", other),
        };

        let perms = if sec_id == 10 { "r-x" } else { "r--" };
        sections.push(SectionInfo {
            name: sec_name,
            offset: sec_start as u64,
            size: sec_len as u64,
            virtual_address: 0,
            virtual_size: sec_len as u64,
            permissions: perms.to_string(),
            entropy: 0.0,
            flags: Vec::new(),
        });

        pos = sec_end;
    }

    ParsedBinary {
        format: FormatInfo {
            kind: "WASM".to_string(),
            architecture: "wasm32".to_string(),
            bitness: Some(32),
            endianness: Some("little".to_string()),
            entry_point: None,
            subtype: format!("WASM v{}", version),
            mitigations: vec![("sandboxed_vm".to_string(), true)],
            imports,
            exports,
            symbols: Vec::new(),
            archive_entries: Vec::new(),
            warnings,
        },
        sections,
    }
}

fn parse_wasm_imports(sec: &[u8], imports: &mut Vec<ImportEntry>) {
    let mut pos = 0;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for _ in 0..count.min(MAX_IMPORTS as u32) {
        let Some(module) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        let Some(field) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        let Some(&kind) = sec.get(pos) else { break };
        pos += 1;
        // Skip descriptor payload
        match kind {
            0x00 => {
                // func typeidx
                if read_leb_u32(sec, &mut pos).is_none() {
                    break;
                }
            }
            0x01 => {
                // table: elemtype + limits
                pos = pos.saturating_add(1);
                if !skip_limits(sec, &mut pos) {
                    break;
                }
            }
            0x02 => {
                // memory: limits
                if !skip_limits(sec, &mut pos) {
                    break;
                }
            }
            0x03 => {
                // global: valtype + mutability
                pos = pos.saturating_add(2);
            }
            _ => break,
        }
        if imports.len() < MAX_IMPORTS {
            imports.push(ImportEntry {
                library: module,
                symbol: field,
            });
        }
    }
}

fn skip_limits(sec: &[u8], pos: &mut usize) -> bool {
    let Some(&flags) = sec.get(*pos) else {
        return false;
    };
    *pos += 1;
    if read_leb_u32(sec, pos).is_none() {
        return false;
    }
    if (flags & 0x01) != 0 && read_leb_u32(sec, pos).is_none() {
        return false;
    }
    true
}

fn parse_wasm_exports(sec: &[u8], exports: &mut Vec<String>) {
    let mut pos = 0;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for _ in 0..count.min(MAX_EXPORTS as u32) {
        let Some(name) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        if pos >= sec.len() {
            break;
        }
        pos += 1; // kind
        if read_leb_u32(sec, &mut pos).is_none() {
            break;
        }
        if exports.len() < MAX_EXPORTS {
            exports.push(name);
        }
    }
}

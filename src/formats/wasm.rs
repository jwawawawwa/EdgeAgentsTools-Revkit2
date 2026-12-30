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

/// Rich structured metadata extracted from a WebAssembly (WASM) binary module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmRichInfo {
    pub imports: Vec<String>,
    pub exports: Vec<(String, String, u32)>,
    pub func_names: Vec<(u32, String)>,
    pub data_strings: Vec<(u64, String)>,
    pub func_count: u32,
    pub imported_funcs: u32,
    pub code_bodies: Vec<(u32, Vec<u8>)>,
}

fn read_sleb_i64(data: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift: u32 = 0;
    let mut byte = 0u8;
    for _ in 0..10 {
        byte = *data.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7f) as i64) << shift;
        }
        shift += 7;
        if (byte & 0x80) == 0 {
            break;
        }
    }
    if (byte & 0x80) != 0 {
        return None;
    }
    if shift < 64 && (byte & 0x40) != 0 {
        result |= !0i64 << shift;
    }
    Some(result)
}

fn parse_wasm_rich_imports(sec: &[u8], imports: &mut Vec<String>, imported_funcs: &mut u32) {
    let mut pos = 0;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for _ in 0..count.min(4096) {
        let Some(module) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        let Some(field) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        let Some(&kind) = sec.get(pos) else {
            break;
        };
        pos += 1;
        match kind {
            0x00 => {
                if read_leb_u32(sec, &mut pos).is_none() {
                    break;
                }
                *imported_funcs = imported_funcs.saturating_add(1);
            }
            0x01 => {
                pos = pos.saturating_add(1);
                if !skip_limits(sec, &mut pos) {
                    break;
                }
            }
            0x02 => {
                if !skip_limits(sec, &mut pos) {
                    break;
                }
            }
            0x03 => {
                pos = pos.saturating_add(2);
            }
            0x04 => {
                pos = pos.saturating_add(1);
                if read_leb_u32(sec, &mut pos).is_none() {
                    break;
                }
            }
            _ => break,
        }
        if imports.len() < MAX_IMPORTS {
            imports.push(format!("{}.{}", module, field));
        }
    }
}

fn parse_wasm_rich_exports(sec: &[u8], exports: &mut Vec<(String, String, u32)>) {
    let mut pos = 0;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for _ in 0..count.min(4096) {
        let Some(name) = read_wasm_str(sec, &mut pos) else {
            break;
        };
        let Some(&kind_byte) = sec.get(pos) else {
            break;
        };
        pos += 1;
        let Some(idx) = read_leb_u32(sec, &mut pos) else {
            break;
        };
        let kind = match kind_byte {
            0x00 => "func".to_string(),
            0x01 => "table".to_string(),
            0x02 => "memory".to_string(),
            0x03 => "global".to_string(),
            0x04 => "tag".to_string(),
            other => format!("kind_{}", other),
        };
        if exports.len() < MAX_EXPORTS {
            exports.push((name, kind, idx));
        }
    }
}

fn parse_wasm_name_section(payload: &[u8], func_names: &mut Vec<(u32, String)>) {
    let mut pos = 0;
    while pos < payload.len() {
        let sub_id = payload[pos];
        pos += 1;
        let Some(sub_len) = read_leb_u32(payload, &mut pos) else {
            break;
        };
        let Some(sub_end) = pos.checked_add(sub_len as usize) else {
            break;
        };
        let Some(sub_bytes) = payload.get(pos..sub_end) else {
            break;
        };
        if sub_id == 1 {
            let mut npos = 0;
            if let Some(count) = read_leb_u32(sub_bytes, &mut npos) {
                for _ in 0..count.min(16_384) {
                    let Some(idx) = read_leb_u32(sub_bytes, &mut npos) else {
                        break;
                    };
                    let Some(name) = read_wasm_str(sub_bytes, &mut npos) else {
                        break;
                    };
                    func_names.push((idx, name));
                }
            }
        }
        pos = sub_end;
    }
}

fn parse_wasm_offset_expr(sec: &[u8], pos: &mut usize) -> Option<Option<u64>> {
    let &op = sec.get(*pos)?;
    *pos += 1;
    let addr = match op {
        0x41 => {
            // i32.const
            let val = read_sleb_i64(sec, pos)? as i32;
            Some(val as u32 as u64)
        }
        0x42 => {
            // i64.const
            let val = read_sleb_i64(sec, pos)?;
            Some(val as u64)
        }
        0x23 => {
            // global.get
            read_leb_u32(sec, pos)?;
            None
        }
        _ => None,
    };
    // Advance until `end` opcode (0x0b), bounded to avoid runaway on malformed input.
    let mut steps = 0usize;
    while *pos < sec.len() && steps < 32 {
        let b = sec[*pos];
        *pos += 1;
        steps += 1;
        if b == 0x0b {
            return Some(addr);
        }
    }
    None
}

fn extract_printable_runs(bytes: &[u8], base_offset: u64, out: &mut Vec<(u64, String)>) {
    const MIN_LEN: usize = 4;
    const MAX_STRINGS: usize = 512;
    let push_run = |s: usize, end: usize, out: &mut Vec<(u64, String)>| {
        if end.saturating_sub(s) >= MIN_LEN && out.len() < MAX_STRINGS {
            let capped_end = (s + 4096).min(end);
            let text = String::from_utf8_lossy(&bytes[s..capped_end]).into_owned();
            out.push((base_offset.saturating_add(s as u64), text));
        }
    };
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        let is_printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if is_printable {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            push_run(s, idx, out);
        }
    }
    if let Some(s) = start {
        push_run(s, bytes.len(), out);
    }
}

fn parse_wasm_data_section(
    sec: &[u8],
    sec_file_start: u64,
    data_strings: &mut Vec<(u64, String)>,
) {
    let mut pos = 0;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for _ in 0..count.min(4096) {
        let Some(mode) = read_leb_u32(sec, &mut pos) else {
            break;
        };
        let mem_base: Option<u64> = match mode {
            0 => {
                let Some(addr) = parse_wasm_offset_expr(sec, &mut pos) else {
                    break;
                };
                addr
            }
            1 => None,
            2 => {
                if read_leb_u32(sec, &mut pos).is_none() {
                    break;
                }
                let Some(addr) = parse_wasm_offset_expr(sec, &mut pos) else {
                    break;
                };
                addr
            }
            _ => break,
        };
        let Some(seg_len) = read_leb_u32(sec, &mut pos) else {
            break;
        };
        let Some(seg_end) = pos.checked_add(seg_len as usize) else {
            break;
        };
        let Some(seg_bytes) = sec.get(pos..seg_end) else {
            break;
        };
        let base_offset = mem_base.unwrap_or_else(|| sec_file_start.saturating_add(pos as u64));
        extract_printable_runs(seg_bytes, base_offset, data_strings);
        pos = seg_end;
    }
}

fn parse_wasm_code_section(sec: &[u8], imported_funcs: u32, out: &mut Vec<(u32, Vec<u8>)>) {
    let mut pos = 0usize;
    let Some(count) = read_leb_u32(sec, &mut pos) else {
        return;
    };
    for i in 0..count.min(4096) {
        let Some(body_sz) = read_leb_u32(sec, &mut pos) else {
            break;
        };
        let end = match pos.checked_add(body_sz as usize) {
            Some(e) if e <= sec.len() => e,
            _ => break,
        };
        out.push((imported_funcs.saturating_add(i), sec[pos..end].to_vec()));
        pos = end;
    }
}

/// Parse rich WebAssembly metadata: imports, exports, `name` function symbols, code bodies, and data strings.
pub fn parse_wasm_rich(data: &[u8]) -> Option<WasmRichInfo> {
    if data.len() < 8 || &data[0..4] != b"\x00asm" {
        return None;
    }

    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut func_names = Vec::new();
    let mut data_strings = Vec::new();
    let mut code_bodies = Vec::new();
    let mut imported_funcs: u32 = 0;
    let mut defined_funcs: u32 = 0;

    let mut pos = 8usize;
    while pos < data.len() {
        let sec_id = data[pos];
        pos += 1;
        let Some(sec_len) = read_leb_u32(data, &mut pos) else {
            break;
        };
        let sec_start = pos;
        let Some(sec_end) = sec_start.checked_add(sec_len as usize) else {
            break;
        };
        let Some(sec_bytes) = data.get(sec_start..sec_end) else {
            break;
        };

        match sec_id {
            0 => {
                let mut cpos = 0;
                if let Some(cname) = read_wasm_str(sec_bytes, &mut cpos) {
                    if cname == "name" && cpos <= sec_bytes.len() {
                        parse_wasm_name_section(&sec_bytes[cpos..], &mut func_names);
                    }
                }
            }
            2 => {
                parse_wasm_rich_imports(sec_bytes, &mut imports, &mut imported_funcs);
            }
            3 => {
                let mut fpos = 0;
                if let Some(cnt) = read_leb_u32(sec_bytes, &mut fpos) {
                    defined_funcs = cnt;
                }
            }
            7 => {
                parse_wasm_rich_exports(sec_bytes, &mut exports);
            }
            10 => {
                parse_wasm_code_section(sec_bytes, imported_funcs, &mut code_bodies);
            }
            11 => {
                parse_wasm_data_section(sec_bytes, sec_start as u64, &mut data_strings);
            }
            _ => {}
        }

        pos = sec_end;
    }

    Some(WasmRichInfo {
        imports,
        exports,
        func_names,
        data_strings,
        func_count: imported_funcs.saturating_add(defined_funcs),
        imported_funcs,
        code_bodies,
    })
}

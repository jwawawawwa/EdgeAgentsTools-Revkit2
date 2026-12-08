//! Safe, zero-copy PE32 / PE32+ (Windows .exe/.dll/.sys) parser.

use crate::formats::{
    read_cstr, FormatInfo, ImportEntry, ParsedBinary, SectionInfo, MAX_EXPORTS, MAX_IMPORTS,
};

#[inline]
fn u16_le(d: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = d.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

#[inline]
fn u32_le(d: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

#[inline]
fn u64_le(d: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = d.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

struct PeSecMap {
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

fn rva_to_offset(rva: u32, secs: &[PeSecMap]) -> Option<usize> {
    for s in secs {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let delta = rva - s.va;
            if delta < s.raw_size {
                return Some((s.raw_ptr as usize).saturating_add(delta as usize));
            }
        }
    }
    None
}

pub fn parse_pe(data: &[u8]) -> Option<ParsedBinary> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32_le(data, 0x3c)? as usize;
    if e_lfanew + 24 > data.len() || data.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }

    let mut warnings = Vec::new();
    let coff = e_lfanew + 4;
    let machine = u16_le(data, coff)?;
    let num_sections = u16_le(data, coff + 2)? as usize;
    let opt_header_size = u16_le(data, coff + 16)? as usize;
    let characteristics = u16_le(data, coff + 18)?;

    let arch = match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "arm",
        0xaa64 => "aarch64",
        0x5032 => "riscv32",
        0x5064 => "riscv64",
        _ => "unknown",
    };

    let is_dll = (characteristics & 0x2000) != 0;
    let opt_off = coff + 20;
    let magic = u16_le(data, opt_off).unwrap_or(0);
    let is_pe64 = magic == 0x020b;
    let bitness = match magic {
        0x010b => Some(32),
        0x020b => Some(64),
        _ => None,
    };

    let entry_point = u32_le(data, opt_off + 16).map(|v| v as u64);
    let dll_chars = if opt_header_size >= 72 {
        u16_le(data, opt_off + 70).unwrap_or(0)
    } else {
        0
    };

    let mitigations = vec![
        ("aslr".to_string(), (dll_chars & 0x0040) != 0),
        ("high_entropy_va".to_string(), (dll_chars & 0x0020) != 0),
        ("dep_nx".to_string(), (dll_chars & 0x0100) != 0),
        ("no_seh".to_string(), (dll_chars & 0x0400) != 0),
        ("cfg".to_string(), (dll_chars & 0x4000) != 0),
    ];

    let subtype = match (is_pe64, is_dll) {
        (true, true) => "PE32+ DLL",
        (true, false) => "PE32+ Executable",
        (false, true) => "PE32 DLL",
        (false, false) => "PE32 Executable",
    };

    // Data directories start at opt_off + 96 (PE32) or opt_off + 112 (PE32+)
    let dd_off = opt_off + if is_pe64 { 112 } else { 96 };
    let num_rva = if opt_header_size >= if is_pe64 { 112 } else { 96 } {
        u32_le(data, dd_off - 4).unwrap_or(0).min(16) as usize
    } else {
        0
    };

    let export_rva = if num_rva >= 1 {
        u32_le(data, dd_off).unwrap_or(0)
    } else {
        0
    };
    let import_rva = if num_rva >= 2 {
        u32_le(data, dd_off + 8).unwrap_or(0)
    } else {
        0
    };

    let sec_table_off = opt_off.saturating_add(opt_header_size);
    let mut sections = Vec::new();
    let mut sec_maps = Vec::new();
    let sec_cap = num_sections.min(128);

    for i in 0..sec_cap {
        let so = sec_table_off.saturating_add(i * 40);
        if so + 40 > data.len() {
            warnings.push("PE section table truncated".to_string());
            break;
        }
        let raw_name = &data[so..so + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let vsize = u32_le(data, so + 8).unwrap_or(0);
        let va = u32_le(data, so + 12).unwrap_or(0);
        let raw_size = u32_le(data, so + 16).unwrap_or(0);
        let raw_ptr = u32_le(data, so + 20).unwrap_or(0);
        let chars = u32_le(data, so + 36).unwrap_or(0);

        let r = if (chars & 0x4000_0000) != 0 { 'r' } else { '-' };
        let w = if (chars & 0x8000_0000) != 0 { 'w' } else { '-' };
        let x = if (chars & 0x2000_0000) != 0 { 'x' } else { '-' };

        sec_maps.push(PeSecMap {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });

        sections.push(SectionInfo {
            name: if name.is_empty() {
                format!("sec_{}", i)
            } else {
                name
            },
            offset: raw_ptr as u64,
            size: raw_size as u64,
            virtual_address: va as u64,
            virtual_size: vsize as u64,
            permissions: format!("{}{}{}", r, w, x),
            entropy: 0.0,
            flags: Vec::new(),
        });
    }

    // Parse Imports
    let mut imports = Vec::new();
    if import_rva != 0 {
        if let Some(mut desc_off) = rva_to_offset(import_rva, &sec_maps) {
            for _ in 0..256 {
                if desc_off + 20 > data.len() {
                    break;
                }
                let orig_first_thunk = u32_le(data, desc_off).unwrap_or(0);
                let name_rva = u32_le(data, desc_off + 12).unwrap_or(0);
                let first_thunk = u32_le(data, desc_off + 16).unwrap_or(0);
                if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let dll_name = rva_to_offset(name_rva, &sec_maps)
                    .map(|o| read_cstr(data, o, 256))
                    .unwrap_or_default();

                let thunk_rva = if orig_first_thunk != 0 {
                    orig_first_thunk
                } else {
                    first_thunk
                };
                if let Some(mut toff) = rva_to_offset(thunk_rva, &sec_maps) {
                    let step = if is_pe64 { 8 } else { 4 };
                    for _ in 0..512 {
                        if imports.len() >= MAX_IMPORTS || toff + step > data.len() {
                            break;
                        }
                        let val = if is_pe64 {
                            u64_le(data, toff).unwrap_or(0)
                        } else {
                            u32_le(data, toff).unwrap_or(0) as u64
                        };
                        if val == 0 {
                            break;
                        }
                        let is_ord = if is_pe64 {
                            (val & (1u64 << 63)) != 0
                        } else {
                            (val & (1u64 << 31)) != 0
                        };
                        let sym = if is_ord {
                            format!("ordinal#{}", val & 0xffff)
                        } else if let Some(hint_off) = rva_to_offset(val as u32, &sec_maps) {
                            read_cstr(data, hint_off + 2, 256)
                        } else {
                            String::new()
                        };
                        if !sym.is_empty() {
                            imports.push(ImportEntry {
                                library: dll_name.clone(),
                                symbol: sym,
                            });
                        }
                        toff += step;
                    }
                } else if !dll_name.is_empty() && imports.len() < MAX_IMPORTS {
                    imports.push(ImportEntry {
                        library: dll_name,
                        symbol: "*".to_string(),
                    });
                }
                desc_off += 20;
            }
        }
    }

    // Parse Exports
    let mut exports = Vec::new();
    if export_rva != 0 {
        if let Some(exp_off) = rva_to_offset(export_rva, &sec_maps) {
            if exp_off + 40 <= data.len() {
                let num_names = u32_le(data, exp_off + 24).unwrap_or(0).min(MAX_EXPORTS as u32);
                let names_rva = u32_le(data, exp_off + 32).unwrap_or(0);
                if let Some(names_off) = rva_to_offset(names_rva, &sec_maps) {
                    for i in 0..num_names as usize {
                        let ptr_off = names_off.saturating_add(i * 4);
                        if let Some(name_rva) = u32_le(data, ptr_off) {
                            if let Some(no) = rva_to_offset(name_rva, &sec_maps) {
                                let name = read_cstr(data, no, 256);
                                if !name.is_empty() {
                                    exports.push(name);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Some(ParsedBinary {
        format: FormatInfo {
            kind: "PE".to_string(),
            architecture: arch.to_string(),
            bitness,
            endianness: Some("little".to_string()),
            entry_point,
            subtype: subtype.to_string(),
            mitigations,
            imports,
            exports,
            symbols: Vec::new(),
            archive_entries: Vec::new(),
            warnings,
        },
        sections,
    })
}

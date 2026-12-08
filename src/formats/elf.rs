//! Safe, zero-copy ELF32/ELF64 (LE/BE) parser.

use crate::formats::{
    read_cstr, FormatInfo, ImportEntry, ParsedBinary, SectionInfo, MAX_EXPORTS, MAX_IMPORTS,
    MAX_SYMBOLS,
};

#[inline]
fn r_u16(d: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = d.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

#[inline]
fn r_u32(d: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

#[inline]
fn r_u64(d: &[u8], off: usize, le: bool) -> Option<u64> {
    let b: [u8; 8] = d.get(off..off + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    })
}

pub fn parse_elf(data: &[u8]) -> ParsedBinary {
    let mut warnings = Vec::new();
    if data.len() < 52 {
        warnings.push("Truncated ELF header".to_string());
        return fallback_elf(warnings);
    }

    let class = data[4]; // 1 = 32-bit, 2 = 64-bit
    let ei_data = data[5]; // 1 = LE, 2 = BE
    let is_64 = class == 2;
    let le = ei_data != 2;

    if class != 1 && class != 2 {
        warnings.push(format!("Unknown ELF class {}", class));
        return fallback_elf(warnings);
    }
    if is_64 && data.len() < 64 {
        warnings.push("Truncated ELF64 header".to_string());
        return fallback_elf(warnings);
    }

    let e_type = r_u16(data, 16, le).unwrap_or(0);
    let e_machine = r_u16(data, 18, le).unwrap_or(0);

    let (e_entry, e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) =
        if is_64 {
            (
                r_u64(data, 24, le).unwrap_or(0),
                r_u64(data, 32, le).unwrap_or(0),
                r_u64(data, 40, le).unwrap_or(0),
                r_u16(data, 54, le).unwrap_or(0) as usize,
                r_u16(data, 56, le).unwrap_or(0) as usize,
                r_u16(data, 58, le).unwrap_or(0) as usize,
                r_u16(data, 60, le).unwrap_or(0) as usize,
                r_u16(data, 62, le).unwrap_or(0) as usize,
            )
        } else {
            (
                r_u32(data, 24, le).unwrap_or(0) as u64,
                r_u32(data, 28, le).unwrap_or(0) as u64,
                r_u32(data, 32, le).unwrap_or(0) as u64,
                r_u16(data, 42, le).unwrap_or(0) as usize,
                r_u16(data, 44, le).unwrap_or(0) as usize,
                r_u16(data, 46, le).unwrap_or(0) as usize,
                r_u16(data, 48, le).unwrap_or(0) as usize,
                r_u16(data, 50, le).unwrap_or(0) as usize,
            )
        };

    let subtype = match e_type {
        1 => "ET_REL (Relocatable)",
        2 => "ET_EXEC (Executable)",
        3 => "ET_DYN (Shared/PIE)",
        4 => "ET_CORE (Core)",
        _ => "ET_UNKNOWN",
    };

    let arch = match e_machine {
        0x03 => "x86",
        0x08 => "mips",
        0x14 => "powerpc",
        0x15 => "powerpc64",
        0x28 => "arm",
        0x3e => "x86_64",
        0xb7 => "aarch64",
        0xf3 => "riscv",
        0xf7 => "bpf",
        _ => "unknown",
    };

    // Check program headers for NX (PT_GNU_STACK) and RELRO (PT_GNU_RELRO)
    let mut nx_enabled = true;
    let mut has_relro = false;
    if e_phoff > 0 && e_phentsize >= 32 {
        let ph_cap = e_phnum.min(256);
        for i in 0..ph_cap {
            let off = (e_phoff as usize).saturating_add(i.saturating_mul(e_phentsize));
            if off + e_phentsize > data.len() {
                break;
            }
            let p_type = r_u32(data, off, le).unwrap_or(0);
            let p_flags = if is_64 {
                r_u32(data, off + 4, le).unwrap_or(0)
            } else {
                r_u32(data, off + 24, le).unwrap_or(0)
            };
            if p_type == 0x6474e551 {
                // PT_GNU_STACK
                nx_enabled = (p_flags & 0x1) == 0;
            } else if p_type == 0x6474e552 {
                // PT_GNU_RELRO
                has_relro = true;
            }
        }
    }

    let mitigations = vec![
        ("pie".to_string(), e_type == 3),
        ("nx".to_string(), nx_enabled),
        ("relro".to_string(), has_relro),
    ];

    // Parse raw section header entries
    #[derive(Clone)]
    struct RawSh {
        name_off: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
        sh_entsize: u64,
    }

    let mut raw_sections = Vec::new();
    let min_sh = if is_64 { 64 } else { 40 };
    if e_shoff > 0 && e_shentsize >= min_sh && e_shnum > 0 {
        let sh_cap = e_shnum.min(512);
        for i in 0..sh_cap {
            let off = (e_shoff as usize).saturating_add(i.saturating_mul(e_shentsize));
            if off + min_sh > data.len() {
                warnings.push("Section header table extends past EOF".to_string());
                break;
            }
            let sh = if is_64 {
                RawSh {
                    name_off: r_u32(data, off, le).unwrap_or(0),
                    sh_type: r_u32(data, off + 4, le).unwrap_or(0),
                    sh_flags: r_u64(data, off + 8, le).unwrap_or(0),
                    sh_addr: r_u64(data, off + 16, le).unwrap_or(0),
                    sh_offset: r_u64(data, off + 24, le).unwrap_or(0),
                    sh_size: r_u64(data, off + 32, le).unwrap_or(0),
                    sh_link: r_u32(data, off + 40, le).unwrap_or(0),
                    sh_entsize: r_u64(data, off + 56, le).unwrap_or(0),
                }
            } else {
                RawSh {
                    name_off: r_u32(data, off, le).unwrap_or(0),
                    sh_type: r_u32(data, off + 4, le).unwrap_or(0),
                    sh_flags: r_u32(data, off + 8, le).unwrap_or(0) as u64,
                    sh_addr: r_u32(data, off + 12, le).unwrap_or(0) as u64,
                    sh_offset: r_u32(data, off + 16, le).unwrap_or(0) as u64,
                    sh_size: r_u32(data, off + 20, le).unwrap_or(0) as u64,
                    sh_link: r_u32(data, off + 24, le).unwrap_or(0),
                    sh_entsize: r_u32(data, off + 36, le).unwrap_or(0) as u64,
                }
            };
            raw_sections.push(sh);
        }
    }

    let shstrtab: &[u8] = raw_sections
        .get(e_shstrndx)
        .and_then(|s| {
            let start = s.sh_offset as usize;
            let end = start.checked_add(s.sh_size as usize)?;
            data.get(start..end)
        })
        .unwrap_or(&[]);

    let mut sections = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut symbols = Vec::new();
    let mut needed_libs = Vec::new();

    for sh in &raw_sections {
        if sh.sh_type == 0 {
            continue;
        }
        let name = read_cstr(shstrtab, sh.name_off as usize, 128);
        let r = if (sh.sh_flags & 0x2) != 0 { 'r' } else { '-' };
        let w = if (sh.sh_flags & 0x1) != 0 { 'w' } else { '-' };
        let x = if (sh.sh_flags & 0x4) != 0 { 'x' } else { '-' };
        let perms = format!("{}{}{}", r, w, x);

        let file_size = if sh.sh_type == 8 { 0 } else { sh.sh_size }; // SHT_NOBITS
        sections.push(SectionInfo {
            name: if name.is_empty() {
                format!("section_0x{:x}", sh.sh_offset)
            } else {
                name
            },
            offset: sh.sh_offset,
            size: file_size,
            virtual_address: sh.sh_addr,
            virtual_size: sh.sh_size,
            permissions: perms,
            entropy: 0.0,
            flags: Vec::new(),
        });

        // Parse SHT_DYNAMIC (6) for DT_NEEDED (tag == 1)
        if sh.sh_type == 6 {
            let strtab = raw_sections
                .get(sh.sh_link as usize)
                .and_then(|s| {
                    let st = s.sh_offset as usize;
                    data.get(st..st.checked_add(s.sh_size as usize)?)
                })
                .unwrap_or(&[]);
            let entsize = if sh.sh_entsize > 0 {
                sh.sh_entsize as usize
            } else if is_64 {
                16
            } else {
                8
            };
            let start = sh.sh_offset as usize;
            let count = (sh.sh_size as usize / entsize.max(1)).min(512);
            for idx in 0..count {
                let eo = start.saturating_add(idx * entsize);
                if eo + entsize > data.len() {
                    break;
                }
                let (tag, val) = if is_64 {
                    (
                        r_u64(data, eo, le).unwrap_or(0),
                        r_u64(data, eo + 8, le).unwrap_or(0),
                    )
                } else {
                    (
                        r_u32(data, eo, le).unwrap_or(0) as u64,
                        r_u32(data, eo + 4, le).unwrap_or(0) as u64,
                    )
                };
                if tag == 0 {
                    break;
                }
                if tag == 1 {
                    let lib = read_cstr(strtab, val as usize, 256);
                    if !lib.is_empty() && needed_libs.len() < 128 {
                        needed_libs.push(lib);
                    }
                }
            }
        }

        // Parse SHT_DYNSYM (11) and SHT_SYMTAB (2)
        if sh.sh_type == 11 || sh.sh_type == 2 {
            let strtab = raw_sections
                .get(sh.sh_link as usize)
                .and_then(|s| {
                    let st = s.sh_offset as usize;
                    data.get(st..st.checked_add(s.sh_size as usize)?)
                })
                .unwrap_or(&[]);
            let entsize = if sh.sh_entsize > 0 {
                sh.sh_entsize as usize
            } else if is_64 {
                24
            } else {
                16
            };
            let start = sh.sh_offset as usize;
            let count = (sh.sh_size as usize / entsize.max(1)).min(4096);
            for idx in 0..count {
                let eo = start.saturating_add(idx * entsize);
                if eo + entsize > data.len() {
                    break;
                }
                let (st_name, st_info, st_shndx) = if is_64 {
                    (
                        r_u32(data, eo, le).unwrap_or(0),
                        data.get(eo + 4).copied().unwrap_or(0),
                        r_u16(data, eo + 6, le).unwrap_or(0),
                    )
                } else {
                    (
                        r_u32(data, eo, le).unwrap_or(0),
                        data.get(eo + 12).copied().unwrap_or(0),
                        r_u16(data, eo + 14, le).unwrap_or(0),
                    )
                };
                if st_name == 0 {
                    continue;
                }
                let sym_name = read_cstr(strtab, st_name as usize, 256);
                if sym_name.is_empty() {
                    continue;
                }
                let bind = st_info >> 4;
                if sh.sh_type == 11 {
                    if st_shndx == 0 {
                        if imports.len() < MAX_IMPORTS {
                            imports.push(ImportEntry {
                                library: "dynamic".to_string(),
                                symbol: sym_name,
                            });
                        }
                    } else if (bind == 1 || bind == 2) && exports.len() < MAX_EXPORTS {
                        exports.push(sym_name);
                    }
                } else if symbols.len() < MAX_SYMBOLS {
                    symbols.push(sym_name);
                }
            }
        }
    }

    // Add DT_NEEDED libraries as library-level import entries if not already obvious
    for lib in needed_libs {
        if imports.len() < MAX_IMPORTS {
            imports.push(ImportEntry {
                library: lib,
                symbol: "*".to_string(),
            });
        }
    }

    ParsedBinary {
        format: FormatInfo {
            kind: "ELF".to_string(),
            architecture: arch.to_string(),
            bitness: Some(if is_64 { 64 } else { 32 }),
            endianness: Some(if le { "little" } else { "big" }.to_string()),
            entry_point: Some(e_entry),
            subtype: subtype.to_string(),
            mitigations,
            imports,
            exports,
            symbols,
            archive_entries: Vec::new(),
            warnings,
        },
        sections,
    }
}

fn fallback_elf(warnings: Vec<String>) -> ParsedBinary {
    ParsedBinary {
        format: FormatInfo {
            kind: "ELF".to_string(),
            architecture: "unknown".to_string(),
            bitness: None,
            endianness: None,
            entry_point: None,
            subtype: "ELF (malformed)".to_string(),
            mitigations: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            archive_entries: Vec::new(),
            warnings,
        },
        sections: Vec::new(),
    }
}

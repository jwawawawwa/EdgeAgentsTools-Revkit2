//! Compact x86/x86_64 entry-point instruction previewer and formatted Hex+ASCII dump generator.

use crate::formats::{FormatInfo, SectionInfo};

#[derive(Debug, Clone)]
pub struct HexLine {
    pub offset: u64,
    pub offset_hex: String,
    pub hex: String,
    pub ascii: String,
}

#[derive(Debug, Clone)]
pub struct HexDumpView {
    pub offset: u64,
    pub length: usize,
    pub lines: Vec<HexLine>,
}

#[derive(Debug, Clone)]
pub struct DisasmInsn {
    pub offset: u64,
    pub address: u64,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Debug, Clone)]
pub struct DisasmPreview {
    pub architecture: String,
    pub start_offset: u64,
    pub start_address: u64,
    pub instructions: Vec<DisasmInsn>,
}

pub fn format_hexdump(data: &[u8], offset: u64, len: usize) -> HexDumpView {
    let start = (offset as usize).min(data.len());
    let capped_len = len.min(4096).min(data.len().saturating_sub(start));
    let slice = &data[start..start + capped_len];

    let mut lines = Vec::with_capacity((capped_len + 15) / 16);
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let row_off = (start + row_idx * 16) as u64;
        let mut hex = String::with_capacity(48);
        let mut ascii = String::with_capacity(16);
        for (i, &b) in chunk.iter().enumerate() {
            if i > 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{:02x}", b));
            ascii.push(if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        lines.push(HexLine {
            offset: row_off,
            offset_hex: format!("0x{:08x}", row_off),
            hex,
            ascii,
        });
    }

    HexDumpView {
        offset: start as u64,
        length: capped_len,
        lines,
    }
}

pub fn resolve_entry_file_offset(
    format: &FormatInfo,
    sections: &[SectionInfo],
    data_len: usize,
) -> (u64, u64) {
    if let Some(ep) = format.entry_point {
        for s in sections {
            let span = s.virtual_size.max(s.size);
            if ep >= s.virtual_address && ep < s.virtual_address.saturating_add(span) {
                let delta = ep - s.virtual_address;
                let file_off = s.offset.saturating_add(delta);
                if (file_off as usize) < data_len {
                    return (file_off, ep);
                }
            }
        }
    }
    // Fallback to first executable section
    for s in sections {
        if s.permissions.contains('x') && (s.offset as usize) < data_len && s.size > 0 {
            return (s.offset, s.virtual_address);
        }
    }
    (0, 0)
}

pub fn preview_entry_disasm(
    data: &[u8],
    format: &FormatInfo,
    sections: &[SectionInfo],
    max_insns: usize,
) -> DisasmPreview {
    let (start_off, start_va) = resolve_entry_file_offset(format, sections, data.len());
    if !matches!(format.architecture.as_str(), "x86" | "x86_64") || (start_off as usize) >= data.len() {
        return DisasmPreview {
            architecture: format.architecture.clone(),
            start_offset: start_off,
            start_address: start_va,
            instructions: Vec::new(),
        };
    }

    let is_64 = format.bitness == Some(64) || format.architecture == "x86_64";
    let mut pos = start_off as usize;
    let mut insns = Vec::with_capacity(max_insns);

    while pos < data.len() && insns.len() < max_insns {
        let va = start_va.saturating_add((pos as u64) - start_off);
        let (len, mnem, ops) = decode_one_x86(&data[pos..], va, is_64);
        let step = len.max(1).min(data.len() - pos);
        let bytes = data[pos..pos + step]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        insns.push(DisasmInsn {
            offset: pos as u64,
            address: va,
            bytes,
            mnemonic: mnem,
            operands: ops,
        });
        pos += step;
    }

    DisasmPreview {
        architecture: format.architecture.clone(),
        start_offset: start_off,
        start_address: start_va,
        instructions: insns,
    }
}

const REGS64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
const REGS32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

fn reg_name(idx: usize, is_64: bool) -> &'static str {
    if is_64 {
        REGS64[idx & 0xf]
    } else {
        REGS32[idx & 0x7]
    }
}

fn decode_one_x86(s: &[u8], va: u64, is_64: bool) -> (usize, String, String) {
    if s.is_empty() {
        return (1, "db".into(), "0x00".into());
    }
    // endbr64 / endbr32
    if s.len() >= 4 && s[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] {
        return (4, "endbr64".into(), String::new());
    }
    if s.len() >= 4 && s[0..4] == [0xf3, 0x0f, 0x1e, 0xfb] {
        return (4, "endbr32".into(), String::new());
    }

    let mut idx = 0usize;
    let mut rex = 0u8;
    if is_64 && (0x40..=0x4f).contains(&s[0]) && s.len() >= 2 {
        rex = s[0];
        idx = 1;
    }
    let rex_w = (rex & 0x08) != 0;
    let rex_r = ((rex & 0x04) >> 2) as usize;
    let rex_b = (rex & 0x01) as usize;
    let op_is_64 = is_64 && rex_w;
    let op = s[idx];

    match op {
        0x90 => (idx + 1, "nop".into(), String::new()),
        0xc3 => (idx + 1, "ret".into(), String::new()),
        0xc9 => (idx + 1, "leave".into(), String::new()),
        0xcc => (idx + 1, "int3".into(), String::new()),
        0x50..=0x57 => {
            let r = ((op - 0x50) as usize) | (rex_b << 3);
            (idx + 1, "push".into(), reg_name(r, is_64).into())
        }
        0x58..=0x5f => {
            let r = ((op - 0x58) as usize) | (rex_b << 3);
            (idx + 1, "pop".into(), reg_name(r, is_64).into())
        }
        0xe8 if s.len() >= idx + 5 => {
            let rel = i32::from_le_bytes(s[idx + 1..idx + 5].try_into().unwrap()) as i64;
            let target = (va as i64).wrapping_add((idx + 5) as i64).wrapping_add(rel) as u64;
            (idx + 5, "call".into(), format!("0x{:x}", target))
        }
        0xe9 if s.len() >= idx + 5 => {
            let rel = i32::from_le_bytes(s[idx + 1..idx + 5].try_into().unwrap()) as i64;
            let target = (va as i64).wrapping_add((idx + 5) as i64).wrapping_add(rel) as u64;
            (idx + 5, "jmp".into(), format!("0x{:x}", target))
        }
        0xeb if s.len() >= idx + 2 => {
            let rel = (s[idx + 1] as i8) as i64;
            let target = (va as i64).wrapping_add((idx + 2) as i64).wrapping_add(rel) as u64;
            (idx + 2, "jmp".into(), format!("0x{:x}", target))
        }
        0x70..=0x7f if s.len() >= idx + 2 => {
            let cc = jcc_name(op & 0x0f);
            let rel = (s[idx + 1] as i8) as i64;
            let target = (va as i64).wrapping_add((idx + 2) as i64).wrapping_add(rel) as u64;
            (idx + 2, cc.into(), format!("0x{:x}", target))
        }
        0xb8..=0xbf => {
            let r = ((op - 0xb8) as usize) | (rex_b << 3);
            if op_is_64 && s.len() >= idx + 9 {
                let imm = u64::from_le_bytes(s[idx + 1..idx + 9].try_into().unwrap());
                (idx + 9, "mov".into(), format!("{}, 0x{:x}", reg_name(r, true), imm))
            } else if s.len() >= idx + 5 {
                let imm = u32::from_le_bytes(s[idx + 1..idx + 5].try_into().unwrap());
                (idx + 5, "mov".into(), format!("{}, 0x{:x}", reg_name(r, false), imm))
            } else {
                (1, "db".into(), format!("0x{:02x}", s[0]))
            }
        }
        // mov r/m, r (0x89), xor r/m, r (0x31), cmp r/m, r (0x39), test r/m, r (0x85)
        0x89 | 0x31 | 0x39 | 0x85 if s.len() >= idx + 2 && (s[idx + 1] & 0xc0) == 0xc0 => {
            let modrm = s[idx + 1];
            let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
            let rm = ((modrm & 7) as usize) | (rex_b << 3);
            let mnem = match op {
                0x89 => "mov",
                0x31 => "xor",
                0x39 => "cmp",
                _ => "test",
            };
            (
                idx + 2,
                mnem.into(),
                format!("{}, {}", reg_name(rm, op_is_64), reg_name(reg, op_is_64)),
            )
        }
        // sub/add/cmp r, imm8 (0x83 /0, /5, /7 with mod=11)
        0x83 if s.len() >= idx + 3 && (s[idx + 1] & 0xc0) == 0xc0 => {
            let modrm = s[idx + 1];
            let ext = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | (rex_b << 3);
            let imm = s[idx + 2];
            let mnem = match ext {
                0 => "add",
                4 => "and",
                5 => "sub",
                7 => "cmp",
                _ => "alu",
            };
            (
                idx + 3,
                mnem.into(),
                format!("{}, 0x{:x}", reg_name(rm, op_is_64), imm),
            )
        }
        // sub/add r, imm32 (0x81 with mod=11)
        0x81 if s.len() >= idx + 6 && (s[idx + 1] & 0xc0) == 0xc0 => {
            let modrm = s[idx + 1];
            let ext = (modrm >> 3) & 7;
            let rm = ((modrm & 7) as usize) | (rex_b << 3);
            let imm = u32::from_le_bytes(s[idx + 2..idx + 6].try_into().unwrap());
            let mnem = match ext {
                0 => "add",
                5 => "sub",
                7 => "cmp",
                _ => "alu",
            };
            (
                idx + 6,
                mnem.into(),
                format!("{}, 0x{:x}", reg_name(rm, op_is_64), imm),
            )
        }
        // lea reg, [rip + disp32] (0x8d mod=00 rm=101)
        0x8d if is_64 && s.len() >= idx + 6 && (s[idx + 1] & 0xc7) == 0x05 => {
            let modrm = s[idx + 1];
            let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
            let disp = i32::from_le_bytes(s[idx + 2..idx + 6].try_into().unwrap()) as i64;
            let target = (va as i64).wrapping_add((idx + 6) as i64).wrapping_add(disp) as u64;
            (
                idx + 6,
                "lea".into(),
                format!("{}, [rip+0x{:x}] ; 0x{:x}", reg_name(reg, op_is_64), disp, target),
            )
        }
        // Two-byte 0x0f opcodes
        0x0f if s.len() >= idx + 2 => match s[idx + 1] {
            0x05 => (idx + 2, "syscall".into(), String::new()),
            0x31 => (idx + 2, "rdtsc".into(), String::new()),
            0xa2 => (idx + 2, "cpuid".into(), String::new()),
            0x80..=0x8f if s.len() >= idx + 6 => {
                let cc = jcc_name(s[idx + 1] & 0x0f);
                let rel = i32::from_le_bytes(s[idx + 2..idx + 6].try_into().unwrap()) as i64;
                let target = (va as i64).wrapping_add((idx + 6) as i64).wrapping_add(rel) as u64;
                (idx + 6, cc.into(), format!("0x{:x}", target))
            }
            _ => (idx + 2, "op0f".into(), format!("0f {:02x}", s[idx + 1])),
        },
        _ => (1, "db".into(), format!("0x{:02x}", s[0])),
    }
}

fn jcc_name(cc: u8) -> &'static str {
    match cc {
        0x0 => "jo",
        0x1 => "jno",
        0x2 => "jb",
        0x3 => "jae",
        0x4 => "je",
        0x5 => "jne",
        0x6 => "jbe",
        0x7 => "ja",
        0x8 => "js",
        0x9 => "jns",
        0xa => "jp",
        0xb => "jnp",
        0xc => "jl",
        0xd => "jge",
        0xe => "jle",
        _ => "jg",
    }
}

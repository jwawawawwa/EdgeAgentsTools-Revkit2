//! Pure-Rust fixed-width 32-bit little-endian AArch64 disassembler and CFG summarizer.

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::disasm_x86::format_string_preview;
use crate::engine::model::{CfgSummary, DisasmResult};
use crate::engine::request::MAX_DISASM_INSNS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm64Flow {
    Next,
    Call(u64),
    IndirectCall,
    Branch(u64),
    CondBranch(u64),
    IndirectBranch,
    Return,
}

pub(crate) struct Arm64Decoded {
    pub text: String,
    pub flow: Arm64Flow,
    pub data_ref: Option<u64>,
    pub branch_target: Option<u64>,
}

const XREGS: [&str; 31] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30",
];
const WREGS: [&str; 31] = [
    "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "w14",
    "w15", "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26", "w27",
    "w28", "w29", "w30",
];
const CONDS: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

#[inline]
fn xreg(r: u32, use_sp: bool) -> &'static str {
    let idx = (r & 0x1f) as usize;
    if idx < 31 {
        XREGS[idx]
    } else if use_sp {
        "sp"
    } else {
        "xzr"
    }
}

#[inline]
fn wreg(r: u32, use_sp: bool) -> &'static str {
    let idx = (r & 0x1f) as usize;
    if idx < 31 {
        WREGS[idx]
    } else if use_sp {
        "wsp"
    } else {
        "wzr"
    }
}

#[inline]
fn reg_name(is_64: bool, r: u32, use_sp: bool) -> &'static str {
    if is_64 {
        xreg(r, use_sp)
    } else {
        wreg(r, use_sp)
    }
}

#[inline]
fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

#[inline]
fn format_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{:x}", v as u64)
    }
}

#[inline]
fn clear_adrp(adrp_page: &mut [Option<u64>; 31], r: u32) {
    if (r as usize) < 31 {
        adrp_page[r as usize] = None;
    }
}

fn format_shift_suffix(shift_type: u32, amount: u32) -> String {
    if amount == 0 {
        return String::new();
    }
    let s = match shift_type {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        3 => "ror",
        _ => "lsl",
    };
    format!(", {} #{}", s, amount)
}

/// Decode a single 32-bit little-endian AArch64 instruction word, updating `adrp_page`.
pub(crate) fn decode_arm64_word(
    word: u32,
    pc: u64,
    adrp_page: &mut [Option<u64>; 31],
) -> Arm64Decoded {
    // System / Hint instructions
    if word == 0xD503_201F {
        return Arm64Decoded {
            text: "nop".to_string(),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }
    if word == 0xD503_233F {
        return Arm64Decoded {
            text: "paciasp".to_string(),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }
    if word == 0xD503_23BF {
        return Arm64Decoded {
            text: "autiasp".to_string(),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }
    if (word & 0xFFFF_FF3F) == 0xD503_241F {
        let targets = (word >> 6) & 0x3;
        let suffix = match targets {
            0 => "",
            1 => " c",
            2 => " j",
            _ => " jc",
        };
        return Arm64Decoded {
            text: format!("bti{}", suffix),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }
    if (word & 0xFFE0_001F) == 0xD400_0001 {
        let imm16 = (word >> 5) & 0xffff;
        return Arm64Decoded {
            text: format!("svc #0x{:x}", imm16),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }
    if (word & 0xFFE0_001F) == 0xD420_0000 {
        let imm16 = (word >> 5) & 0xffff;
        return Arm64Decoded {
            text: format!("brk #0x{:x}", imm16),
            flow: Arm64Flow::Next,
            data_ref: None,
            branch_target: None,
        };
    }

    // PAC return instructions
    if word == 0xD65F_0BFF {
        return Arm64Decoded {
            text: "retaa".to_string(),
            flow: Arm64Flow::Return,
            data_ref: None,
            branch_target: None,
        };
    }
    if word == 0xD65F_0FFF {
        return Arm64Decoded {
            text: "retab".to_string(),
            flow: Arm64Flow::Return,
            data_ref: None,
            branch_target: None,
        };
    }

    // Unconditional branch (register): br, blr, ret
    if (word & 0xFFFF_FC1F) == 0xD61F_0000 {
        let rn = (word >> 5) & 0x1f;
        return Arm64Decoded {
            text: format!("br {}", xreg(rn, false)),
            flow: Arm64Flow::IndirectBranch,
            data_ref: None,
            branch_target: None,
        };
    }
    if (word & 0xFFFF_FC1F) == 0xD63F_0000 {
        let rn = (word >> 5) & 0x1f;
        for slot in adrp_page.iter_mut().take(19) {
            *slot = None;
        }
        return Arm64Decoded {
            text: format!("blr {}", xreg(rn, false)),
            flow: Arm64Flow::IndirectCall,
            data_ref: None,
            branch_target: None,
        };
    }
    if (word & 0xFFFF_FC1F) == 0xD65F_0000 {
        let rn = (word >> 5) & 0x1f;
        let text = if rn == 30 {
            "ret".to_string()
        } else {
            format!("ret {}", xreg(rn, false))
        };
        return Arm64Decoded {
            text,
            flow: Arm64Flow::Return,
            data_ref: None,
            branch_target: None,
        };
    }

    // Unconditional branch (immediate): b / bl
    if (word & 0x7C00_0000) == 0x1400_0000 {
        let is_call = (word >> 31) != 0;
        let simm26 = sign_extend((word & 0x03ff_ffff) as u64, 26);
        let target = (pc as i64).wrapping_add(simm26 << 2) as u64;
        if is_call {
            for slot in adrp_page.iter_mut().take(19) {
                *slot = None;
            }
            return Arm64Decoded {
                text: format!("bl 0x{:x}", target),
                flow: Arm64Flow::Call(target),
                data_ref: None,
                branch_target: Some(target),
            };
        }
        return Arm64Decoded {
            text: format!("b 0x{:x}", target),
            flow: Arm64Flow::Branch(target),
            data_ref: None,
            branch_target: Some(target),
        };
    }

    // Conditional branch: b.<cond>
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let simm19 = sign_extend(((word >> 5) & 0x7_ffff) as u64, 19);
        let target = (pc as i64).wrapping_add(simm19 << 2) as u64;
        let cond = CONDS[(word & 0xf) as usize];
        return Arm64Decoded {
            text: format!("b.{} 0x{:x}", cond, target),
            flow: Arm64Flow::CondBranch(target),
            data_ref: None,
            branch_target: Some(target),
        };
    }

    // Compare & branch: cbz / cbnz
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let is_64 = (word >> 31) != 0;
        let nz = ((word >> 24) & 1) != 0;
        let simm19 = sign_extend(((word >> 5) & 0x7_ffff) as u64, 19);
        let target = (pc as i64).wrapping_add(simm19 << 2) as u64;
        let rt = word & 0x1f;
        let mnem = if nz { "cbnz" } else { "cbz" };
        return Arm64Decoded {
            text: format!("{} {}, 0x{:x}", mnem, reg_name(is_64, rt, false), target),
            flow: Arm64Flow::CondBranch(target),
            data_ref: None,
            branch_target: Some(target),
        };
    }

    // Test bit & branch: tbz / tbnz
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let b5 = (word >> 31) & 1;
        let nz = ((word >> 24) & 1) != 0;
        let b40 = (word >> 19) & 0x1f;
        let bit_num = (b5 << 5) | b40;
        let simm14 = sign_extend(((word >> 5) & 0x3fff) as u64, 14);
        let target = (pc as i64).wrapping_add(simm14 << 2) as u64;
        let rt = word & 0x1f;
        let mnem = if nz { "tbnz" } else { "tbz" };
        return Arm64Decoded {
            text: format!(
                "{} {}, #{}, 0x{:x}",
                mnem,
                reg_name(b5 != 0, rt, false),
                bit_num,
                target
            ),
            flow: Arm64Flow::CondBranch(target),
            data_ref: None,
            branch_target: Some(target),
        };
    }

    // PC-relative addressing: adr / adrp
    if (word & 0x1F00_0000) == 0x1000_0000 {
        let is_adrp = (word >> 31) != 0;
        let immlo = ((word >> 29) & 0x3) as u64;
        let immhi = ((word >> 5) & 0x7_ffff) as u64;
        let rd = word & 0x1f;
        let simm21 = sign_extend((immhi << 2) | immlo, 21);
        if is_adrp {
            let page = ((pc & !0xfff) as i64).wrapping_add(simm21 << 12) as u64;
            if (rd as usize) < 31 {
                adrp_page[rd as usize] = Some(page);
            }
            return Arm64Decoded {
                text: format!("adrp {}, 0x{:x}", xreg(rd, false), page),
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        } else {
            let target = (pc as i64).wrapping_add(simm21) as u64;
            clear_adrp(adrp_page, rd);
            return Arm64Decoded {
                text: format!("adr {}, 0x{:x}", xreg(rd, false), target),
                flow: Arm64Flow::Next,
                data_ref: Some(target),
                branch_target: None,
            };
        }
    }

    // Add / Sub (immediate)
    if (word & 0x1F80_0000) == 0x1100_0000 {
        let is_64 = (word >> 31) != 0;
        let is_sub = ((word >> 30) & 1) != 0;
        let set_flags = ((word >> 29) & 1) != 0;
        let sh = ((word >> 22) & 1) != 0;
        let imm12 = ((word >> 10) & 0xfff) as u64;
        let imm_val = if sh { imm12 << 12 } else { imm12 };
        let rn = (word >> 5) & 0x1f;
        let rd = word & 0x1f;

        let mut data_ref = None;
        if is_64 && !is_sub && !set_flags && (rn as usize) < 31 {
            if let Some(page) = adrp_page[rn as usize] {
                data_ref = Some(page.wrapping_add(imm_val));
            }
        }
        if !set_flags || rd != 31 {
            clear_adrp(adrp_page, rd);
        }

        let text = if set_flags && rd == 31 {
            let mnem = if is_sub { "cmp" } else { "cmn" };
            format!("{} {}, #0x{:x}", mnem, reg_name(is_64, rn, true), imm_val)
        } else if !is_sub && !set_flags && imm_val == 0 && (rd == 31 || rn == 31) {
            format!(
                "mov {}, {}",
                reg_name(is_64, rd, true),
                reg_name(is_64, rn, true)
            )
        } else {
            let mnem = match (is_sub, set_flags) {
                (false, false) => "add",
                (false, true) => "adds",
                (true, false) => "sub",
                (true, true) => "subs",
            };
            let rd_sp = !set_flags;
            format!(
                "{} {}, {}, #0x{:x}",
                mnem,
                reg_name(is_64, rd, rd_sp),
                reg_name(is_64, rn, true),
                imm_val
            )
        };

        return Arm64Decoded {
            text,
            flow: Arm64Flow::Next,
            data_ref,
            branch_target: None,
        };
    }

    // Add / Sub (shifted register)
    if (word & 0x1F20_0000) == 0x0B00_0000 {
        let shift_type = (word >> 22) & 0x3;
        if shift_type != 3 {
            let is_64 = (word >> 31) != 0;
            let is_sub = ((word >> 30) & 1) != 0;
            let set_flags = ((word >> 29) & 1) != 0;
            let rm = (word >> 16) & 0x1f;
            let imm6 = (word >> 10) & 0x3f;
            let rn = (word >> 5) & 0x1f;
            let rd = word & 0x1f;
            if is_64 || imm6 < 32 {
                if !set_flags || rd != 31 {
                    clear_adrp(adrp_page, rd);
                }
                let suf = format_shift_suffix(shift_type, imm6);
                let text = if set_flags && rd == 31 {
                    let mnem = if is_sub { "cmp" } else { "cmn" };
                    format!(
                        "{} {}, {}{}",
                        mnem,
                        reg_name(is_64, rn, false),
                        reg_name(is_64, rm, false),
                        suf
                    )
                } else if is_sub && !set_flags && rn == 31 && shift_type == 0 {
                    format!(
                        "neg {}, {}{}",
                        reg_name(is_64, rd, false),
                        reg_name(is_64, rm, false),
                        suf
                    )
                } else {
                    let mnem = match (is_sub, set_flags) {
                        (false, false) => "add",
                        (false, true) => "adds",
                        (true, false) => "sub",
                        (true, true) => "subs",
                    };
                    format!(
                        "{} {}, {}, {}{}",
                        mnem,
                        reg_name(is_64, rd, false),
                        reg_name(is_64, rn, false),
                        reg_name(is_64, rm, false),
                        suf
                    )
                };
                return Arm64Decoded {
                    text,
                    flow: Arm64Flow::Next,
                    data_ref: None,
                    branch_target: None,
                };
            }
        }
    }

    // Move wide (immediate): movn / movz / movk
    if (word & 0x1F80_0000) == 0x1280_0000 {
        let is_64 = (word >> 31) != 0;
        let opc = (word >> 29) & 0x3;
        let hw = (word >> 21) & 0x3;
        let imm16 = (word >> 5) & 0xffff;
        let rd = word & 0x1f;
        if opc != 1 && (is_64 || hw < 2) {
            clear_adrp(adrp_page, rd);
            let lsl = hw * 16;
            let text = if opc == 2 && lsl == 0 {
                format!("mov {}, #0x{:x}", reg_name(is_64, rd, false), imm16)
            } else {
                let mnem = match opc {
                    0 => "movn",
                    2 => "movz",
                    _ => "movk",
                };
                if lsl == 0 {
                    format!("{} {}, #0x{:x}", mnem, reg_name(is_64, rd, false), imm16)
                } else {
                    format!(
                        "{} {}, #0x{:x}, lsl #{}",
                        mnem,
                        reg_name(is_64, rd, false),
                        imm16,
                        lsl
                    )
                }
            };
            return Arm64Decoded {
                text,
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        }
    }

    // Logical (shifted register): and / orr / eor / ands / mov alias / tst / mvn
    if (word & 0x1F00_0000) == 0x0A00_0000 {
        let is_64 = (word >> 31) != 0;
        let opc = (word >> 29) & 0x3;
        let shift_type = (word >> 22) & 0x3;
        let invert = ((word >> 21) & 1) != 0;
        let rm = (word >> 16) & 0x1f;
        let imm6 = (word >> 10) & 0x3f;
        let rn = (word >> 5) & 0x1f;
        let rd = word & 0x1f;
        if is_64 || imm6 < 32 {
            let is_mov_alias = opc == 1 && !invert && rn == 31 && imm6 == 0 && shift_type == 0;
            if is_mov_alias && is_64 && (rd as usize) < 31 && (rm as usize) < 31 {
                adrp_page[rd as usize] = adrp_page[rm as usize];
            } else if opc != 3 || rd != 31 {
                clear_adrp(adrp_page, rd);
            }

            let suf = format_shift_suffix(shift_type, imm6);
            let text = if is_mov_alias {
                format!(
                    "mov {}, {}",
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rm, false)
                )
            } else if opc == 1 && invert && rn == 31 {
                format!(
                    "mvn {}, {}{}",
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rm, false),
                    suf
                )
            } else if opc == 3 && !invert && rd == 31 {
                format!(
                    "tst {}, {}{}",
                    reg_name(is_64, rn, false),
                    reg_name(is_64, rm, false),
                    suf
                )
            } else {
                let mnem = match (opc, invert) {
                    (0, false) => "and",
                    (0, true) => "bic",
                    (1, false) => "orr",
                    (1, true) => "orn",
                    (2, false) => "eor",
                    (2, true) => "eon",
                    (3, false) => "ands",
                    _ => "bics",
                };
                format!(
                    "{} {}, {}, {}{}",
                    mnem,
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    reg_name(is_64, rm, false),
                    suf
                )
            };
            return Arm64Decoded {
                text,
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        }
    }

    // Data processing (2-source) variable shifts: lsl / lsr / asr / ror
    if (word & 0x7FE0_F000) == 0x1AC0_2000 {
        let is_64 = (word >> 31) != 0;
        let opcode = (word >> 10) & 0x3f;
        let rm = (word >> 16) & 0x1f;
        let rn = (word >> 5) & 0x1f;
        let rd = word & 0x1f;
        let mnem = match opcode {
            8 => Some("lsl"),
            9 => Some("lsr"),
            10 => Some("asr"),
            11 => Some("ror"),
            _ => None,
        };
        if let Some(m) = mnem {
            clear_adrp(adrp_page, rd);
            return Arm64Decoded {
                text: format!(
                    "{} {}, {}, {}",
                    m,
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    reg_name(is_64, rm, false)
                ),
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        }
    }

    // Bitfield immediate shifts: sbfm / bfm / ubfm -> lsl / lsr / asr aliases
    if (word & 0x1F80_0000) == 0x1300_0000 {
        let is_64 = (word >> 31) != 0;
        let opc = (word >> 29) & 0x3;
        let n_bit = (word >> 22) & 1;
        let immr = (word >> 16) & 0x3f;
        let imms = (word >> 10) & 0x3f;
        let rn = (word >> 5) & 0x1f;
        let rd = word & 0x1f;
        let valid_n = (is_64 && n_bit == 1) || (!is_64 && n_bit == 0 && immr < 32 && imms < 32);
        if opc != 3 && valid_n {
            clear_adrp(adrp_page, rd);
            let max_bit = if is_64 { 63 } else { 31 };
            let text = if opc == 0 && imms == max_bit {
                format!(
                    "asr {}, {}, #{}",
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    immr
                )
            } else if opc == 2 && imms == max_bit {
                format!(
                    "lsr {}, {}, #{}",
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    immr
                )
            } else if opc == 2 && imms + 1 == immr && imms < max_bit {
                format!(
                    "lsl {}, {}, #{}",
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    max_bit - imms
                )
            } else {
                let mnem = match opc {
                    0 => "sbfm",
                    1 => "bfm",
                    _ => "ubfm",
                };
                format!(
                    "{} {}, {}, #{}, #{}",
                    mnem,
                    reg_name(is_64, rd, false),
                    reg_name(is_64, rn, false),
                    immr,
                    imms
                )
            };
            return Arm64Decoded {
                text,
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        }
    }

    // Load / Store register (unsigned immediate offset)
    if (word & 0x3F00_0000) == 0x3900_0000 {
        let size = (word >> 30) & 0x3;
        let opc = (word >> 22) & 0x3;
        let imm12 = ((word >> 10) & 0xfff) as u64;
        let rn = (word >> 5) & 0x1f;
        let rt = word & 0x1f;

        let decoded_op: Option<(&str, bool, bool)> = match (size, opc) {
            (0, 0) => Some(("strb", false, false)),
            (0, 1) => Some(("ldrb", false, true)),
            (0, 2) => Some(("ldrsb", true, true)),
            (0, 3) => Some(("ldrsb", false, true)),
            (1, 0) => Some(("strh", false, false)),
            (1, 1) => Some(("ldrh", false, true)),
            (1, 2) => Some(("ldrsh", true, true)),
            (1, 3) => Some(("ldrsh", false, true)),
            (2, 0) => Some(("str", false, false)),
            (2, 1) => Some(("ldr", false, true)),
            (2, 2) => Some(("ldrsw", true, true)),
            (3, 0) => Some(("str", true, false)),
            (3, 1) => Some(("ldr", true, true)),
            _ => None,
        };

        if let Some((mnem, is_64, is_load)) = decoded_op {
            let offset = imm12 << size;
            let mut data_ref = None;
            if is_load && (rn as usize) < 31 {
                if let Some(page) = adrp_page[rn as usize] {
                    data_ref = Some(page.wrapping_add(offset));
                }
            }
            if is_load {
                clear_adrp(adrp_page, rt);
            }
            let base = xreg(rn, true);
            let target_reg = reg_name(is_64, rt, false);
            let text = if offset == 0 {
                format!("{} {}, [{}]", mnem, target_reg, base)
            } else {
                format!("{} {}, [{}, #0x{:x}]", mnem, target_reg, base, offset)
            };
            return Arm64Decoded {
                text,
                flow: Arm64Flow::Next,
                data_ref,
                branch_target: None,
            };
        }
    }

    // Load / Store register (unscaled, post-index, pre-index)
    if (word & 0x3F20_0000) == 0x3800_0000 {
        let size = (word >> 30) & 0x3;
        let opc = (word >> 22) & 0x3;
        let mode = (word >> 10) & 0x3;
        let simm9 = sign_extend(((word >> 12) & 0x1ff) as u64, 9);
        let rn = (word >> 5) & 0x1f;
        let rt = word & 0x1f;

        if mode != 2 {
            let decoded_op: Option<(&str, bool, bool)> = match (size, opc) {
                (0, 0) => Some((if mode == 0 { "sturb" } else { "strb" }, false, false)),
                (0, 1) => Some((if mode == 0 { "ldurb" } else { "ldrb" }, false, true)),
                (0, 2) => Some((if mode == 0 { "ldursb" } else { "ldrsb" }, true, true)),
                (0, 3) => Some((if mode == 0 { "ldursb" } else { "ldrsb" }, false, true)),
                (1, 0) => Some((if mode == 0 { "sturh" } else { "strh" }, false, false)),
                (1, 1) => Some((if mode == 0 { "ldurh" } else { "ldrh" }, false, true)),
                (1, 2) => Some((if mode == 0 { "ldursh" } else { "ldrsh" }, true, true)),
                (1, 3) => Some((if mode == 0 { "ldursh" } else { "ldrsh" }, false, true)),
                (2, 0) => Some((if mode == 0 { "stur" } else { "str" }, false, false)),
                (2, 1) => Some((if mode == 0 { "ldur" } else { "ldr" }, false, true)),
                (2, 2) => Some((if mode == 0 { "ldursw" } else { "ldrsw" }, true, true)),
                (3, 0) => Some((if mode == 0 { "stur" } else { "str" }, true, false)),
                (3, 1) => Some((if mode == 0 { "ldur" } else { "ldr" }, true, true)),
                _ => None,
            };
            if let Some((mnem, is_64, is_load)) = decoded_op {
                if is_load {
                    clear_adrp(adrp_page, rt);
                }
                let base = xreg(rn, true);
                let target_reg = reg_name(is_64, rt, false);
                let imm_str = format_signed_hex(simm9);
                let text = match mode {
                    0 => {
                        if simm9 == 0 {
                            format!("{} {}, [{}]", mnem, target_reg, base)
                        } else {
                            format!("{} {}, [{}, #{}]", mnem, target_reg, base, imm_str)
                        }
                    }
                    1 => format!("{} {}, [{}], #{}", mnem, target_reg, base, imm_str),
                    _ => format!("{} {}, [{}, #{}]!", mnem, target_reg, base, imm_str),
                };
                return Arm64Decoded {
                    text,
                    flow: Arm64Flow::Next,
                    data_ref: None,
                    branch_target: None,
                };
            }
        }
    }

    // Load register (literal)
    if (word & 0x3F00_0000) == 0x1800_0000 {
        let opc = (word >> 30) & 0x3;
        if opc <= 2 {
            let simm19 = sign_extend(((word >> 5) & 0x7_ffff) as u64, 19);
            let target = (pc as i64).wrapping_add(simm19 << 2) as u64;
            let rt = word & 0x1f;
            clear_adrp(adrp_page, rt);
            let (mnem, is_64) = match opc {
                0 => ("ldr", false),
                1 => ("ldr", true),
                _ => ("ldrsw", true),
            };
            return Arm64Decoded {
                text: format!("{} {}, 0x{:x}", mnem, reg_name(is_64, rt, false), target),
                flow: Arm64Flow::Next,
                data_ref: Some(target),
                branch_target: None,
            };
        }
    }

    // Load / Store pair: stp / ldp / ldpsw
    if (word & 0x3E00_0000) == 0x2800_0000 {
        let opc = (word >> 30) & 0x3;
        let mode = (word >> 23) & 0x3;
        let is_load = ((word >> 22) & 1) != 0;
        if opc != 3 && !(opc == 1 && !is_load) && mode != 0 {
            let simm7 = sign_extend(((word >> 15) & 0x7f) as u64, 7);
            let scale = if opc == 2 { 8i64 } else { 4i64 };
            let offset = simm7 * scale;
            let rt2 = (word >> 10) & 0x1f;
            let rn = (word >> 5) & 0x1f;
            let rt = word & 0x1f;
            let is_64 = opc >= 1;
            let mnem = if !is_load {
                "stp"
            } else if opc == 1 {
                "ldpsw"
            } else {
                "ldp"
            };
            if is_load {
                clear_adrp(adrp_page, rt);
                clear_adrp(adrp_page, rt2);
            }
            let r1 = reg_name(is_64, rt, false);
            let r2 = reg_name(is_64, rt2, false);
            let base = xreg(rn, true);
            let off_str = format_signed_hex(offset);
            let text = match mode {
                1 => format!("{} {}, {}, [{}], #{}", mnem, r1, r2, base, off_str),
                2 => {
                    if offset == 0 {
                        format!("{} {}, {}, [{}]", mnem, r1, r2, base)
                    } else {
                        format!("{} {}, {}, [{}, #{}]", mnem, r1, r2, base, off_str)
                    }
                }
                _ => format!("{} {}, {}, [{}, #{}]!", mnem, r1, r2, base, off_str),
            };
            return Arm64Decoded {
                text,
                flow: Arm64Flow::Next,
                data_ref: None,
                branch_target: None,
            };
        }
    }

    Arm64Decoded {
        text: format!(".word 0x{:08x}", word),
        flow: Arm64Flow::Next,
        data_ref: None,
        branch_target: None,
    }
}

fn is_arm64_padding_word(word: u32) -> bool {
    word == 0x0000_0000 || word == 0xD420_0000 || word == 0xD503_201F
}

/// Disassemble up to `max_insns` (clamped to `MAX_DISASM_INSNS = 300`) fixed-width AArch64 instructions
/// with `adrp`+`add`/`ldr` string resolution, callee annotation, and lightweight CFG summary.
pub fn disasm_arm64_window(
    bytes: &[u8],
    start_va: u64,
    max_insns: usize,
    sym_map: &BTreeMap<u64, String>,
    str_map: &BTreeMap<u64, String>,
    stop_at_ret: bool,
) -> DisasmResult {
    let cap = max_insns.min(MAX_DISASM_INSNS);
    let symbol = sym_map.get(&start_va).cloned();

    if bytes.len() < 4 || cap == 0 {
        return DisasmResult {
            arch: "aarch64".to_string(),
            start_va: Some(start_va),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: bytes.len() >= 4 && cap == 0,
            note: if bytes.len() < 4 {
                Some("insufficient bytes for 32-bit AArch64 instruction".to_string())
            } else {
                None
            },
        };
    }

    struct DecodedMeta {
        pc: u64,
        next_pc: u64,
        flow: Arm64Flow,
        branch_target: Option<u64>,
    }

    let mut adrp_page = [None; 31];
    let mut lines = Vec::with_capacity(cap.min(128));
    let mut meta = Vec::with_capacity(cap.min(128));
    let mut callees = BTreeSet::new();
    let mut refs_strings = BTreeSet::new();
    let mut has_loop = false;
    let mut stopped_cleanly = false;

    let mut pos = 0usize;
    while pos + 4 <= bytes.len() && lines.len() < cap {
        let word = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let pc = start_va.wrapping_add(pos as u64);
        let next_pc = pc.wrapping_add(4);
        let dec = decode_arm64_word(word, pc, &mut adrp_page);

        let mut comments: Vec<String> = Vec::new();
        let mut push_comment = |c: String| {
            if !comments.contains(&c) {
                comments.push(c);
            }
        };

        match dec.flow {
            Arm64Flow::Call(target) => {
                if let Some(sym) = sym_map.get(&target) {
                    callees.insert(sym.clone());
                    push_comment(sym.clone());
                } else {
                    callees.insert(format!("0x{:x}", target));
                }
            }
            Arm64Flow::Branch(target) | Arm64Flow::CondBranch(target) => {
                if target >= start_va && target <= pc {
                    has_loop = true;
                }
                if let Some(sym) = sym_map.get(&target) {
                    push_comment(sym.clone());
                }
            }
            _ => {}
        }

        if let Some(target) = dec.data_ref {
            if let Some(s) = str_map.get(&target) {
                refs_strings.insert(s.clone());
                push_comment(format_string_preview(s));
            } else if let Some(sym) = sym_map.get(&target) {
                push_comment(sym.clone());
            }
        }

        if comments.is_empty() {
            lines.push(format!("0x{:x}: {}", pc, dec.text));
        } else {
            lines.push(format!("0x{:x}: {} ; {}", pc, dec.text, comments.join(", ")));
        }

        meta.push(DecodedMeta {
            pc,
            next_pc,
            flow: dec.flow,
            branch_target: dec.branch_target,
        });

        pos += 4;

        if stop_at_ret {
            if dec.flow == Arm64Flow::Return {
                stopped_cleanly = true;
                break;
            }
            if matches!(dec.flow, Arm64Flow::Branch(_)) && pos + 4 <= bytes.len() {
                let rem = &bytes[pos..];
                let next_w = u32::from_le_bytes(rem[0..4].try_into().unwrap());
                if is_arm64_padding_word(next_w)
                    && rem
                        .chunks_exact(4)
                        .all(|c| is_arm64_padding_word(u32::from_le_bytes(c.try_into().unwrap())))
                {
                    stopped_cleanly = true;
                    break;
                }
            }
        }
    }

    let truncated = !stopped_cleanly && lines.len() >= cap && pos + 4 <= bytes.len();

    let valid_pcs: BTreeSet<u64> = meta.iter().map(|m| m.pc).collect();
    let mut leaders = BTreeSet::new();
    if let Some(first) = meta.first() {
        leaders.insert(first.pc);
    }
    for m in &meta {
        match m.flow {
            Arm64Flow::Branch(_) | Arm64Flow::CondBranch(_) => {
                if let Some(target) = m.branch_target {
                    if valid_pcs.contains(&target) {
                        leaders.insert(target);
                    }
                }
                if valid_pcs.contains(&m.next_pc) {
                    leaders.insert(m.next_pc);
                }
            }
            Arm64Flow::Call(_)
            | Arm64Flow::IndirectCall
            | Arm64Flow::IndirectBranch
            | Arm64Flow::Return => {
                if valid_pcs.contains(&m.next_pc) {
                    leaders.insert(m.next_pc);
                }
            }
            Arm64Flow::Next => {}
        }
    }

    DisasmResult {
        arch: "aarch64".to_string(),
        start_va: Some(start_va),
        symbol,
        lines,
        cfg: CfgSummary {
            blocks: leaders.len(),
            callees: callees.into_iter().collect(),
            refs_strings: refs_strings.into_iter().collect(),
            has_loop,
        },
        truncated,
        note: None,
    }
}

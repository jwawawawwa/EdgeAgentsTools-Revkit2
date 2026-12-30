//! `iced-x86` powered x86/x86_64 disassembler, CFG summarizer, and `main` candidate detector.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum X86Flow {
    Next,
    UnconditionalBranch,
    IndirectBranch,
    ConditionalBranch,
    Return,
    Call,
    IndirectCall,
    Exception,
}

pub(crate) fn classify_x86_flow(instr: &Instruction) -> X86Flow {
    if instr.is_invalid() {
        return X86Flow::Exception;
    }
    let is_direct_branch = matches!(
        instr.op0_kind(),
        OpKind::NearBranch16
            | OpKind::NearBranch32
            | OpKind::NearBranch64
            | OpKind::FarBranch16
            | OpKind::FarBranch32
    );
    match instr.mnemonic() {
        Mnemonic::Ret
        | Mnemonic::Retf
        | Mnemonic::Iret
        | Mnemonic::Sysret
        | Mnemonic::Sysexit => X86Flow::Return,
        Mnemonic::Call => {
            if is_direct_branch {
                X86Flow::Call
            } else {
                X86Flow::IndirectCall
            }
        }
        Mnemonic::Syscall | Mnemonic::Sysenter => X86Flow::Call,
        Mnemonic::Jmp => {
            if is_direct_branch {
                X86Flow::UnconditionalBranch
            } else {
                X86Flow::IndirectBranch
            }
        }
        Mnemonic::Ja
        | Mnemonic::Jae
        | Mnemonic::Jb
        | Mnemonic::Jbe
        | Mnemonic::Jcxz
        | Mnemonic::Je
        | Mnemonic::Jecxz
        | Mnemonic::Jg
        | Mnemonic::Jge
        | Mnemonic::Jl
        | Mnemonic::Jle
        | Mnemonic::Jne
        | Mnemonic::Jno
        | Mnemonic::Jnp
        | Mnemonic::Jns
        | Mnemonic::Jo
        | Mnemonic::Jp
        | Mnemonic::Jrcxz
        | Mnemonic::Js
        | Mnemonic::Loop
        | Mnemonic::Loope
        | Mnemonic::Loopne => X86Flow::ConditionalBranch,
        Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 => X86Flow::Exception,
        _ => X86Flow::Next,
    }
}

use crate::engine::model::{CfgSummary, DisasmResult, RichSection, RichSymbol};
use crate::engine::request::MAX_DISASM_INSNS;

const MAX_STRING_PREVIEW_CHARS: usize = 64;
const MAX_MAIN_DETECT_INSNS: usize = 120;

/// Escape control characters and quotes, truncating safely at char boundaries to ~64 chars.
pub(crate) fn format_string_preview(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len().min(MAX_STRING_PREVIEW_CHARS) + 4);
    let mut char_len = 0usize;
    let mut truncated = false;
    for ch in raw.chars() {
        let mut buf = [0u8; 4];
        let piece: &str = match ch {
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\\' => "\\\\",
            '"' => "\\\"",
            c if c.is_control() => {
                let s = format!("\\x{:02x}", c as u32);
                let add = s.chars().count();
                if char_len + add > MAX_STRING_PREVIEW_CHARS {
                    truncated = true;
                    break;
                }
                escaped.push_str(&s);
                char_len += add;
                continue;
            }
            c => c.encode_utf8(&mut buf),
        };
        let add = piece.chars().count();
        if char_len + add > MAX_STRING_PREVIEW_CHARS {
            truncated = true;
            break;
        }
        escaped.push_str(piece);
        char_len += add;
    }

    if truncated {
        let mut clipped: String = escaped
            .chars()
            .take(MAX_STRING_PREVIEW_CHARS.saturating_sub(3))
            .collect();
        clipped.push_str("...");
        format!("\"{}\"", clipped)
    } else {
        format!("\"{}\"", escaped)
    }
}

/// Build an Intel-syntax formatter with agent-friendly `0x`-prefixed lowercase hex.
pub(crate) fn make_intel_formatter() -> IntelFormatter {
    let mut formatter = IntelFormatter::new();
    let opts = formatter.options_mut();
    opts.set_hex_prefix("0x");
    opts.set_hex_suffix("");
    opts.set_uppercase_hex(false);
    opts.set_small_hex_numbers_in_decimal(true);
    opts.set_space_after_operand_separator(true);
    opts.set_branch_leading_zeros(false);
    opts.set_rip_relative_addresses(false);
    formatter
}

/// Format a decoded instruction with `IntelFormatter` (or `(bad)` if invalid).
pub(crate) fn format_x86_insn_text(formatter: &mut IntelFormatter, instr: &Instruction) -> String {
    let mut out = String::new();
    formatter.format(instr, &mut out);
    out
}

pub(crate) fn extract_x86_call_target(instr: &Instruction) -> Option<u64> {
    match classify_x86_flow(instr) {
        X86Flow::Call => {
            if matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                let target = instr.near_branch_target();
                if target != 0 {
                    return Some(target);
                }
            }
            None
        }
        X86Flow::IndirectCall => {
            if instr.is_ip_rel_memory_operand() {
                let target = instr.ip_rel_memory_address();
                if target != 0 {
                    return Some(target);
                }
            } else if instr.op0_kind() == OpKind::Memory
                && instr.memory_base() == Register::None
                && instr.memory_index() == Register::None
            {
                let target = instr.memory_displacement64();
                if target != 0 {
                    return Some(target);
                }
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn extract_x86_branch_target(instr: &Instruction) -> Option<u64> {
    match classify_x86_flow(instr) {
        X86Flow::ConditionalBranch | X86Flow::UnconditionalBranch => {
            if matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                Some(instr.near_branch_target())
            } else {
                None
            }
        }
        X86Flow::IndirectBranch => {
            if instr.is_ip_rel_memory_operand() {
                Some(instr.ip_rel_memory_address())
            } else if instr.op0_kind() == OpKind::Memory
                && instr.memory_base() == Register::None
                && instr.memory_index() == Register::None
            {
                let target = instr.memory_displacement64();
                if target != 0 {
                    Some(target)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Extract candidate memory/RIP-relative/immediate target VAs referenced by an instruction's operands.
/// Tuple is `(target_va, allow_data_section_match)`.
pub(crate) fn extract_x86_data_candidates(instr: &Instruction) -> Vec<(u64, bool)> {
    let mut out = Vec::new();
    let push_unique = |out: &mut Vec<(u64, bool)>, va: u64, allow_sec: bool| {
        if va == 0 {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|(v, _)| *v == va) {
            existing.1 |= allow_sec;
        } else {
            out.push((va, allow_sec));
        }
    };

    for idx in 0..instr.op_count() {
        match instr.op_kind(idx) {
            OpKind::Memory => {
                if instr.is_ip_rel_memory_operand() {
                    push_unique(&mut out, instr.ip_rel_memory_address(), true);
                } else if instr.memory_base() == Register::None
                    && instr.memory_index() == Register::None
                {
                    push_unique(&mut out, instr.memory_displacement64(), true);
                } else if instr.memory_displ_size() >= 4 && instr.memory_displacement64() != 0 {
                    push_unique(&mut out, instr.memory_displacement64(), false);
                }
            }
            OpKind::Immediate32 => {
                push_unique(&mut out, u64::from(instr.immediate32()), true);
            }
            OpKind::Immediate64 => {
                push_unique(&mut out, instr.immediate64(), true);
            }
            OpKind::Immediate32to64 => {
                push_unique(&mut out, instr.immediate32to64() as u64, true);
            }
            _ => {}
        }
    }
    out
}

fn normalize_x86_bitness(bitness: u32) -> u32 {
    match bitness {
        16 => 16,
        32 => 32,
        _ => 64,
    }
}

fn are_complementary_jcc(a: Mnemonic, b: Mnemonic) -> bool {
    matches!(
        (a, b),
        (Mnemonic::Je, Mnemonic::Jne)
            | (Mnemonic::Jne, Mnemonic::Je)
            | (Mnemonic::Ja, Mnemonic::Jbe)
            | (Mnemonic::Jbe, Mnemonic::Ja)
            | (Mnemonic::Jae, Mnemonic::Jb)
            | (Mnemonic::Jb, Mnemonic::Jae)
            | (Mnemonic::Jg, Mnemonic::Jle)
            | (Mnemonic::Jle, Mnemonic::Jg)
            | (Mnemonic::Jge, Mnemonic::Jl)
            | (Mnemonic::Jl, Mnemonic::Jge)
            | (Mnemonic::Js, Mnemonic::Jns)
            | (Mnemonic::Jns, Mnemonic::Js)
            | (Mnemonic::Jo, Mnemonic::Jno)
            | (Mnemonic::Jno, Mnemonic::Jo)
            | (Mnemonic::Jp, Mnemonic::Jnp)
            | (Mnemonic::Jnp, Mnemonic::Jp)
    )
}

#[inline]
fn is_flower_starter(byte: u8) -> bool {
    matches!(byte, 0xe8 | 0xe9 | 0xeb | 0x0f | 0x9a | 0x68 | 0x66)
}

/// Matches `add qword/dword ptr [rsp/esp], imm8/imm32; ret` returning `(delta, stub_len)`.
fn match_add_sp_ret_delta(bytes: &[u8], off: usize) -> Option<(usize, usize)> {
    let s = bytes.get(off..)?;
    if s.len() >= 6 && s[..4] == [0x48, 0x83, 0x04, 0x24] && s[5] == 0xc3 {
        let d = i8::from_ne_bytes([s[4]]);
        return (d > 0).then_some((d as usize, 6));
    }
    if s.len() >= 5 && s[..3] == [0x83, 0x04, 0x24] && s[4] == 0xc3 {
        let d = i8::from_ne_bytes([s[3]]);
        return (d > 0).then_some((d as usize, 5));
    }
    if s.len() >= 9 && s[..4] == [0x48, 0x81, 0x04, 0x24] && s[8] == 0xc3 {
        let d = i32::from_le_bytes([s[4], s[5], s[6], s[7]]);
        return (d > 0 && d <= 32).then_some((d as usize, 9));
    }
    if s.len() >= 8 && s[..3] == [0x81, 0x04, 0x24] && s[7] == 0xc3 {
        let d = i32::from_le_bytes([s[3], s[4], s[5], s[6]]);
        return (d > 0 && d <= 32).then_some((d as usize, 8));
    }
    None
}

/// Disassemble up to `max_insns` (clamped to `MAX_DISASM_INSNS = 300`) x86/x86_64 instructions
/// with inline symbol/string annotations, anti-disasm flower-byte auto-skipping, and CFG summary.
pub fn disasm_x86_window(
    bytes: &[u8],
    start_va: u64,
    bitness: u32,
    max_insns: usize,
    sym_map: &BTreeMap<u64, String>,
    str_map: &BTreeMap<u64, String>,
    stop_at_ret: bool,
) -> DisasmResult {
    let bits = normalize_x86_bitness(bitness);
    let arch = if bits == 64 { "x86_64" } else { "x86" }.to_string();
    let cap = max_insns.min(MAX_DISASM_INSNS);
    let symbol = sym_map.get(&start_va).cloned();

    if bytes.is_empty() || cap == 0 {
        return DisasmResult {
            arch,
            start_va: Some(start_va),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: !bytes.is_empty() && cap == 0,
            note: if bytes.is_empty() {
                Some("empty byte slice".to_string())
            } else {
                None
            },
        };
    }

    let mut decoder = Decoder::with_ip(bits, bytes, start_va, DecoderOptions::NONE);
    let mut formatter = make_intel_formatter();

    struct DecodedMeta {
        ip: u64,
        next_ip: u64,
        flow: X86Flow,
        branch_target: Option<u64>,
    }

    let mut lines = Vec::with_capacity(cap.min(128));
    let mut meta = Vec::with_capacity(cap.min(128));
    let mut callees = BTreeSet::new();
    let mut refs_strings = BTreeSet::new();
    let mut has_loop = false;
    let mut stopped_cleanly = false;
    let mut prev_jcc: Option<(Mnemonic, u64)> = None;
    let mut skipped_flowers: Vec<u64> = Vec::new();

    while decoder.can_decode() && lines.len() < cap {
        let instr = decoder.decode();
        let ip = instr.ip();
        let next_ip = instr.next_ip();
        let flow = classify_x86_flow(&instr);
        let insn_text = format_x86_insn_text(&mut formatter, &instr);

        let mut comments: Vec<String> = Vec::new();
        let mut push_comment = |c: String| {
            if !comments.contains(&c) {
                comments.push(c);
            }
        };

        let mut handled_call_or_branch_va: Option<u64> = None;

        if let Some(call_va) = extract_x86_call_target(&instr) {
            if let Some(sym) = sym_map.get(&call_va) {
                callees.insert(sym.clone());
                push_comment(sym.clone());
                handled_call_or_branch_va = Some(call_va);
            } else if flow == X86Flow::Call {
                callees.insert(format!("0x{:x}", call_va));
            }
        }

        let branch_target = extract_x86_branch_target(&instr);
        if matches!(
            flow,
            X86Flow::ConditionalBranch | X86Flow::UnconditionalBranch
        ) {
            if let Some(target) = branch_target {
                if target >= start_va && target <= ip {
                    has_loop = true;
                }
                if let Some(sym) = sym_map.get(&target) {
                    push_comment(sym.clone());
                    handled_call_or_branch_va = Some(target);
                }
            }
        } else if flow == X86Flow::IndirectBranch {
            if let Some(target) = branch_target {
                if let Some(sym) = sym_map.get(&target) {
                    push_comment(sym.clone());
                    handled_call_or_branch_va = Some(target);
                }
            }
        }

        if !matches!(flow, X86Flow::IndirectCall | X86Flow::IndirectBranch) {
            for (cand_va, _) in extract_x86_data_candidates(&instr) {
                if handled_call_or_branch_va == Some(cand_va) {
                    continue;
                }
                if let Some(s) = str_map.get(&cand_va) {
                    refs_strings.insert(s.clone());
                    push_comment(format_string_preview(s));
                } else if let Some(sym) = sym_map.get(&cand_va) {
                    push_comment(sym.clone());
                }
            }
        }

        if comments.is_empty() {
            lines.push(format!("0x{:x}: {}", ip, insn_text));
        } else {
            lines.push(format!("0x{:x}: {} ; {}", ip, insn_text, comments.join(", ")));
        }

        meta.push(DecodedMeta {
            ip,
            next_ip,
            flow,
            branch_target,
        });

        // Anti-disassembly / flower-instruction auto-skip:
        // 1) Complementary conditional branch pair (e.g. `jne +2; je +1; db 0xe8`, or `jz +n; jnz +n`)
        // 2) Short unconditional `jmp +1/+2` jumping directly over a fake opcode starter (`0xe8`/`0xe9`/`0x0f`/`0x9a`)
        // 3) `call $+1+k; <junk>; add qword/dword ptr [rsp/esp], delta; ret; <junk>` trampoline
        let cur_mnem = instr.mnemonic();
        let pos = decoder.position();
        let rem_len = bytes.len().saturating_sub(pos);
        let mut skip_len: Option<usize> = None;
        let mut skip_reason: Option<String> = None;

        if flow == X86Flow::Call {
            if let Some(t) = extract_x86_call_target(&instr) {
                if t > next_ip && (t - next_ip) <= 8 {
                    let stub_off = (t - next_ip) as usize;
                    if let Some(delta) = match_add_sp_ret_delta(bytes, pos + stub_off) {
                        let stub_min_end = stub_off + delta.1;
                        if delta.0 >= stub_min_end && delta.0 <= 32 && delta.0 <= rem_len {
                            skip_len = Some(delta.0);
                            skip_reason = Some(format!(
                                "call+add[sp]+ret trampoline ({} byte(s) -> 0x{:x})",
                                delta.0,
                                next_ip.saturating_add(delta.0 as u64)
                            ));
                        }
                    }
                }
            }
            prev_jcc = None;
        } else if flow == X86Flow::ConditionalBranch {
            if let Some(cur_t) = branch_target {
                if let Some((pm, pt)) = prev_jcc {
                    if are_complementary_jcc(pm, cur_mnem) && rem_len > 0 {
                        if pt == cur_t && cur_t > next_ip && (cur_t - next_ip) <= 8 {
                            skip_len = Some((cur_t - next_ip) as usize);
                        } else if ((pt == next_ip && cur_t > next_ip && (cur_t - next_ip) <= 4)
                            || (cur_t == next_ip && pt > next_ip && (pt - next_ip) <= 4))
                            && is_flower_starter(bytes[pos])
                        {
                            let far = pt.max(cur_t);
                            skip_len = Some((far - next_ip) as usize);
                        }
                    }
                }
                prev_jcc = Some((cur_mnem, cur_t));
            } else {
                prev_jcc = None;
            }
        } else {
            if flow == X86Flow::UnconditionalBranch && rem_len > 0 {
                if let Some(t) = branch_target {
                    if t > next_ip
                        && (t - next_ip) <= 2
                        && matches!(bytes[pos], 0xe8 | 0xe9 | 0x0f | 0x9a)
                    {
                        skip_len = Some((t - next_ip) as usize);
                    }
                }
            }
            prev_jcc = None;
        }

        if let Some(slen) = skip_len {
            if slen > 0 && slen <= rem_len && lines.len() < cap {
                let junk = &bytes[pos..pos + slen];
                let hex_str = junk
                    .iter()
                    .map(|b| format!("0x{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(", ");
                let note = skip_reason.unwrap_or_else(|| format!("{} flower byte(s)", slen));
                lines.push(format!(
                    "0x{:x}: db {} ; [anti-disasm] auto-skipped {}",
                    next_ip, hex_str, note
                ));
                skipped_flowers.push(next_ip);
                let _ = decoder.set_position(pos + slen);
                decoder.set_ip(next_ip.saturating_add(slen as u64));
                prev_jcc = None;
                continue;
            }
        }

        if stop_at_ret {
            if flow == X86Flow::Return {
                stopped_cleanly = true;
                break;
            }
            if flow == X86Flow::UnconditionalBranch {
                let rem = &bytes[decoder.position()..];
                if !rem.is_empty()
                    && (rem.starts_with(&[0xcc, 0xcc])
                        || rem.iter().all(|&b| b == 0xcc || b == 0x90 || b == 0x00))
                {
                    stopped_cleanly = true;
                    break;
                }
            }
            // Also avoid reading trailing `int3` padding immediately following an earlier `ret`/`jmp`
            if instr.mnemonic() == Mnemonic::Int3 && meta.len() >= 2 {
                let prev = meta[meta.len() - 2].flow;
                if matches!(prev, X86Flow::Return | X86Flow::UnconditionalBranch) {
                    lines.pop();
                    meta.pop();
                    stopped_cleanly = true;
                    break;
                }
            }
        }
    }

    let truncated = !stopped_cleanly && lines.len() >= cap && decoder.can_decode();

    let valid_ips: BTreeSet<u64> = meta.iter().map(|m| m.ip).collect();
    let mut leaders = BTreeSet::new();
    if let Some(first) = meta.first() {
        leaders.insert(first.ip);
    }
    for m in &meta {
        match m.flow {
            X86Flow::ConditionalBranch | X86Flow::UnconditionalBranch => {
                if let Some(target) = m.branch_target {
                    if valid_ips.contains(&target) {
                        leaders.insert(target);
                    }
                }
                if valid_ips.contains(&m.next_ip) {
                    leaders.insert(m.next_ip);
                }
            }
            X86Flow::Call | X86Flow::IndirectCall | X86Flow::IndirectBranch | X86Flow::Return => {
                if valid_ips.contains(&m.next_ip) {
                    leaders.insert(m.next_ip);
                }
            }
            _ => {}
        }
    }

    let note = if skipped_flowers.is_empty() {
        None
    } else {
        let addrs = skipped_flowers
            .iter()
            .take(8)
            .map(|a| format!("0x{:x}", a))
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "auto-skipped {} anti-disasm flower site(s): {}",
            skipped_flowers.len(),
            addrs
        ))
    };

    DisasmResult {
        arch,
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
        note,
    }
}

pub(crate) fn slice_for_va<'a>(
    data: &'a [u8],
    sections: &[RichSection],
    va: u64,
) -> Option<&'a [u8]> {
    if va == 0 {
        return None;
    }
    for s in sections {
        if s.size == 0 || s.va == 0 {
            continue;
        }
        let span = s.virtual_size.max(s.size);
        if va >= s.va && va < s.va.saturating_add(span) {
            let delta = va - s.va;
            if delta < s.size {
                let start = usize::try_from(s.offset.saturating_add(delta)).ok()?;
                let sec_end = usize::try_from(s.offset.saturating_add(s.size))
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                if start < sec_end {
                    return Some(&data[start..sec_end]);
                }
            }
        }
    }
    None
}

fn is_va_in_code_section(sections: &[RichSection], va: u64) -> bool {
    if va == 0 {
        return false;
    }
    sections.iter().any(|s| {
        if !s.is_code || s.va == 0 {
            return false;
        }
        let span = s.virtual_size.max(s.size);
        span > 0 && va >= s.va && va < s.va.saturating_add(span)
    })
}

fn is_crt_init_symbol(name: &str) -> bool {
    let trimmed = name
        .strip_prefix("__imp_")
        .unwrap_or(name)
        .split('@')
        .next()
        .unwrap_or(name);
    let low = trimmed.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "__security_init_cookie",
        "_initterm",
        "__scrt_common_main",
        "__tmaincrtstartup",
        "__mingw_crtstartup",
        "_pei386_runtime_relocator",
        "__getmainargs",
        "__wgetmainargs",
        "__set_app_type",
        "__p__fmode",
        "__p__commode",
        "__p___argc",
        "__p___argv",
        "___main",
        "__main",
        "getcommandline",
        "getstartupinfo",
    ];
    PATTERNS.iter().any(|p| low.contains(p))
}

fn is_exit_symbol(name: &str) -> bool {
    let trimmed = name
        .strip_prefix("__imp_")
        .unwrap_or(name)
        .split('@')
        .next()
        .unwrap_or(name);
    let low = trimmed.to_ascii_lowercase();
    let stripped = low.strip_prefix('_').unwrap_or(&low);
    matches!(stripped, "exit" | "cexit" | "exitprocess") || low == "_exit"
}

fn is_libc_start_main_symbol(name: &str) -> bool {
    let trimmed = name
        .strip_prefix("__imp_")
        .unwrap_or(name)
        .split('@')
        .next()
        .unwrap_or(name);
    let low = trimmed.to_ascii_lowercase();
    low.contains("libc_start_main")
}

/// Detect the most likely `main` / entry-function VA on x86/x86_64 binaries.
/// Returns `Some((va, confidence, reason))`:
/// - `("high", "symtab")` for exact symbol matches (`main`, `_main`, `wmain`, `WinMain`, `wWinMain`, `main.main`)
/// - `("medium", "crt_pattern")` for ELF `__libc_start_main` or PE/MinGW/MSVC CRT startup patterns
/// - `("low", "entry_point")` fallback when `entry_va != 0`.
pub fn detect_x86_main_candidate(
    data: &[u8],
    sections: &[RichSection],
    entry_va: u64,
    symbols: &[RichSymbol],
    bitness: u32,
) -> Option<(u64, String, String)> {
    const EXACT_NAMES: &[&str] = &["main", "_main", "wmain", "WinMain", "wWinMain", "main.main"];
    for target_name in EXACT_NAMES {
        if let Some(sym) = symbols
            .iter()
            .find(|s| s.va != 0 && s.name == *target_name && s.kind == "func")
            .or_else(|| symbols.iter().find(|s| s.va != 0 && s.name == *target_name))
        {
            return Some((sym.va, "high".to_string(), "symtab".to_string()));
        }
    }
    const WIN32_VARIANTS: &[&str] = &[
        "_wmain",
        "_WinMain",
        "_wWinMain",
        "_WinMain@16",
        "_wWinMain@16",
    ];
    for target_name in WIN32_VARIANTS {
        if let Some(sym) = symbols.iter().find(|s| s.va != 0 && s.name == *target_name) {
            return Some((sym.va, "high".to_string(), "symtab".to_string()));
        }
    }

    if entry_va != 0 {
        let bits = normalize_x86_bitness(bitness);
        let mut sym_by_va: BTreeMap<u64, &str> = BTreeMap::new();
        for s in symbols {
            if s.va != 0 {
                sym_by_va.entry(s.va).or_insert(s.name.as_str());
            }
        }

        let mut cur_va = entry_va;
        let mut total_insns = 0usize;
        let mut hops = 0usize;

        let mut last_rdi_cand: Option<u64> = None;
        let mut last_push_imm: Option<u64> = None;
        let mut saw_xor_ebp_ebp = false;
        let mut saw_crt_init = false;
        let mut last_local_call: Option<u64> = None;
        let mut saw_cond_branch = false;
        let mut stripped_libc_cand: Option<u64> = None;

        while total_insns < MAX_MAIN_DETECT_INSNS && hops <= 2 {
            let Some(slice) = slice_for_va(data, sections, cur_va) else {
                break;
            };
            let mut decoder = Decoder::with_ip(bits, slice, cur_va, DecoderOptions::NONE);
            let mut jumped_to_next: Option<u64> = None;

            while decoder.can_decode() && total_insns < MAX_MAIN_DETECT_INSNS {
                let instr = decoder.decode();
                total_insns += 1;
                let flow = classify_x86_flow(&instr);

                // If previous call looked like stripped __libc_start_main and this is `hlt`, confirm it.
                if let Some(cand) = stripped_libc_cand.take() {
                    if instr.mnemonic() == Mnemonic::Hlt {
                        return Some((cand, "medium".to_string(), "crt_pattern".to_string()));
                    }
                }

                // Track RDI / EDI assignments (x86_64 System V 1st arg to __libc_start_main).
                if instr.op_count() == 2
                    && instr.op0_kind() == OpKind::Register
                    && matches!(instr.op0_register(), Register::RDI | Register::EDI)
                {
                    match instr.mnemonic() {
                        Mnemonic::Lea if instr.is_ip_rel_memory_operand() => {
                            last_rdi_cand = Some(instr.ip_rel_memory_address());
                        }
                        Mnemonic::Lea
                            if instr.memory_base() == Register::None
                                && instr.memory_index() == Register::None =>
                        {
                            last_rdi_cand = Some(instr.memory_displacement64());
                        }
                        Mnemonic::Mov => {
                            last_rdi_cand = match instr.op1_kind() {
                                OpKind::Immediate32 => Some(u64::from(instr.immediate32())),
                                OpKind::Immediate64 => Some(instr.immediate64()),
                                OpKind::Immediate32to64 => Some(instr.immediate32to64() as u64),
                                _ => None,
                            };
                        }
                        _ => last_rdi_cand = None,
                    }
                }

                // Track 32-bit cdecl `push imm32` (last push before `call __libc_start_main` is `main`).
                if instr.mnemonic() == Mnemonic::Push && instr.op_count() == 1 {
                    match instr.op0_kind() {
                        OpKind::Immediate32 => {
                            last_push_imm = Some(u64::from(instr.immediate32()));
                        }
                        OpKind::Immediate32to64 => {
                            last_push_imm = Some(instr.immediate32to64() as u64);
                        }
                        _ => {}
                    }
                }

                if instr.mnemonic() == Mnemonic::Xor
                    && instr.op_count() == 2
                    && instr.op0_kind() == OpKind::Register
                    && instr.op1_kind() == OpKind::Register
                    && instr.op0_register() == instr.op1_register()
                    && matches!(instr.op0_register(), Register::EBP | Register::RBP)
                    && total_insns <= 16
                {
                    saw_xor_ebp_ebp = true;
                }

                if matches!(flow, X86Flow::Call | X86Flow::IndirectCall) {
                    if let Some(target) = extract_x86_call_target(&instr) {
                        if let Some(&sym_name) = sym_by_va.get(&target) {
                            if matches!(sym_name, "main" | "_main" | "wmain" | "_wmain") {
                                return Some((target, "high".to_string(), "crt_call_main".to_string()));
                            }
                            if is_libc_start_main_symbol(sym_name) {
                                let cand = if bits == 64 {
                                    last_rdi_cand.or(last_push_imm)
                                } else {
                                    last_push_imm.or(last_rdi_cand)
                                };
                                if let Some(va) = cand.filter(|&v| v != 0) {
                                    return Some((
                                        va,
                                        "medium".to_string(),
                                        "crt_pattern".to_string(),
                                    ));
                                }
                            } else if is_crt_init_symbol(sym_name) {
                                saw_crt_init = true;
                            } else if is_exit_symbol(sym_name) {
                                if let Some(va) = last_local_call {
                                    return Some((
                                        va,
                                        "medium".to_string(),
                                        "crt_pattern".to_string(),
                                    ));
                                }
                            } else if flow == X86Flow::Call
                                && is_va_in_code_section(sections, target)
                            {
                                last_local_call = Some(target);
                            }
                        } else {
                            if flow == X86Flow::Call
                                && (sections.is_empty() || is_va_in_code_section(sections, target))
                            {
                                last_local_call = Some(target);
                            }
                            if saw_xor_ebp_ebp {
                                if let Some(va) = last_rdi_cand {
                                    if is_va_in_code_section(sections, va) {
                                        stripped_libc_cand = Some(va);
                                    }
                                }
                            }
                        }
                    }
                }

                if flow == X86Flow::ConditionalBranch {
                    saw_cond_branch = true;
                } else if flow == X86Flow::UnconditionalBranch && !saw_cond_branch {
                    if let Some(target) = extract_x86_branch_target(&instr) {
                        if is_va_in_code_section(sections, target) {
                            jumped_to_next = Some(target);
                            break;
                        }
                    }
                } else if matches!(flow, X86Flow::Return | X86Flow::Exception)
                    || instr.mnemonic() == Mnemonic::Hlt
                {
                    break;
                }
            }

            if let Some(next_va) = jumped_to_next {
                cur_va = next_va;
                hops += 1;
            } else {
                break;
            }
        }

        if saw_crt_init {
            if let Some(va) = last_local_call {
                return Some((va, "medium".to_string(), "crt_pattern".to_string()));
            }
        }

        return Some((entry_va, "low".to_string(), "entry_point".to_string()));
    }

    None
}

/// Scans executable sections for unique direct `call` targets inside code sections,
/// skipping `add [rsp/esp], imm; ret` anti-disasm trampolines, tagging targets with
/// their own section name, and estimating sizes from sorted starts / section ends.
pub(crate) fn scan_stripped_x86_call_targets(
    data: &[u8],
    info: &crate::formats::native::NativeRichInfo,
    max_targets: usize,
) -> Vec<crate::engine::model::RichSymbol> {
    let bits = u32::from(info.bitness);
    if bits != 32 && bits != 64 {
        return Vec::new();
    }
    let exec_ranges: Vec<(u64, u64, &str)> = info
        .sections
        .iter()
        .filter(|s| s.is_code && s.va != 0 && s.size > 0)
        .map(|s| {
            let span = s.virtual_size.max(s.size);
            (s.va, s.va.saturating_add(span), s.name.as_str())
        })
        .collect();
    if exec_ranges.is_empty() {
        return Vec::new();
    }
    let target_sec = |va: u64| -> Option<(&str, u64)> {
        exec_ranges
            .iter()
            .find(|&&(lo, hi, _)| va >= lo && va < hi)
            .map(|&(_, hi, n)| (n, hi))
    };
    let is_trampoline_stub = |va: u64| -> bool {
        let Some(sec) = info.sections.iter().find(|s| {
            s.is_code && s.va != 0 && s.size > 0 && va >= s.va && va < s.va.saturating_add(s.size)
        }) else {
            return false;
        };
        let off = sec.offset.saturating_add(va - sec.va) as usize;
        match_add_sp_ret_delta(data, off).is_some()
    };

    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut hits: Vec<(u64, String, u64)> = Vec::new();
    for sec in &info.sections {
        if !sec.is_code || sec.va == 0 || sec.size == 0 {
            continue;
        }
        let start = sec.offset as usize;
        let max_scan = (sec.size as usize).min(2 * 1024 * 1024);
        let Some(end) = start.checked_add(max_scan) else {
            continue;
        };
        if end > data.len() {
            continue;
        }
        let mut decoder = Decoder::with_ip(bits, &data[start..end], sec.va, DecoderOptions::NONE);
        for insn in decoder.iter() {
            if insn.mnemonic() == Mnemonic::Call {
                let tgt = insn.near_branch_target();
                if tgt != 0 {
                    if let Some((tsec, sec_end)) = target_sec(tgt) {
                        if !is_trampoline_stub(tgt) && seen.insert(tgt) {
                            hits.push((tgt, tsec.to_string(), sec_end));
                            if hits.len() >= max_targets {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if hits.len() >= max_targets {
            break;
        }
    }
    if info.entry_va != 0 {
        if let Some((tsec, sec_end)) = target_sec(info.entry_va) {
            if seen.insert(info.entry_va) {
                hits.push((info.entry_va, tsec.to_string(), sec_end));
            }
        }
    }

    hits.sort_by_key(|h| h.0);
    let mut out = Vec::with_capacity(hits.len());
    for i in 0..hits.len() {
        let (va, ref sec_name, sec_end) = hits[i];
        let next_same_sec = hits
            .get(i + 1)
            .filter(|n| n.1 == *sec_name)
            .map(|n| n.0)
            .unwrap_or(sec_end);
        let size = next_same_sec.min(sec_end).saturating_sub(va);
        let offset = info.sections.iter().find_map(|s| {
            let span = s.virtual_size.max(s.size);
            (va >= s.va && va < s.va.saturating_add(span) && (va - s.va) < s.size)
                .then_some(s.offset.saturating_add(va - s.va))
        });
        out.push(crate::engine::model::RichSymbol {
            name: format!("sub_{:x}", va),
            va,
            rva: va.saturating_sub(info.image_base),
            offset,
            size,
            kind: "call_target".to_string(),
            section: Some(sec_name.clone()),
            is_user: true,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_skips_complementary_jcc_flower_byte() {
        // push rbx; xor rbx, rbx; test rbx, rbx; jne +2; je +1; db 0xe8; pop rbx; xor eax, eax; ret
        let code = vec![
            0x53, 0x48, 0x31, 0xdb, 0x48, 0x85, 0xdb, 0x75, 0x02, 0x74, 0x01, 0xe8, 0x5b, 0x31,
            0xc0, 0xc3,
        ];
        let res = disasm_x86_window(
            &code,
            0x401000,
            64,
            32,
            &BTreeMap::new(),
            &BTreeMap::new(),
            true,
        );
        let joined = res.lines.join("\n");
        assert!(joined.contains("[anti-disasm]"), "lines:\n{}", joined);
        assert!(joined.contains("0x40100c: pop rbx"), "lines:\n{}", joined);
        assert!(joined.contains("ret"), "lines:\n{}", joined);
        assert!(res.note.as_deref().unwrap_or("").contains("anti-disasm"));
    }

    #[test]
    fn auto_skips_short_jmp_over_fake_call_byte() {
        // jmp +1; db 0xe8; xor eax, eax; ret
        let code = vec![0xeb, 0x01, 0xe8, 0x31, 0xc0, 0xc3];
        let res = disasm_x86_window(
            &code,
            0x401000,
            64,
            16,
            &BTreeMap::new(),
            &BTreeMap::new(),
            true,
        );
        let joined = res.lines.join("\n");
        assert!(joined.contains("db 0xe8 ; [anti-disasm]"), "lines:\n{}", joined);
        assert!(joined.contains("0x401003: xor eax, eax"), "lines:\n{}", joined);
    }

    #[test]
    fn auto_skips_call_add_rsp_ret_trampoline() {
        // call +6 (0x4013db); db 0x83; add qword ptr [rsp], 8; ret; db 0xf3; xor eax, eax; ret
        let code = vec![
            0xe8, 0x01, 0x00, 0x00, 0x00, 0x83, 0x48, 0x83, 0x04, 0x24, 0x08, 0xc3, 0xf3, 0x31,
            0xc0, 0xc3,
        ];
        let res = disasm_x86_window(
            &code,
            0x4013d5,
            64,
            16,
            &BTreeMap::new(),
            &BTreeMap::new(),
            true,
        );
        let joined = res.lines.join("\n");
        assert!(joined.contains("call+add[sp]+ret trampoline"), "lines:\n{}", joined);
        assert!(joined.contains("0x4013e2: xor eax, eax"), "lines:\n{}", joined);
    }
}

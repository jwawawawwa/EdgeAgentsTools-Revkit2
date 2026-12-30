//! Fast linear-pass cross-reference (`xrefs`) index builder for x86/x86_64 and AArch64.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use iced_x86::{Decoder, DecoderOptions, Instruction};

use crate::engine::disasm_arm64::{decode_arm64_word, Arm64Flow};
use crate::engine::disasm_x86::{
    classify_x86_flow, extract_x86_branch_target, extract_x86_call_target,
    extract_x86_data_candidates, format_x86_insn_text, make_intel_formatter, X86Flow,
};
use crate::engine::model::{RichSection, RichSymbol, XrefHit};
use crate::engine::request::MAX_XREF_SCAN_INSNS;

const MAX_XREF_HITS_PER_TARGET: usize = 64;

/// Built cross-reference lookup table keyed by target virtual address.
#[derive(Debug, Clone)]
pub struct XrefIndex {
    pub to_target: BTreeMap<u64, Vec<XrefHit>>,
    pub scanned_insns: usize,
    pub capped: bool,
}

#[derive(Debug, Clone)]
struct FuncRange {
    start: u64,
    end: u64,
    name: String,
}

struct PendingHit {
    idx: usize,
    from_va: u64,
    target_va: u64,
    kind: &'static str,
}

fn in_sorted_ranges(ranges: &[(u64, u64)], va: u64) -> bool {
    if va == 0 {
        return false;
    }
    let pos = ranges.partition_point(|&(start, _)| start <= va);
    if pos > 0 {
        let (start, end) = ranges[pos - 1];
        return va >= start && va < end;
    }
    false
}

fn build_section_ranges(sections: &[RichSection], want_code: bool) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = sections
        .iter()
        .filter(|s| s.va != 0 && !s.is_debug && s.is_code == want_code)
        .filter_map(|s| {
            let span = s.virtual_size.max(s.size);
            if span > 0 {
                Some((s.va, s.va.saturating_add(span)))
            } else {
                None
            }
        })
        .collect();
    ranges.sort_unstable();
    ranges
}

fn build_func_ranges(funcs: &[RichSymbol], code_ranges: &[(u64, u64)]) -> Vec<FuncRange> {
    let mut entries: Vec<(u64, u64, bool, String)> = funcs
        .iter()
        .filter(|f| f.va != 0 && f.kind != "data" && !f.name.is_empty())
        .map(|f| (f.va, f.size, f.is_user, f.name.clone()))
        .collect();

    entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| Reverse(a.1).cmp(&Reverse(b.1)))
            .then_with(|| Reverse(a.2).cmp(&Reverse(b.2)))
            .then_with(|| a.3.cmp(&b.3))
    });
    entries.dedup_by(|a, b| a.0 == b.0);

    let mut ranges = Vec::with_capacity(entries.len());
    for i in 0..entries.len() {
        let (start, size, _, ref name) = entries[i];
        let end = if size > 0 {
            start.saturating_add(size)
        } else {
            let sec_end = code_ranges
                .iter()
                .find(|&&(s, e)| start >= s && start < e)
                .map(|&(_, e)| e)
                .unwrap_or_else(|| start.saturating_add(0x10_000));
            let next_start = entries.get(i + 1).map(|e| e.0);
            let inferred = match next_start {
                Some(ns) if ns > start && ns < sec_end => ns,
                _ => sec_end,
            };
            // Avoid letting zero-sized CRT stubs swallow adjacent static functions
            let is_crt_stub = matches!(
                name.as_str(),
                "frame_dummy"
                    | "__do_global_dtors_aux"
                    | "register_tm_clones"
                    | "deregister_tm_clones"
                    | "_start"
            );
            if is_crt_stub {
                inferred.min(start.saturating_add(32))
            } else {
                inferred
            }
        };
        if end > start {
            ranges.push(FuncRange {
                start,
                end,
                name: name.clone(),
            });
        }
    }
    ranges
}

fn resolve_func_name(ranges: &[FuncRange], va: u64) -> Option<String> {
    let pos = ranges.partition_point(|r| r.start <= va);
    if pos > 0 {
        let r = &ranges[pos - 1];
        if va >= r.start && va < r.end {
            return Some(r.name.clone());
        }
    }
    None
}

fn section_code_slice<'a>(data: &'a [u8], sec: &RichSection) -> Option<&'a [u8]> {
    if !sec.is_code || sec.size == 0 || sec.va == 0 {
        return None;
    }
    let start = usize::try_from(sec.offset).ok()?;
    if start >= data.len() {
        return None;
    }
    let end = start
        .saturating_add(usize::try_from(sec.size).unwrap_or(usize::MAX))
        .min(data.len());
    if start < end {
        Some(&data[start..end])
    } else {
        None
    }
}

fn record_resolved_hit(
    to_target: &mut BTreeMap<u64, Vec<XrefHit>>,
    func_ranges: &[FuncRange],
    hit: PendingHit,
    insn_text: String,
    context: Vec<String>,
) {
    let bucket = to_target.entry(hit.target_va).or_default();
    if bucket.len() >= MAX_XREF_HITS_PER_TARGET {
        return;
    }
    if bucket
        .iter()
        .any(|existing| existing.from_va == hit.from_va && existing.kind == hit.kind)
    {
        return;
    }
    bucket.push(XrefHit {
        from_va: hit.from_va,
        from_func: resolve_func_name(func_ranges, hit.from_va),
        kind: hit.kind.to_string(),
        insn: insn_text,
        context,
    });
}

fn flush_pending<T, F>(
    pending: &mut VecDeque<PendingHit>,
    window: &VecDeque<(usize, u64, T)>,
    max_flush_idx: usize,
    func_ranges: &[FuncRange],
    to_target: &mut BTreeMap<u64, Vec<XrefHit>>,
    mut format_item: F,
) where
    F: FnMut(&T) -> String,
{
    while let Some(front) = pending.front() {
        if front.idx > max_flush_idx {
            break;
        }
        let Some(hit) = pending.pop_front() else {
            break;
        };
        let lo = hit.idx.saturating_sub(2);
        let hi = hit.idx.saturating_add(2);
        let mut insn_text = String::new();
        let mut context = Vec::with_capacity(5);
        for (w_idx, w_va, item) in window {
            if *w_idx >= lo && *w_idx <= hi {
                let text = format_item(item);
                if *w_idx == hit.idx {
                    insn_text = text.clone();
                }
                context.push(format!("0x{:x}: {}", w_va, text));
            }
        }
        record_resolved_hit(to_target, func_ranges, hit, insn_text, context);
    }
}

/// Build a deterministic cross-reference index via a single linear pass over executable (`is_code`) sections,
/// stopping cleanly at `max_insns.min(MAX_XREF_SCAN_INSNS)`.
pub fn build_xref_index(
    data: &[u8],
    sections: &[RichSection],
    bitness: u32,
    arch: &str,
    funcs: &[RichSymbol],
    str_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
    max_insns: usize,
) -> XrefIndex {
    let cap = max_insns.min(MAX_XREF_SCAN_INSNS);
    let arch_low = arch.to_ascii_lowercase();
    let is_arm64 = matches!(arch_low.as_str(), "aarch64" | "arm64" | "aarch64_ilp32");
    let is_x86 = matches!(arch_low.as_str(), "x86" | "x86_64" | "amd64" | "i386");

    if !is_arm64 && !is_x86 {
        return XrefIndex {
            to_target: BTreeMap::new(),
            scanned_insns: 0,
            capped: false,
        };
    }

    let code_ranges = build_section_ranges(sections, true);
    let data_ranges = build_section_ranges(sections, false);
    let func_ranges = build_func_ranges(funcs, &code_ranges);
    let func_vas: BTreeSet<u64> = funcs.iter().filter(|f| f.va != 0).map(|f| f.va).collect();

    let mut to_target: BTreeMap<u64, Vec<XrefHit>> = BTreeMap::new();
    let mut scanned_insns = 0usize;
    let mut capped = false;

    if is_x86 {
        let bits = if arch_low == "x86" || arch_low == "i386" {
            32
        } else if bitness == 16 || bitness == 32 || bitness == 64 {
            bitness
        } else {
            64
        };
        let mut formatter = make_intel_formatter();

        for sec in sections {
            let Some(slice) = section_code_slice(data, sec) else {
                continue;
            };
            if scanned_insns >= cap {
                capped = true;
                break;
            }

            let mut decoder = Decoder::with_ip(bits, slice, sec.va, DecoderOptions::NONE);
            let mut window: VecDeque<(usize, u64, Instruction)> = VecDeque::with_capacity(5);
            let mut pending: VecDeque<PendingHit> = VecDeque::new();
            let mut sec_idx = 0usize;

            while decoder.can_decode() {
                if scanned_insns >= cap {
                    capped = true;
                    break;
                }
                let instr = decoder.decode();
                let from_va = instr.ip();
                let flow = classify_x86_flow(&instr);
                scanned_insns += 1;

                if window.len() == 5 {
                    window.pop_front();
                }
                window.push_back((sec_idx, from_va, instr));

                let mut handled_target: Option<u64> = None;

                if let Some(call_va) = extract_x86_call_target(&instr) {
                    let known = sym_map.contains_key(&call_va) || func_vas.contains(&call_va);
                    let valid_call = if flow == X86Flow::Call {
                        known || in_sorted_ranges(&code_ranges, call_va)
                    } else {
                        known || in_sorted_ranges(&data_ranges, call_va)
                    };
                    if valid_call {
                        pending.push_back(PendingHit {
                            idx: sec_idx,
                            from_va,
                            target_va: call_va,
                            kind: "call",
                        });
                        handled_target = Some(call_va);
                    }
                } else if let Some(branch_va) = extract_x86_branch_target(&instr) {
                    if branch_va != 0
                        && (sym_map.contains_key(&branch_va) || func_vas.contains(&branch_va))
                    {
                        pending.push_back(PendingHit {
                            idx: sec_idx,
                            from_va,
                            target_va: branch_va,
                            kind: "jmp",
                        });
                        handled_target = Some(branch_va);
                    }
                }

                if !matches!(flow, X86Flow::IndirectCall | X86Flow::IndirectBranch) {
                    for (cand_va, allow_sec) in extract_x86_data_candidates(&instr) {
                        if handled_target == Some(cand_va) {
                            continue;
                        }
                        let is_hit = str_map.contains_key(&cand_va)
                            || sym_map.contains_key(&cand_va)
                            || (allow_sec && in_sorted_ranges(&data_ranges, cand_va));
                        if is_hit {
                            pending.push_back(PendingHit {
                                idx: sec_idx,
                                from_va,
                                target_va: cand_va,
                                kind: "data_ref",
                            });
                        }
                    }
                }

                if sec_idx >= 2 {
                    flush_pending(
                        &mut pending,
                        &window,
                        sec_idx - 2,
                        &func_ranges,
                        &mut to_target,
                        |instr| format_x86_insn_text(&mut formatter, instr),
                    );
                }
                sec_idx += 1;
            }

            flush_pending(
                &mut pending,
                &window,
                usize::MAX,
                &func_ranges,
                &mut to_target,
                |instr| format_x86_insn_text(&mut formatter, instr),
            );
            if capped {
                break;
            }
        }
    } else {
        for sec in sections {
            let Some(slice) = section_code_slice(data, sec) else {
                continue;
            };
            if slice.len() < 4 {
                continue;
            }
            if scanned_insns >= cap {
                capped = true;
                break;
            }

            let mut adrp_page = [None; 31];
            let mut window: VecDeque<(usize, u64, String)> = VecDeque::with_capacity(5);
            let mut pending: VecDeque<PendingHit> = VecDeque::new();
            let mut sec_idx = 0usize;
            let mut pos = 0usize;

            while pos + 4 <= slice.len() {
                if scanned_insns >= cap {
                    capped = true;
                    break;
                }
                let word = u32::from_le_bytes(slice[pos..pos + 4].try_into().unwrap());
                let from_va = sec.va.wrapping_add(pos as u64);
                let dec = decode_arm64_word(word, from_va, &mut adrp_page);
                scanned_insns += 1;
                pos += 4;

                if window.len() == 5 {
                    window.pop_front();
                }
                window.push_back((sec_idx, from_va, dec.text));

                match dec.flow {
                    Arm64Flow::Call(target_va) => {
                        if target_va != 0
                            && (sym_map.contains_key(&target_va)
                                || func_vas.contains(&target_va)
                                || in_sorted_ranges(&code_ranges, target_va))
                        {
                            pending.push_back(PendingHit {
                                idx: sec_idx,
                                from_va,
                                target_va,
                                kind: "call",
                            });
                        }
                    }
                    Arm64Flow::Branch(target_va) | Arm64Flow::CondBranch(target_va) => {
                        if target_va != 0
                            && (sym_map.contains_key(&target_va) || func_vas.contains(&target_va))
                        {
                            pending.push_back(PendingHit {
                                idx: sec_idx,
                                from_va,
                                target_va,
                                kind: "jmp",
                            });
                        }
                    }
                    _ => {}
                }

                if let Some(target_va) = dec.data_ref {
                    if target_va != 0
                        && (str_map.contains_key(&target_va)
                            || sym_map.contains_key(&target_va)
                            || in_sorted_ranges(&data_ranges, target_va))
                    {
                        pending.push_back(PendingHit {
                            idx: sec_idx,
                            from_va,
                            target_va,
                            kind: "data_ref",
                        });
                    }
                }

                if sec_idx >= 2 {
                    flush_pending(
                        &mut pending,
                        &window,
                        sec_idx - 2,
                        &func_ranges,
                        &mut to_target,
                        |text| text.clone(),
                    );
                }
                sec_idx += 1;
            }

            flush_pending(
                &mut pending,
                &window,
                usize::MAX,
                &func_ranges,
                &mut to_target,
                |text| text.clone(),
            );
            if capped {
                break;
            }
        }
    }

    XrefIndex {
        to_target,
        scanned_insns,
        capped,
    }
}

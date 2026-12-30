//! Drill-down actions: `disasm`, `xrefs`, `query` (`strings`/`functions`/`imports`/`crypto`/`members`), and `bytes`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};

use crate::crypto::{scan_extended_crypto, scan_notable_byte_arrays};
use crate::disasm::format_hexdump;
use crate::engine::container::ResolvedPayload;
use crate::engine::disasm_vm::{disasm_dalvik_code, disasm_jvm_method, disasm_python_code};
use crate::engine::model::{DisasmResult, RichImport, RichString, RichSymbol, XrefHit};
use crate::engine::request::{
    parse_address_ref, ActionRequest, AddressRef, QueryKind, MAX_MEMBER_DECOMPRESS_BYTES,
    MAX_XREF_SCAN_INSNS,
};
use crate::engine::triage::{
    attach_native_xrefs, build_native_maps, classify_string_tag, collect_py_codes,
    crypto_hits_to_json, disasm_native_at_va, disasm_result_to_json, extract_native_strings,
    extract_strings_from_slice, find_native_main_candidate, hex_u64, inspect_target,
    is_boilerplate_string, preview_string, select_dex_entry_method, select_jvm_entry_method,
    select_py_entry_code, sort_ranked_strings, strings_to_json, xor_hits_to_json, InspectedTarget,
};
use crate::engine::xrefs::build_xref_index;
use crate::entropy::shannon_entropy;
use crate::formats::classfile::{parse_class_rich, ClassRichInfo, JavaMethodInfo};
use crate::formats::dex::{read_dex_method_insns, DexRichInfo};
use crate::formats::native::{offset_to_va, parse_native_rich, va_to_offset, NativeRichInfo};
use crate::formats::pyc::{PyCodeObject, PycRichInfo};
use crate::formats::pyinstaller::{extract_pyi_entry, list_pyz_modules};
use crate::formats::zip::{extract_zip_member_streaming, ZipEntryMeta};
use crate::hunter::{apply_single_byte_xor, hunt_patterns};
use crate::json::JsonValue;
use crate::progress::ProgressReporter;

const MAX_QUERY_STRING_PREVIEW: usize = 512;

fn rva_to_va(native: &NativeRichInfo, rva: u64) -> u64 {
    for sec in &native.sections {
        let span = sec.virtual_size.max(sec.size);
        if span > 0 && rva >= sec.rva && rva < sec.rva.saturating_add(span) {
            return sec.va.saturating_add(rva - sec.rva);
        }
    }
    native.image_base.saturating_add(rva)
}

fn is_va_in_executable_section(native: &NativeRichInfo, va: u64) -> bool {
    if va == 0 {
        return false;
    }
    native.sections.iter().any(|s| {
        if !s.is_code || s.va == 0 {
            return false;
        }
        let span = s.virtual_size.max(s.size);
        span > 0 && va >= s.va && va < s.va.saturating_add(span)
    })
}

fn lookup_func_size(native: &NativeRichInfo, va: u64) -> u64 {
    native
        .symbols
        .iter()
        .find(|s| s.va == va && s.size > 0)
        .map(|s| s.size)
        .or_else(|| {
            native
                .pdata_functions
                .iter()
                .find(|&&(pva, psz)| pva == va && psz > 0)
                .map(|&(_, psz)| psz)
        })
        .unwrap_or(0)
}

fn find_native_symbol_va(native: &NativeRichInfo, query: &str) -> Option<(u64, String, u64)> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }

    if let Some(hex) = q.strip_prefix("sub_") {
        if !hex.is_empty() {
            if let Ok(va) = u64::from_str_radix(hex, 16) {
                if va_to_offset(native, va).is_some() {
                    let sz = lookup_func_size(native, va);
                    return Some((va, format!("sub_{:x}", va), sz));
                }
            }
        }
    }

    // 1. Exact symbol match (prioritize functions & user symbols)
    let exact_sym = native
        .symbols
        .iter()
        .find(|s| s.va != 0 && s.name == q && s.kind == "func" && s.is_user)
        .or_else(|| {
            native
                .symbols
                .iter()
                .find(|s| s.va != 0 && s.name == q && s.kind == "func")
        })
        .or_else(|| native.symbols.iter().find(|s| s.va != 0 && s.name == q));
    if let Some(s) = exact_sym {
        let sz = if s.size > 0 {
            s.size
        } else {
            lookup_func_size(native, s.va)
        };
        return Some((s.va, s.name.clone(), sz));
    }

    if let Some(exp) = native.exports.iter().find(|e| e.va != 0 && e.name == q) {
        let sz = if exp.size > 0 {
            exp.size
        } else {
            lookup_func_size(native, exp.va)
        };
        return Some((exp.va, exp.name.clone(), sz));
    }

    if let Some((va, name)) = native.plt_stubs.iter().find(|(_, n)| n == q) {
        return Some((*va, name.clone(), 16));
    }

    // 2. Leading-underscore tolerant match for C/PE/Mach-O symbols (`main` <-> `_main`)
    let q_no_under = q.strip_prefix('_').unwrap_or(q);
    if let Some(s) = native.symbols.iter().find(|s| {
        s.va != 0
            && (s.name.strip_prefix('_').unwrap_or(&s.name) == q_no_under)
            && s.kind == "func"
    }) {
        let sz = if s.size > 0 {
            s.size
        } else {
            lookup_func_size(native, s.va)
        };
        return Some((s.va, s.name.clone(), sz));
    }

    // 3. Case-insensitive or unique substring fallback
    let q_low = q.to_ascii_lowercase();
    if let Some(s) = native
        .symbols
        .iter()
        .find(|s| s.va != 0 && s.kind == "func" && s.name.eq_ignore_ascii_case(q))
    {
        return Some((s.va, s.name.clone(), lookup_func_size(native, s.va)));
    }
    if let Some(s) = native
        .symbols
        .iter()
        .find(|s| s.va != 0 && s.kind == "func" && s.name.to_ascii_lowercase().contains(&q_low))
    {
        return Some((s.va, s.name.clone(), lookup_func_size(native, s.va)));
    }
    if let Some((va, name)) = native
        .plt_stubs
        .iter()
        .find(|(_, n)| n.to_ascii_lowercase().contains(&q_low))
    {
        return Some((*va, name.clone(), 16));
    }
    None
}

fn resolve_native_disasm_target(
    data: &[u8],
    native: &NativeRichInfo,
    target: Option<&str>,
) -> Result<(u64, u64, String, bool), String> {
    let Some(raw) = target else {
        if let Some(mc) = find_native_main_candidate(data, native) {
            let sz = lookup_func_size(native, mc.va);
            let label = mc.symbol.unwrap_or_else(|| hex_u64(mc.va));
            return Ok((mc.va, sz, label, sz == 0));
        }
        if native.entry_va != 0 {
            let sz = lookup_func_size(native, native.entry_va);
            return Ok((native.entry_va, sz, hex_u64(native.entry_va), sz == 0));
        }
        if let Some(sec) = native
            .sections
            .iter()
            .find(|s| s.is_code && s.size > 0 && s.va != 0)
        {
            return Ok((sec.va, 0, sec.name.clone(), true));
        }
        return Err("no disassembly target specified and binary has no entry point or code section".to_string());
    };

    match parse_address_ref(raw) {
        AddressRef::Va(va) => {
            if native.arch != "arm" && va_to_offset(native, va).is_none() {
                return Err(format!("VA 0x{:x} does not map to a file offset", va));
            }
            let sz = lookup_func_size(native, va);
            Ok((va, sz, hex_u64(va), false))
        }
        AddressRef::Rva(rva) => {
            let va = rva_to_va(native, rva);
            if native.arch != "arm" && va_to_offset(native, va).is_none() {
                return Err(format!(
                    "RVA 0x{:x} (VA 0x{:x}) does not map to a file offset",
                    rva, va
                ));
            }
            let sz = lookup_func_size(native, va);
            Ok((va, sz, hex_u64(va), false))
        }
        AddressRef::FileOffset(off) => {
            let va = offset_to_va(native, off).ok_or_else(|| {
                format!(
                    "file offset 0x{:x} does not map into any loaded section",
                    off
                )
            })?;
            let sz = lookup_func_size(native, va);
            Ok((va, sz, hex_u64(va), false))
        }
        AddressRef::Symbol(sym) => {
            let Some((va, label, sz)) = find_native_symbol_va(native, &sym) else {
                return Err(format!("symbol or target '{}' not found in native binary", sym));
            };
            if !native.sections.is_empty() && !is_va_in_executable_section(native, va) {
                return Err(format!(
                    "symbol '{}' at 0x{:x} is not inside an executable section (use action='xrefs' or 'bytes')",
                    label, va
                ));
            }
            Ok((va, sz, label, sz == 0))
        }
    }
}

fn require_member_hint_for_container(action: &str, target: &InspectedTarget) -> Option<String> {
    match target {
        InspectedTarget::Zip { entries, .. } => {
            let sample: Vec<&str> = entries
                .iter()
                .filter(|e| !e.unsafe_path && !e.name.ends_with('/'))
                .take(8)
                .map(|e| e.name.as_str())
                .collect();
            Some(format!(
                "ZIP container requires 'member' for action '{}'. Run query(kind='members') or specify member (sample: {})",
                action,
                if sample.is_empty() {
                    "<empty>".to_string()
                } else {
                    sample.join(", ")
                }
            ))
        }
        InspectedTarget::Pyz {
            encrypted, modules, ..
        } => {
            if *encrypted {
                Some(format!(
                    "PYZ archive is encrypted; action '{}' cannot inspect modules without decryption",
                    action
                ))
            } else {
                let sample: Vec<String> = modules.iter().take(8).map(|m| format!("pyz:{}", m)).collect();
                Some(format!(
                    "PYZ archive requires 'member' for action '{}' (sample: {})",
                    action,
                    sample.join(", ")
                ))
            }
        }
        _ => None,
    }
}

fn disasm_response_json(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    res: &DisasmResult,
    target_label: &str,
    include_va: bool,
    extra_dex_member: Option<&str>,
) -> JsonValue {
    let mut entries: Vec<(String, JsonValue)> = vec![
        ("schemaVersion".to_string(), JsonValue::str_val("3.0.0")),
        ("action".to_string(), JsonValue::str_val("disasm")),
        ("status".to_string(), JsonValue::str_val("succeeded")),
    ];
    if !payload.member_chain.is_empty() {
        entries.push((
            "memberChain".to_string(),
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    if let Some(dm) = extra_dex_member {
        entries.push(("dexMember".to_string(), JsonValue::str_val(dm)));
    }
    if let JsonValue::Object(inner) =
        disasm_result_to_json(res, target_label, include_va, Some(req.max_insns))
    {
        entries.extend(inner);
    }
    let line_count = res.lines.len().min(req.max_insns);
    entries.push((
        "budget".to_string(),
        JsonValue::obj(vec![
            ("stdoutBytes", JsonValue::Uint(0)),
            ("truncated", JsonValue::Bool(false)),
            ("maxInsns", JsonValue::Uint(req.max_insns as u64)),
            ("lineCount", JsonValue::Uint(line_count as u64)),
        ]),
    ));
    JsonValue::Object(entries)
}

fn select_py_code_by_target<'a>(
    codes: &[&'a PyCodeObject],
    target: Option<&str>,
    root: &'a PyCodeObject,
    minor: Option<u8>,
) -> Result<&'a PyCodeObject, String> {
    let Some(raw) = target else {
        return Ok(select_py_entry_code(root, minor));
    };
    let q = raw.trim();
    if let Some(co) = codes.iter().copied().find(|c| c.qualname == q || c.name == q) {
        return Ok(co);
    }
    let stripped = q.strip_prefix("<module>.").unwrap_or(q);
    if let Some(co) = codes
        .iter()
        .copied()
        .find(|c| c.qualname == stripped || c.name == stripped)
    {
        return Ok(co);
    }
    let q_low = stripped.to_ascii_lowercase();
    if let Some(co) = codes.iter().copied().find(|c| {
        c.qualname.to_ascii_lowercase().contains(&q_low)
            || c.name.to_ascii_lowercase().contains(&q_low)
    }) {
        return Ok(co);
    }
    let sample: Vec<&str> = codes
        .iter()
        .take(10)
        .map(|c| {
            if !c.qualname.is_empty() {
                c.qualname.as_str()
            } else {
                c.name.as_str()
            }
        })
        .collect();
    Err(format!(
        "Python code object '{}' not found (available: {})",
        q,
        sample.join(", ")
    ))
}

fn select_jvm_method_by_target<'a>(
    cls: &'a ClassRichInfo,
    target: Option<&str>,
) -> Result<&'a JavaMethodInfo, String> {
    if let Some(raw) = target {
        let q = raw.trim();
        let method_part = q.rsplit('.').next().unwrap_or(q);
        if let Some(m) = cls.methods.iter().find(|m| {
            m.code.is_some()
                && (m.name == q
                    || format!("{}.{}", cls.this_class, m.name) == q
                    || format!("{}{}", m.name, m.descriptor) == q
                    || m.name == method_part)
        }) {
            return Ok(m);
        }
        let q_low = method_part.to_ascii_lowercase();
        if let Some(m) = cls
            .methods
            .iter()
            .find(|m| m.code.is_some() && m.name.to_ascii_lowercase().contains(&q_low))
        {
            return Ok(m);
        }
        let sample: Vec<&str> = cls.methods.iter().take(10).map(|m| m.name.as_str()).collect();
        return Err(format!(
            "JVM method '{}' not found in {} (methods: {})",
            q,
            cls.this_class,
            sample.join(", ")
        ));
    }

    select_jvm_entry_method(cls)
        .ok_or_else(|| format!("class '{}' has no method with bytecode", cls.this_class))
}

fn try_extract_jar_class_for_target(
    payload: &ResolvedPayload,
    entries: &[ZipEntryMeta],
    target: &str,
) -> Option<crate::formats::classfile::ClassRichInfo> {
    let clean = target.trim().replace('\\', "/");
    let before_paren = clean.split('(').next().unwrap_or(&clean);
    let prefix = if let Some((cls, _)) = before_paren.rsplit_once('.') {
        if cls.is_empty() {
            None
        } else {
            Some(cls.replace('.', "/"))
        }
    } else if let Some((cls, _)) = before_paren.rsplit_once('/') {
        if cls.is_empty() {
            None
        } else {
            Some(cls.to_string())
        }
    } else {
        None
    }?;
    let wanted = format!("{}.class", prefix);
    let entry = entries.iter().find(|e| e.name == wanted)?;

    let bytes = if let Some(ref path) = payload.source_file_path {
        let mut f = File::open(path).ok()?;
        extract_zip_member_streaming(&mut f, entry, MAX_MEMBER_DECOMPRESS_BYTES).ok()?
    } else if !payload.data.is_empty() {
        let mut cur = Cursor::new(payload.data.as_slice());
        extract_zip_member_streaming(&mut cur, entry, MAX_MEMBER_DECOMPRESS_BYTES).ok()?
    } else {
        return None;
    };
    parse_class_rich(&bytes)
}

fn disasm_python_rich(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    rich: &PycRichInfo,
) -> Result<JsonValue, String> {
    let root = rich
        .root
        .as_ref()
        .ok_or_else(|| "PYC payload has no parsed root CodeObject".to_string())?;
    let mut codes = Vec::new();
    collect_py_codes(root, &mut codes);
    let chosen =
        select_py_code_by_target(&codes, req.target.as_deref(), root, rich.python_minor)?;
    let res = disasm_python_code(chosen, rich.python_minor, req.max_insns);
    let label = if !chosen.qualname.is_empty() {
        chosen.qualname.clone()
    } else {
        chosen.name.clone()
    };
    Ok(disasm_response_json(payload, req, &res, &label, false, None))
}

/// Runs the `disasm` action across Native, `.pyc`/PyInstaller, `.class`/JAR, and `.dex`/APK targets.
pub(crate) fn run_disasm(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Inspecting disassembly target");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("disasm", &target) {
        return Err(msg);
    }

    progress.emit("disasm", 70, "Disassembling target window");
    match target {
        InspectedTarget::Native {
            ref info, ref data, ..
        } => {
            let (strings, _, _) = extract_native_strings(data, info, req.min_len, false, false, None);
            let (sym_map, str_map) = build_native_maps(info, &strings);
            let (start_va, sz, label, stop_at_ret) =
                resolve_native_disasm_target(data, info, req.target.as_deref())?;
            let res = disasm_native_at_va(
                data,
                info,
                start_va,
                sz,
                req.max_insns,
                &sym_map,
                &str_map,
                stop_at_ret,
            )?;
            Ok(disasm_response_json(payload, req, &res, &label, true, None))
        }

        InspectedTarget::Pyc { ref rich, .. } => disasm_python_rich(payload, req, rich),

        InspectedTarget::PyInstaller {
            ref info,
            ref main_pyc_rich,
            ..
        } => {
            let pyc = main_pyc_rich.as_ref().ok_or_else(|| {
                let sample = info.main_scripts.join(", ");
                format!(
                    "PyInstaller main .pyc could not be auto-extracted; pass member='pyi:<entry>' (main scripts: {})",
                    sample
                )
            })?;
            disasm_python_rich(payload, req, pyc)
        }

        InspectedTarget::Class { ref rich, .. } => {
            let m = select_jvm_method_by_target(rich, req.target.as_deref())?;
            let res = disasm_jvm_method(rich, m, req.max_insns);
            let label = format!("{}.{}", rich.this_class, m.name);
            Ok(disasm_response_json(payload, req, &res, &label, false, None))
        }

        InspectedTarget::Jar {
            ref entries,
            ref inspected_class,
            ref user_classes,
            ..
        } => {
            let custom_cls = req
                .target
                .as_deref()
                .and_then(|t| try_extract_jar_class_for_target(payload, entries, t));
            let cls_ref = custom_cls.as_ref().or(inspected_class.as_ref()).ok_or_else(|| {
                format!(
                    "JAR has no auto-inspected .class; specify member='<class>' (sample: {})",
                    user_classes
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?;
            let m = select_jvm_method_by_target(cls_ref, req.target.as_deref())?;
            let res = disasm_jvm_method(cls_ref, m, req.max_insns);
            let label = format!("{}.{}", cls_ref.this_class, m.name);
            Ok(disasm_response_json(payload, req, &res, &label, false, None))
        }

        InspectedTarget::Dex { ref rich, ref data } => {
            let dex_bundle = vec![("classes.dex".to_string(), data.clone(), rich.clone())];
            disasm_from_dex_bundle(payload, req, &dex_bundle, None, None)
        }

        InspectedTarget::Apk {
            ref dexes,
            ref manifest,
            ..
        } => {
            let pkg = manifest.as_ref().and_then(|m| m.package.as_deref());
            let launcher = manifest.as_ref().and_then(|m| m.launcher_activity.as_deref());
            disasm_from_dex_bundle(payload, req, dexes, pkg, launcher)
        }

        InspectedTarget::Wasm { ref rich, .. } => {
            let tgt = req.target.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let chosen_idx: Option<u32> = if let Some(t) = tgt {
                rich.exports
                    .iter()
                    .find(|(n, k, _)| k == "func" && n.eq_ignore_ascii_case(t))
                    .map(|(_, _, idx)| *idx)
                    .or_else(|| {
                        rich.func_names
                            .iter()
                            .find(|(_, n)| n.eq_ignore_ascii_case(t))
                            .map(|(idx, _)| *idx)
                    })
                    .or_else(|| {
                        let stripped = t.strip_prefix("func_").unwrap_or(t);
                        if let Some(hex) = stripped.strip_prefix("0x").or_else(|| stripped.strip_prefix("0X")) {
                            u32::from_str_radix(hex, 16).ok()
                        } else {
                            stripped.parse::<u32>().ok()
                        }
                    })
            } else {
                rich.exports
                    .iter()
                    .find(|(_, k, _)| k == "func")
                    .map(|(_, _, idx)| *idx)
                    .or_else(|| rich.code_bodies.first().map(|(idx, _)| *idx))
            };
            let func_idx = chosen_idx.ok_or_else(|| {
                let names: Vec<String> = rich
                    .exports
                    .iter()
                    .filter(|(_, k, _)| k == "func")
                    .map(|(n, _, idx)| format!("{}({})", n, idx))
                    .take(10)
                    .collect();
                format!(
                    "WASM target {:?} not found (exported funcs: {})",
                    tgt,
                    names.join(", ")
                )
            })?;
            let res = crate::engine::disasm_vm::disasm_wasm_function(rich, func_idx, req.max_insns);
            let label = res
                .symbol
                .clone()
                .unwrap_or_else(|| format!("func_{}", func_idx));
            Ok(disasm_response_json(payload, req, &res, &label, false, None))
        }
        InspectedTarget::Raw { .. } => {
            Err("cannot disassemble RAW binary with unknown architecture; use action='bytes'".to_string())
        }
        InspectedTarget::Zip { .. } | InspectedTarget::Pyz { .. } => unreachable!(),
    }
}

fn disasm_from_dex_bundle(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    dexes: &[(String, Vec<u8>, DexRichInfo)],
    package: Option<&str>,
    launcher: Option<&str>,
) -> Result<JsonValue, String> {
    if dexes.is_empty() {
        return Err("no DEX bytecode found in target".to_string());
    }

    if let Some(raw_target) = req.target.as_deref() {
        let q = raw_target.trim();
        let q_low = q.to_ascii_lowercase();
        let mut native_hit: Option<String> = None;

        for (dex_name, dex_bytes, rich) in dexes {
            // Priority 1: exact match `Class.method`, `Class.method(proto)`, or `method` (with code)
            for cls in &rich.classes {
                let short_cls = cls.name.rsplit('.').next().unwrap_or(&cls.name);
                for m in &cls.methods {
                    let full = format!("{}.{}", m.class_name, m.name);
                    let with_proto = format!("{}.{}{}", m.class_name, m.name, m.proto);
                    let short_full = format!("{}.{}", short_cls, m.name);
                    let exact = full == q || with_proto == q || short_full == q || m.name == q;
                    if exact {
                        if m.code_off != 0 {
                            if let Some(insns) = read_dex_method_insns(dex_bytes, m.code_off) {
                                let mut res = disasm_dalvik_code(
                                    &insns,
                                    &rich.strings,
                                    &rich.types,
                                    &rich.fields,
                                    &rich.methods,
                                    req.max_insns,
                                );
                                res.symbol = Some(with_proto.clone());
                                return Ok(disasm_response_json(
                                    payload,
                                    req,
                                    &res,
                                    &with_proto,
                                    false,
                                    Some(dex_name),
                                ));
                            }
                        } else if m.is_native && native_hit.is_none() {
                            native_hit = Some(with_proto);
                        }
                    }
                }
            }

            // Priority 2: substring match on non-framework classes with bytecode
            for cls in &rich.classes {
                if cls.is_framework {
                    continue;
                }
                for m in &cls.methods {
                    if m.code_off == 0 {
                        continue;
                    }
                    let full = format!("{}.{}", m.class_name, m.name);
                    if full.to_ascii_lowercase().contains(&q_low) {
                        if let Some(insns) = read_dex_method_insns(dex_bytes, m.code_off) {
                            let with_proto = format!("{}.{}{}", m.class_name, m.name, m.proto);
                            let mut res = disasm_dalvik_code(
                                &insns,
                                &rich.strings,
                                &rich.types,
                                &rich.fields,
                                &rich.methods,
                                req.max_insns,
                            );
                            res.symbol = Some(with_proto.clone());
                            return Ok(disasm_response_json(
                                payload,
                                req,
                                &res,
                                &with_proto,
                                false,
                                Some(dex_name),
                            ));
                        }
                    }
                }
            }
        }

        if let Some(native_sym) = native_hit {
            return Err(format!(
                "method '{}' is ACC_NATIVE (no Dalvik bytecode); inspect native libraries via member='lib/<abi>/<name>.so'",
                native_sym
            ));
        }
        return Err(format!("Dalvik method '{}' not found in DEX", q));
    }

    let Some((dex_bytes, rich, method)) = select_dex_entry_method(dexes, package, launcher) else {
        return Err("no Dalvik method with bytecode found in DEX".to_string());
    };
    let dex_name = dexes
        .iter()
        .find(|(_, _, r)| std::ptr::eq(r, rich))
        .map(|(n, _, _)| n.as_str());
    let insns = read_dex_method_insns(dex_bytes, method.code_off)
        .ok_or_else(|| "failed decoding Dalvik code_item for entry method".to_string())?;
    let mut res = disasm_dalvik_code(
        &insns,
        &rich.strings,
        &rich.types,
        &rich.fields,
        &rich.methods,
        req.max_insns,
    );
    let label = format!("{}.{}{}", method.class_name, method.name, method.proto);
    res.symbol = Some(label.clone());
    Ok(disasm_response_json(
        payload,
        req,
        &res,
        &label,
        false,
        dex_name,
    ))
}

// ============================================================================
// Action: `xrefs`
// ============================================================================

/// Runs the `xrefs` action resolving code references to a VA, RVA, symbol, API name, or string.
pub(crate) fn run_xrefs(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    let target_raw = req
        .target
        .as_deref()
        .ok_or_else(|| "action 'xrefs' requires 'target' (VA, RVA, symbol, API, or string)".to_string())?;

    progress.emit("parse", 25, "Inspecting target for cross-references");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("xrefs", &target) {
        return Err(msg);
    }

    progress.emit("xrefs", 65, "Scanning code cross-references");
    let limit = req.limit.clamp(1, 100);

    match target {
        InspectedTarget::Native {
            ref info, ref data, ..
        } => {
            let (strings, _, _) = extract_native_strings(data, info, 2, false, false, None);
            let (sym_map, str_map) = build_native_maps(info, &strings);
            let xref_idx = build_xref_index(
                data,
                &info.sections,
                u32::from(info.bitness),
                &info.arch,
                &info.symbols,
                &str_map,
                &sym_map,
                MAX_XREF_SCAN_INSNS,
            );

            let mut target_vas: Vec<(u64, String)> = Vec::new();
            let mut push_tva = |va: u64, label: String| {
                if va != 0 && !target_vas.iter().any(|(v, _)| *v == va) {
                    target_vas.push((va, label));
                }
            };

            match parse_address_ref(target_raw) {
                AddressRef::Va(va) => {
                    let lbl = sym_map
                        .get(&va)
                        .cloned()
                        .or_else(|| str_map.get(&va).map(|s| preview_string(s, 60)))
                        .unwrap_or_else(|| hex_u64(va));
                    push_tva(va, lbl);
                }
                AddressRef::Rva(rva) => {
                    let va = rva_to_va(info, rva);
                    let lbl = sym_map
                        .get(&va)
                        .cloned()
                        .or_else(|| str_map.get(&va).map(|s| preview_string(s, 60)))
                        .unwrap_or_else(|| hex_u64(va));
                    push_tva(va, lbl);
                }
                AddressRef::FileOffset(off) => {
                    let va = offset_to_va(info, off).ok_or_else(|| {
                        format!(
                            "file offset 0x{:x} does not map into any loaded section",
                            off
                        )
                    })?;
                    push_tva(va, hex_u64(va));
                }
                AddressRef::Symbol(q) => {
                    let q_low = q.to_ascii_lowercase();
                    let q_no_under = q.strip_prefix('_').unwrap_or(&q);

                    if let Some((va, lbl, _)) = find_native_symbol_va(info, &q) {
                        push_tva(va, lbl);
                    }
                    for s in &info.symbols {
                        if s.va != 0
                            && (s.name == q
                                || s.name.strip_prefix('_').unwrap_or(&s.name) == q_no_under
                                || s.name.to_ascii_lowercase().contains(&q_low))
                        {
                            push_tva(s.va, s.name.clone());
                        }
                    }
                    for exp in &info.exports {
                        if exp.va != 0 && exp.name.to_ascii_lowercase().contains(&q_low) {
                            push_tva(exp.va, exp.name.clone());
                        }
                    }
                    for (va, name) in &info.plt_stubs {
                        if *va != 0 && name.to_ascii_lowercase().contains(&q_low) {
                            push_tva(*va, name.clone());
                        }
                    }
                    for imp in &info.imports {
                        if let Some(iat) = imp.iat_va {
                            if imp.symbol == q || imp.symbol.to_ascii_lowercase().contains(&q_low) {
                                push_tva(iat, imp.symbol.clone());
                            }
                        }
                    }
                    // Also match strings containing the query (case-sensitive first, then insensitive)
                    for s in &strings {
                        if let Some(va) = s.va {
                            if s.value.contains(&q) {
                                push_tva(va, preview_string(&s.value, 60));
                            }
                        }
                    }
                    for s in &strings {
                        if let Some(va) = s.va {
                            if s.value.to_ascii_lowercase().contains(&q_low) {
                                push_tva(va, preview_string(&s.value, 60));
                            }
                        }
                    }
                }
            }

            let mut all_hits: Vec<(u64, XrefHit)> = Vec::new();
            for (tva, _) in &target_vas {
                if let Some(hits) = xref_idx.to_target.get(tva) {
                    for h in hits {
                        all_hits.push((*tva, h.clone()));
                    }
                }
            }
            all_hits.sort_by(|a, b| {
                a.1.from_va
                    .cmp(&b.1.from_va)
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.1.kind.cmp(&b.1.kind))
            });
            all_hits.dedup_by(|a, b| {
                a.0 == b.0 && a.1.from_va == b.1.from_va && a.1.kind == b.1.kind
            });

            let total = all_hits.len();
            let page: Vec<JsonValue> = all_hits
                .iter()
                .skip(req.offset)
                .take(limit)
                .map(|(tva, h)| {
                    let mut e = vec![
                        ("targetVa", JsonValue::str_val(hex_u64(*tva))),
                        ("fromVa", JsonValue::str_val(hex_u64(h.from_va))),
                    ];
                    if let Some(ref fname) = h.from_func {
                        e.push(("fromFunc", JsonValue::str_val(fname)));
                    }
                    e.push(("kind", JsonValue::str_val(&h.kind)));
                    e.push(("insn", JsonValue::str_val(&h.insn)));
                    e.push((
                        "context",
                        JsonValue::Array(h.context.iter().map(JsonValue::str_val).collect()),
                    ));
                    JsonValue::obj(e)
                })
                .collect();

            let matched_json: Vec<JsonValue> = target_vas
                .iter()
                .take(16)
                .map(|(va, lbl)| {
                    JsonValue::obj(vec![
                        ("va", JsonValue::str_val(hex_u64(*va))),
                        ("label", JsonValue::str_val(lbl)),
                    ])
                })
                .collect();

            let returned = page.len();
            let mut root = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("xrefs")),
                ("status", JsonValue::str_val("succeeded")),
                ("target", JsonValue::str_val(target_raw)),
                ("matchedTargets", JsonValue::Array(matched_json)),
                ("scannedInsns", JsonValue::Uint(xref_idx.scanned_insns as u64)),
                ("scanCapped", JsonValue::Bool(xref_idx.capped)),
                ("items", JsonValue::Array(page)),
                (
                    "budget",
                    JsonValue::obj(vec![
                        ("stdoutBytes", JsonValue::Uint(0)),
                        ("truncated", JsonValue::Bool(false)),
                        ("total", JsonValue::Uint(total as u64)),
                        ("returned", JsonValue::Uint(returned as u64)),
                        ("offset", JsonValue::Uint(req.offset as u64)),
                        ("limit", JsonValue::Uint(limit as u64)),
                    ]),
                ),
            ];
            if !payload.member_chain.is_empty() {
                root.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }
            Ok(JsonValue::obj(root))
        }

        InspectedTarget::Pyc { ref rich, .. } => {
            xrefs_vm_python(payload, req, rich, target_raw, limit)
        }
        InspectedTarget::PyInstaller {
            ref main_pyc_rich, ..
        } => {
            let pyc = main_pyc_rich.as_ref().ok_or_else(|| {
                "PyInstaller main .pyc could not be extracted for bytecode xrefs; pass member='pyi:<entry>'"
                    .to_string()
            })?;
            xrefs_vm_python(payload, req, pyc, target_raw, limit)
        }
        InspectedTarget::Class { ref rich, .. } => {
            xrefs_vm_jvm(payload, req, rich, target_raw, limit)
        }
        InspectedTarget::Jar {
            ref inspected_class, ..
        } => {
            let cls = inspected_class
                .as_ref()
                .ok_or_else(|| "JAR has no auto-inspected .class for xrefs; pass member='<class>'".to_string())?;
            xrefs_vm_jvm(payload, req, cls, target_raw, limit)
        }
        InspectedTarget::Dex { ref rich, ref data } => {
            let dex_bundle = vec![("classes.dex".to_string(), data.clone(), rich.clone())];
            xrefs_vm_dex(payload, req, &dex_bundle, target_raw, limit)
        }
        InspectedTarget::Apk { ref dexes, .. } => {
            xrefs_vm_dex(payload, req, dexes, target_raw, limit)
        }
        InspectedTarget::Wasm { .. } | InspectedTarget::Raw { .. } => {
            Err("xrefs are not supported on RAW or WASM targets; use action='query' kind='strings'".to_string())
        }
        InspectedTarget::Zip { .. } | InspectedTarget::Pyz { .. } => unreachable!(),
    }
}

fn collect_bytecode_xref_hits(
    from_func: &str,
    lines: &[String],
    q: &str,
    q_low: &str,
    hits: &mut Vec<JsonValue>,
) {
    for (idx, line) in lines.iter().enumerate() {
        if line.contains(q) || line.to_ascii_lowercase().contains(q_low) {
            let start = idx.saturating_sub(2);
            let end = (idx + 3).min(lines.len());
            let ctx: Vec<JsonValue> = lines[start..end].iter().map(JsonValue::str_val).collect();
            hits.push(JsonValue::obj(vec![
                ("fromFunc", JsonValue::str_val(from_func)),
                ("kind", JsonValue::str_val("bytecode_ref")),
                ("insn", JsonValue::str_val(line)),
                ("context", JsonValue::Array(ctx)),
            ]));
        }
    }
}

fn finish_vm_xrefs(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    target_raw: &str,
    all_hits: Vec<JsonValue>,
    limit: usize,
) -> JsonValue {
    let total = all_hits.len();
    let page: Vec<JsonValue> = all_hits
        .into_iter()
        .skip(req.offset)
        .take(limit)
        .collect();
    let returned = page.len();
    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("xrefs")),
        ("status", JsonValue::str_val("succeeded")),
        ("target", JsonValue::str_val(target_raw)),
        ("items", JsonValue::Array(page)),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("total", JsonValue::Uint(total as u64)),
                ("returned", JsonValue::Uint(returned as u64)),
                ("offset", JsonValue::Uint(req.offset as u64)),
                ("limit", JsonValue::Uint(limit as u64)),
            ]),
        ),
    ];
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    JsonValue::obj(root)
}

fn xrefs_vm_python(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    rich: &PycRichInfo,
    target_raw: &str,
    limit: usize,
) -> Result<JsonValue, String> {
    let q = target_raw.trim();
    let q_low = q.to_ascii_lowercase();
    let mut codes = Vec::new();
    if let Some(ref root) = rich.root {
        collect_py_codes(root, &mut codes);
    }
    let mut hits = Vec::new();
    for co in codes {
        let res = disasm_python_code(co, rich.python_minor, 300);
        let label = if !co.qualname.is_empty() {
            co.qualname.as_str()
        } else {
            co.name.as_str()
        };
        collect_bytecode_xref_hits(label, &res.lines, q, &q_low, &mut hits);
    }
    Ok(finish_vm_xrefs(payload, req, target_raw, hits, limit))
}

fn xrefs_vm_jvm(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    rich: &crate::formats::classfile::ClassRichInfo,
    target_raw: &str,
    limit: usize,
) -> Result<JsonValue, String> {
    let q = target_raw.trim();
    let q_low = q.to_ascii_lowercase();
    let mut hits = Vec::new();
    for m in &rich.methods {
        if m.code.is_some() {
            let res = disasm_jvm_method(rich, m, 300);
            let label = format!("{}.{}", rich.this_class, m.name);
            collect_bytecode_xref_hits(&label, &res.lines, q, &q_low, &mut hits);
        }
    }
    Ok(finish_vm_xrefs(payload, req, target_raw, hits, limit))
}

fn xrefs_vm_dex(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    dexes: &[(String, Vec<u8>, DexRichInfo)],
    target_raw: &str,
    limit: usize,
) -> Result<JsonValue, String> {
    let q = target_raw.trim();
    let q_low = q.to_ascii_lowercase();
    let mut hits = Vec::new();
    let mut scanned_methods = 0usize;
    for (_, dex_bytes, rich) in dexes {
        for cls in &rich.classes {
            if cls.is_framework {
                continue;
            }
            for m in &cls.methods {
                if m.code_off == 0 || scanned_methods >= 512 {
                    continue;
                }
                scanned_methods += 1;
                if let Some(insns) = read_dex_method_insns(dex_bytes, m.code_off) {
                    let res = disasm_dalvik_code(
                        &insns,
                        &rich.strings,
                        &rich.types,
                        &rich.fields,
                        &rich.methods,
                        300,
                    );
                    let label = format!("{}.{}{}", m.class_name, m.name, m.proto);
                    collect_bytecode_xref_hits(&label, &res.lines, q, &q_low, &mut hits);
                }
            }
        }
    }
    Ok(finish_vm_xrefs(payload, req, target_raw, hits, limit))
}

// ============================================================================
// Action: `query`
// ============================================================================

/// Runs `query` across `strings`, `functions`, `imports`, `crypto`, or `members`.
pub(crate) fn run_query(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    let kind = req.kind.unwrap_or(QueryKind::Strings);
    match kind {
        QueryKind::Strings => run_query_strings(payload, req, progress),
        QueryKind::Functions => run_query_functions(payload, req, progress),
        QueryKind::Imports => run_query_imports(payload, req, progress),
        QueryKind::Crypto => run_query_crypto(payload, req, progress),
        QueryKind::Members => run_query_members(payload, req, progress),
    }
}

fn run_query_strings(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Inspecting target strings");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("query", &target) {
        return Err(msg);
    }

    progress.emit("query", 65, "Filtering and ranking strings");
    let mut strings: Vec<RichString> = match target {
        InspectedTarget::Native {
            ref info, ref data, ..
        } => {
            let (mut raw_strs, _, _) = extract_native_strings(
                data,
                info,
                req.min_len,
                req.include_code_sections,
                req.include_crt,
                req.section.as_deref(),
            );
            if req.annotate_xrefs {
                let (sym_map, str_map) = build_native_maps(info, &raw_strs);
                let xref_idx = build_xref_index(
                    data,
                    &info.sections,
                    u32::from(info.bitness),
                    &info.arch,
                    &info.symbols,
                    &str_map,
                    &sym_map,
                    MAX_XREF_SCAN_INSNS,
                );
                attach_native_xrefs(&mut raw_strs, &xref_idx);
            }
            if let Some(ref dn) = info.dot_net {
                let want_dn = req
                    .section
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(".net_us"))
                    .unwrap_or(true);
                if want_dn {
                    for s in &dn.user_strings {
                        raw_strs.push(RichString {
                            value: s.clone(),
                            offset: 0,
                            va: None,
                            section: ".net_us".to_string(),
                            tag: classify_string_tag(s).to_string(),
                            xrefs: Vec::new(),
                        });
                    }
                }
            }
            raw_strs
        }
        InspectedTarget::Pyc { ref rich, .. } => rich
            .all_strings
            .iter()
            .map(|s| RichString {
                value: s.clone(),
                offset: 0,
                va: None,
                section: ".pyc_marshal".to_string(),
                tag: classify_string_tag(s).to_string(),
                xrefs: Vec::new(),
            })
            .collect(),
        InspectedTarget::PyInstaller {
            ref main_pyc_rich, ..
        } => {
            let mut list = Vec::new();
            if let Some(ref pyc) = main_pyc_rich {
                for s in &pyc.all_strings {
                    list.push(RichString {
                        value: s.clone(),
                        offset: 0,
                        va: None,
                        section: "pyi_main".to_string(),
                        tag: classify_string_tag(s).to_string(),
                        xrefs: Vec::new(),
                    });
                }
            }
            list
        }
        InspectedTarget::Class { ref rich, .. } => rich
            .cp_strings
            .iter()
            .map(|s| RichString {
                value: s.clone(),
                offset: 0,
                va: None,
                section: "constant_pool".to_string(),
                tag: classify_string_tag(s).to_string(),
                xrefs: Vec::new(),
            })
            .collect(),
        InspectedTarget::Jar {
            ref inspected_class, ..
        } => inspected_class
            .as_ref()
            .map(|cls| {
                cls.cp_strings
                    .iter()
                    .map(|s| RichString {
                        value: s.clone(),
                        offset: 0,
                        va: None,
                        section: "constant_pool".to_string(),
                        tag: classify_string_tag(s).to_string(),
                        xrefs: Vec::new(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        InspectedTarget::Dex { ref rich, .. } => rich
            .strings
            .iter()
            .map(|s| RichString {
                value: s.clone(),
                offset: 0,
                va: None,
                section: "dex_strings".to_string(),
                tag: classify_string_tag(s).to_string(),
                xrefs: Vec::new(),
            })
            .collect(),
        InspectedTarget::Apk { ref dexes, .. } => {
            let mut seen = BTreeSet::new();
            let mut list = Vec::new();
            for (dex_name, _, rich) in dexes {
                for s in &rich.strings {
                    if list.len() >= 4096 {
                        break;
                    }
                    if seen.insert(s.clone()) {
                        list.push(RichString {
                            value: s.clone(),
                            offset: 0,
                            va: None,
                            section: dex_name.clone(),
                            tag: classify_string_tag(s).to_string(),
                            xrefs: Vec::new(),
                        });
                    }
                }
            }
            list
        }
        InspectedTarget::Wasm { ref rich, .. } => rich
            .data_strings
            .iter()
            .map(|(off, val)| RichString {
                value: val.clone(),
                offset: *off,
                va: None,
                section: "data".to_string(),
                tag: classify_string_tag(val).to_string(),
                xrefs: Vec::new(),
            })
            .collect(),
        InspectedTarget::Raw { ref data } => {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            extract_strings_from_slice(
                data,
                0,
                ".raw",
                None,
                req.min_len,
                &mut out,
                &mut seen,
                4096,
            );
            out
        }
        InspectedTarget::Zip { .. } | InspectedTarget::Pyz { .. } => unreachable!(),
    };

    let q_low = req.query.as_deref().map(|q| q.to_ascii_lowercase());
    strings.retain(|s| {
        if s.value.chars().count() < req.min_len {
            return false;
        }
        if !req.include_crt
            && req.query.is_none()
            && req.section.is_none()
            && is_boilerplate_string(&s.value)
        {
            return false;
        }
        if let Some(ref sec) = req.section {
            if !s.section.eq_ignore_ascii_case(sec) {
                return false;
            }
        }
        if !req.tags.is_empty()
            && !req.tags.iter().any(|t| t.eq_ignore_ascii_case(&s.tag))
        {
            return false;
        }
        if let Some(ref ql) = q_low {
            if !s.value.to_ascii_lowercase().contains(ql) {
                return false;
            }
        }
        true
    });

    sort_ranked_strings(&mut strings);
    let total = strings.len();
    let page_slice: Vec<RichString> = strings
        .into_iter()
        .skip(req.offset)
        .take(req.limit)
        .collect();
    let returned = page_slice.len();
    let items_json = strings_to_json(&page_slice, returned, MAX_QUERY_STRING_PREVIEW);

    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("query")),
        ("kind", JsonValue::str_val("strings")),
        ("status", JsonValue::str_val("succeeded")),
        ("items", items_json),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("total", JsonValue::Uint(total as u64)),
                ("returned", JsonValue::Uint(returned as u64)),
                ("offset", JsonValue::Uint(req.offset as u64)),
                ("limit", JsonValue::Uint(req.limit as u64)),
            ]),
        ),
    ];
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    Ok(JsonValue::obj(root))
}

fn run_query_functions(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Inspecting functions and methods");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("query", &target) {
        return Err(msg);
    }

    progress.emit("query", 65, "Filtering functions");
    let filter = req.filter.to_ascii_lowercase();
    let q_low = req.query.as_deref().map(|q| q.to_ascii_lowercase());
    let mut items: Vec<JsonValue> = Vec::new();

    match target {
        InspectedTarget::Native { ref info, ref data, .. } => {
            let code_ranges: Vec<(u64, u64)> = info
                .sections
                .iter()
                .filter(|s| s.is_code && s.va != 0 && s.size > 0)
                .map(|s| (s.va, s.va.saturating_add(s.virtual_size.max(s.size))))
                .collect();
            let in_code_or_unknown = |va: u64| {
                if code_ranges.is_empty() || va == 0 {
                    true
                } else {
                    code_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi)
                }
            };

            let mut all_syms: Vec<RichSymbol> = Vec::new();
            let mut seen_vas = BTreeSet::new();

            for s in &info.symbols {
                if s.kind == "data" || !in_code_or_unknown(s.va) {
                    continue;
                }
                if s.va != 0 {
                    seen_vas.insert(s.va);
                }
                all_syms.push(s.clone());
            }
            for e in &info.exports {
                if e.va != 0 && e.kind != "data" && in_code_or_unknown(e.va) && !seen_vas.contains(&e.va) {
                    seen_vas.insert(e.va);
                    all_syms.push(e.clone());
                }
            }
            for &(va, size) in &info.pdata_functions {
                if va != 0 && !seen_vas.contains(&va) {
                    seen_vas.insert(va);
                    all_syms.push(RichSymbol {
                        name: format!("sub_{:x}", va),
                        va,
                        rva: va.saturating_sub(info.image_base),
                        offset: va_to_offset(info, va),
                        size,
                        kind: "pdata_func".to_string(),
                        section: Some(".text".to_string()),
                        is_user: true,
                    });
                }
            }
            // Fallback for stripped PE/ELF x86/x86_64 binaries lacking symbols/.pdata
            if all_syms.len() < 4 && matches!(info.arch.as_str(), "x86" | "x86_64") {
                for sym in crate::engine::disasm_x86::scan_stripped_x86_call_targets(data, info, 2000) {
                    if seen_vas.insert(sym.va) {
                        all_syms.push(sym);
                    }
                }
            }

            all_syms.sort_by(|a, b| {
                Reverse(a.is_user)
                    .cmp(&Reverse(b.is_user))
                    .then_with(|| a.va.cmp(&b.va))
                    .then_with(|| a.name.cmp(&b.name))
            });

            for s in all_syms {
                let keep = match filter.as_str() {
                    "user" => s.is_user,
                    "named" => !s.name.starts_with("sub_"),
                    _ => true,
                };
                if !keep {
                    continue;
                }
                if let Some(ref ql) = q_low {
                    if !s.name.to_ascii_lowercase().contains(ql) {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&s.name)),
                    ("va", JsonValue::str_val(hex_u64(s.va))),
                    ("rva", JsonValue::str_val(hex_u64(s.rva))),
                    ("off", JsonValue::opt_str(s.offset.map(hex_u64))),
                    ("size", JsonValue::Uint(s.size)),
                    ("kind", JsonValue::str_val(&s.kind)),
                    ("section", JsonValue::opt_str(s.section)),
                    ("isUser", JsonValue::Bool(s.is_user)),
                ]));
            }
        }

        InspectedTarget::Pyc { ref rich, .. }
        | InspectedTarget::PyInstaller {
            main_pyc_rich: Some(ref rich),
            ..
        } => {
            let mut codes = Vec::new();
            if let Some(ref root) = rich.root {
                collect_py_codes(root, &mut codes);
            }
            for co in codes {
                let name = if !co.qualname.is_empty() {
                    &co.qualname
                } else {
                    &co.name
                };
                let keep = match filter.as_str() {
                    "named" => !co.name.starts_with('<'),
                    _ => true,
                };
                if !keep {
                    continue;
                }
                if let Some(ref ql) = q_low {
                    if !name.to_ascii_lowercase().contains(ql) {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&co.name)),
                    ("qualname", JsonValue::str_val(&co.qualname)),
                    ("filename", JsonValue::str_val(&co.filename)),
                    ("argcount", JsonValue::Uint(co.argcount as u64)),
                    ("bytecodeLen", JsonValue::Uint(co.bytecode.len() as u64)),
                    ("isUser", JsonValue::Bool(true)),
                ]));
            }
        }

        InspectedTarget::PyInstaller {
            main_pyc_rich: None,
            ref info,
            ..
        } => {
            return Err(format!(
                "PyInstaller main .pyc not extracted; specify member='pyi:<entry>' (scripts: {})",
                info.main_scripts.join(", ")
            ));
        }

        InspectedTarget::Class { ref rich, .. }
        | InspectedTarget::Jar {
            inspected_class: Some(ref rich),
            ..
        } => {
            for m in &rich.methods {
                let full = format!("{}.{}{}", rich.this_class, m.name, m.descriptor);
                let keep = match filter.as_str() {
                    "named" => !m.name.starts_with('<'),
                    _ => true,
                };
                if !keep {
                    continue;
                }
                if let Some(ref ql) = q_low {
                    if !full.to_ascii_lowercase().contains(ql) {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("className", JsonValue::str_val(&rich.this_class)),
                    ("name", JsonValue::str_val(&m.name)),
                    ("descriptor", JsonValue::str_val(&m.descriptor)),
                    ("hasCode", JsonValue::Bool(m.code.is_some())),
                    (
                        "bytecodeLen",
                        JsonValue::Uint(m.code.as_ref().map(|c| c.len() as u64).unwrap_or(0)),
                    ),
                    ("isUser", JsonValue::Bool(true)),
                ]));
            }
        }

        InspectedTarget::Jar {
            inspected_class: None,
            ref user_classes,
            ..
        } => {
            return Err(format!(
                "JAR has no auto-inspected .class; specify member='<class>' (sample: {})",
                user_classes
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        InspectedTarget::Dex { ref rich, .. } => {
            collect_dex_functions_json("classes.dex", rich, &filter, q_low.as_deref(), &mut items);
        }

        InspectedTarget::Apk { ref dexes, .. } => {
            for (dex_name, _, rich) in dexes {
                collect_dex_functions_json(dex_name, rich, &filter, q_low.as_deref(), &mut items);
            }
        }

        InspectedTarget::Wasm { ref rich, .. } => {
            let export_map: BTreeMap<u32, String> = rich
                .exports
                .iter()
                .filter(|(_, k, _)| k == "func")
                .map(|(n, _, idx)| (*idx, n.clone()))
                .collect();
            let mut funcs: Vec<(u32, String, bool)> = Vec::new();
            let mut seen = BTreeSet::new();
            for (idx, name) in &rich.func_names {
                seen.insert(*idx);
                funcs.push((*idx, name.clone(), export_map.contains_key(idx)));
            }
            for (idx, name) in &export_map {
                if !seen.contains(idx) {
                    funcs.push((*idx, name.clone(), true));
                }
            }
            funcs.sort_by_key(|f| f.0);
            for (idx, name, exported) in funcs {
                if let Some(ref ql) = q_low {
                    if !name.to_ascii_lowercase().contains(ql) {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("index", JsonValue::Uint(u64::from(idx))),
                    ("name", JsonValue::str_val(&name)),
                    ("exported", JsonValue::Bool(exported)),
                    ("isUser", JsonValue::Bool(true)),
                ]));
            }
        }

        InspectedTarget::Raw { .. } => {}
        InspectedTarget::Zip { .. } | InspectedTarget::Pyz { .. } => unreachable!(),
    }

    let total = items.len();
    let page: Vec<JsonValue> = items.into_iter().skip(req.offset).take(req.limit).collect();
    let returned = page.len();
    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("query")),
        ("kind", JsonValue::str_val("functions")),
        ("status", JsonValue::str_val("succeeded")),
        ("filter", JsonValue::str_val(&filter)),
        ("items", JsonValue::Array(page)),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("total", JsonValue::Uint(total as u64)),
                ("returned", JsonValue::Uint(returned as u64)),
                ("offset", JsonValue::Uint(req.offset as u64)),
                ("limit", JsonValue::Uint(req.limit as u64)),
            ]),
        ),
    ];
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    Ok(JsonValue::obj(root))
}

fn collect_dex_functions_json(
    dex_name: &str,
    rich: &DexRichInfo,
    filter: &str,
    q_low: Option<&str>,
    out: &mut Vec<JsonValue>,
) {
    for cls in &rich.classes {
        for m in &cls.methods {
            let keep = match filter {
                "user" => !cls.is_framework,
                "native" => m.is_native,
                "named" => !cls.is_framework && !m.name.starts_with('<'),
                _ => true,
            };
            if !keep {
                continue;
            }
            let full = format!("{}.{}{}", m.class_name, m.name, m.proto);
            if let Some(ql) = q_low {
                if !full.to_ascii_lowercase().contains(ql) {
                    continue;
                }
            }
            out.push(JsonValue::obj(vec![
                ("dex", JsonValue::str_val(dex_name)),
                ("className", JsonValue::str_val(&m.class_name)),
                ("name", JsonValue::str_val(&m.name)),
                ("proto", JsonValue::str_val(&m.proto)),
                ("codeOff", JsonValue::str_val(hex_u64(u64::from(m.code_off)))),
                ("isNative", JsonValue::Bool(m.is_native)),
                ("isUser", JsonValue::Bool(!cls.is_framework)),
            ]));
        }
    }
}

fn run_query_imports(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Inspecting imports and capabilities");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("query", &target) {
        return Err(msg);
    }

    progress.emit("query", 65, "Filtering imports");
    let cat_filter = req.category.as_deref().map(|c| c.to_ascii_lowercase());
    let lib_filter = req.library.as_deref().map(|l| l.to_ascii_lowercase());
    let q_low = req.query.as_deref().map(|q| q.to_ascii_lowercase());

    let mut normalized: Vec<RichImport> = match target {
        InspectedTarget::Native { ref info, .. } => info.imports.clone(),
        InspectedTarget::Apk {
            ref dexes,
            ref native_libs,
            ..
        } => {
            let mut list = Vec::new();
            for lib in native_libs {
                list.push(RichImport {
                    library: lib.clone(),
                    symbol: lib.rsplit('/').next().unwrap_or(lib).to_string(),
                    category: "native_lib".to_string(),
                    likely_crt: false,
                    iat_va: None,
                });
            }
            for (dex_name, _, rich) in dexes {
                for nm in &rich.native_methods {
                    list.push(RichImport {
                        library: dex_name.clone(),
                        symbol: format!("{}.{}{}", nm.class_name, nm.name, nm.proto),
                        category: "jni_native".to_string(),
                        likely_crt: false,
                        iat_va: None,
                    });
                }
            }
            list
        }
        InspectedTarget::Dex { ref rich, .. } => rich
            .native_methods
            .iter()
            .map(|nm| RichImport {
                library: "classes.dex".to_string(),
                symbol: format!("{}.{}{}", nm.class_name, nm.name, nm.proto),
                category: "jni_native".to_string(),
                likely_crt: false,
                iat_va: None,
            })
            .collect(),
        InspectedTarget::Wasm { ref rich, .. } => rich
            .imports
            .iter()
            .map(|imp| {
                let (lib, sym) = imp.split_once('.').unwrap_or(("wasm", imp.as_str()));
                RichImport {
                    library: lib.to_string(),
                    symbol: sym.to_string(),
                    category: "wasm_import".to_string(),
                    likely_crt: false,
                    iat_va: None,
                }
            })
            .collect(),
        InspectedTarget::Pyc { ref rich, .. }
        | InspectedTarget::PyInstaller {
            main_pyc_rich: Some(ref rich),
            ..
        } => extract_python_imports(rich),
        _ => Vec::new(),
    };

    normalized.retain(|imp| {
        if !req.include_crt
            && cat_filter.as_deref() != Some("crt_runtime")
            && (imp.category == "crt_runtime" || imp.likely_crt)
        {
            return false;
        }
        if let Some(ref cf) = cat_filter {
            if !imp.category.eq_ignore_ascii_case(cf) {
                return false;
            }
        }
        if let Some(ref lf) = lib_filter {
            if !imp.library.to_ascii_lowercase().contains(lf) {
                return false;
            }
        }
        if let Some(ref ql) = q_low {
            if !imp.symbol.to_ascii_lowercase().contains(ql)
                && !imp.library.to_ascii_lowercase().contains(ql)
            {
                return false;
            }
        }
        true
    });

    let mut grouped_counts: BTreeMap<String, u64> = BTreeMap::new();
    for imp in &normalized {
        *grouped_counts.entry(imp.category.clone()).or_insert(0) += 1;
    }

    let total = normalized.len();
    let page: Vec<JsonValue> = normalized
        .into_iter()
        .skip(req.offset)
        .take(req.limit)
        .map(|imp| {
            let mut e = vec![
                ("library", JsonValue::str_val(&imp.library)),
                ("symbol", JsonValue::str_val(&imp.symbol)),
                ("category", JsonValue::str_val(&imp.category)),
                ("likelyCrt", JsonValue::Bool(imp.likely_crt)),
            ];
            if let Some(iat) = imp.iat_va {
                e.push(("iatVa", JsonValue::str_val(hex_u64(iat))));
            }
            JsonValue::obj(e)
        })
        .collect();
    let returned = page.len();

    let grouped_json = JsonValue::Object(
        grouped_counts
            .into_iter()
            .map(|(k, v)| (k, JsonValue::Uint(v)))
            .collect(),
    );

    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("query")),
        ("kind", JsonValue::str_val("imports")),
        ("status", JsonValue::str_val("succeeded")),
        ("grouped", grouped_json),
        ("items", JsonValue::Array(page)),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("total", JsonValue::Uint(total as u64)),
                ("returned", JsonValue::Uint(returned as u64)),
                ("offset", JsonValue::Uint(req.offset as u64)),
                ("limit", JsonValue::Uint(req.limit as u64)),
            ]),
        ),
    ];
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    Ok(JsonValue::obj(root))
}

fn extract_python_imports(rich: &PycRichInfo) -> Vec<RichImport> {
    let mut codes = Vec::new();
    if let Some(ref root) = rich.root {
        collect_py_codes(root, &mut codes);
    }
    let mut mods = BTreeSet::new();
    for co in codes {
        let dis = disasm_python_code(co, rich.python_minor, 300);
        for line in &dis.lines {
            if let Some(rest) = line.split("IMPORT_NAME ").nth(1) {
                let sym = rest
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim_matches(|c| c == '"' || c == '\'');
                if !sym.is_empty() {
                    mods.insert(sym.to_string());
                }
            }
        }
    }
    mods.into_iter()
        .map(|m| RichImport {
            library: "python".to_string(),
            symbol: m,
            category: "python_import".to_string(),
            likely_crt: false,
            iat_va: None,
        })
        .collect()
}

fn run_query_crypto(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Inspecting target for deep crypto & encodings");
    let target = inspect_target(payload, req.max_input_bytes, true)?;
    if let Some(msg) = require_member_hint_for_container("query", &target) {
        return Err(msg);
    }

    progress.emit("crypto", 70, "Scanning crypto constants, data arrays, and XOR cribs");
    let enable_xor = req.enable_xor_scan.unwrap_or(true);
    let q_low = req.query.as_deref().map(|q| q.to_ascii_lowercase());

    let mut constants = Vec::new();
    let mut notable_arrays: Vec<(String, u64, Option<u64>, usize, f64, String)> = Vec::new();
    let mut hunt_blob_owner: Vec<u8> = Vec::new();
    let hunt_slice: &[u8];

    match target {
        InspectedTarget::Native {
            ref info, ref data, ..
        } => {
            if info.sections.is_empty() {
                constants.extend(scan_extended_crypto(data, None, 0, None));
                for (off, va, len, ent, hex_prev) in
                    scan_notable_byte_arrays(data, ".raw", 0, None, req.min_array_bytes)
                {
                    notable_arrays.push((".raw".to_string(), off, va, len, ent, hex_prev));
                }
            } else {
                for sec in &info.sections {
                    if sec.is_debug || sec.size == 0 || sec.offset == 0 {
                        continue;
                    }
                    if let Some(ref fsec) = req.section {
                        if !sec.name.eq_ignore_ascii_case(fsec) {
                            continue;
                        }
                    }
                    let start = sec.offset as usize;
                    let end = start.saturating_add(sec.size as usize).min(data.len());
                    if start >= end {
                        continue;
                    }
                    let slice = &data[start..end];
                    let base_va = if sec.va != 0 { Some(sec.va) } else { None };
                    constants.extend(scan_extended_crypto(slice, Some(&sec.name), sec.offset, base_va));
                    for (off, va, len, ent, hex_prev) in scan_notable_byte_arrays(
                        slice,
                        &sec.name,
                        sec.offset,
                        base_va,
                        req.min_array_bytes,
                    ) {
                        notable_arrays.push((sec.name.clone(), off, va, len, ent, hex_prev));
                    }
                }
            }
            hunt_blob_owner = data.clone();
            hunt_slice = &hunt_blob_owner;
        }

        InspectedTarget::Pyc { ref data, .. }
        | InspectedTarget::Class { ref data, .. }
        | InspectedTarget::Dex { ref data, .. }
        | InspectedTarget::Wasm { ref data, .. }
        | InspectedTarget::Raw { ref data } => {
            constants.extend(scan_extended_crypto(data, Some(".raw"), 0, None));
            for (off, va, len, ent, hex_prev) in
                scan_notable_byte_arrays(data, ".raw", 0, None, req.min_array_bytes)
            {
                notable_arrays.push((".raw".to_string(), off, va, len, ent, hex_prev));
            }
            hunt_blob_owner = data.clone();
            hunt_slice = &hunt_blob_owner;
        }

        InspectedTarget::PyInstaller {
            ref main_pyc_bytes, ..
        } => {
            if let Some(ref bytes) = main_pyc_bytes {
                constants.extend(scan_extended_crypto(bytes, Some("pyi_main"), 0, None));
                hunt_blob_owner = bytes.clone();
            }
            hunt_slice = &hunt_blob_owner;
        }

        InspectedTarget::Apk { ref dexes, .. } => {
            for (dex_name, dex_bytes, _) in dexes {
                constants.extend(scan_extended_crypto(dex_bytes, Some(dex_name), 0, None));
                if hunt_blob_owner.len() < 8 * 1024 * 1024 {
                    hunt_blob_owner.extend_from_slice(dex_bytes);
                }
            }
            hunt_slice = &hunt_blob_owner;
        }

        InspectedTarget::Jar { .. } => {
            hunt_slice = &[];
        }
        InspectedTarget::Zip { .. } | InspectedTarget::Pyz { .. } => unreachable!(),
    }

    if let Some(ref ql) = q_low {
        constants.retain(|c| {
            c.algorithm.to_ascii_lowercase().contains(ql)
                || c.detail.to_ascii_lowercase().contains(ql)
        });
    }
    constants.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.algorithm.cmp(&b.algorithm))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    constants.dedup_by(|a, b| a.offset == b.offset && a.algorithm == b.algorithm && a.detail == b.detail);

    let hunter = hunt_patterns(hunt_slice, enable_xor);
    let arrays_json: Vec<JsonValue> = notable_arrays
        .iter()
        .take(req.limit)
        .map(|(sec, off, va, len, ent, prev)| {
            let mut e = vec![
                ("sec", JsonValue::str_val(sec)),
                ("off", JsonValue::str_val(hex_u64(*off))),
            ];
            if let Some(v) = va {
                e.push(("va", JsonValue::str_val(hex_u64(*v))));
            }
            e.push(("len", JsonValue::Uint(*len as u64)));
            e.push(("entropy", JsonValue::Float(*ent)));
            e.push(("hexPreview", JsonValue::str_val(prev)));
            JsonValue::obj(e)
        })
        .collect();

    let secrets_json: Vec<JsonValue> = hunter
        .secrets
        .iter()
        .take(req.limit)
        .map(|s| {
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val(&s.kind)),
                ("off", JsonValue::str_val(hex_u64(s.offset))),
                ("value", JsonValue::str_val(&s.value)),
            ])
        })
        .collect();

    let decoded_json: Vec<JsonValue> = hunter
        .decoded_hits
        .iter()
        .take(req.limit)
        .map(|h| {
            JsonValue::obj(vec![
                ("encoding", JsonValue::str_val(&h.encoding)),
                ("off", JsonValue::str_val(hex_u64(h.offset))),
                ("rawPreview", JsonValue::str_val(&h.raw_preview)),
                ("decoded", JsonValue::str_val(&h.decoded)),
            ])
        })
        .collect();

    let total_hits =
        constants.len() + notable_arrays.len() + hunter.secrets.len() + hunter.decoded_hits.len() + hunter.xor_hits.len();

    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("query")),
        ("kind", JsonValue::str_val("crypto")),
        ("status", JsonValue::str_val("succeeded")),
        ("constants", crypto_hits_to_json(&constants, req.limit)),
        ("notableByteArrays", JsonValue::Array(arrays_json)),
        ("secrets", JsonValue::Array(secrets_json)),
        ("decodedHits", JsonValue::Array(decoded_json)),
        ("xorHits", xor_hits_to_json(&hunter.xor_hits, req.limit)),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("totalHits", JsonValue::Uint(total_hits as u64)),
                ("limit", JsonValue::Uint(req.limit as u64)),
            ]),
        ),
    ];
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    Ok(JsonValue::obj(root))
}

fn run_query_members(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 25, "Reading container member directory");
    let target = inspect_target(payload, req.max_input_bytes, false)?;
    progress.emit("query", 65, "Filtering container members");

    let q_low = req.query.as_deref().map(|q| q.to_ascii_lowercase());
    let mut container_type: Option<&'static str> = None;
    let mut items: Vec<JsonValue> = Vec::new();
    let mut note: Option<String> = None;

    let push_zip_entries = |entries: &[ZipEntryMeta], items: &mut Vec<JsonValue>| {
        for e in entries {
            if let Some(ref ql) = q_low {
                if !e.name.to_ascii_lowercase().contains(ql) {
                    continue;
                }
            }
            items.push(JsonValue::obj(vec![
                ("name", JsonValue::str_val(&e.name)),
                ("compressedSize", JsonValue::Uint(e.compressed_size)),
                ("uncompressedSize", JsonValue::Uint(e.uncompressed_size)),
                ("method", JsonValue::Uint(u64::from(e.method))),
                ("encrypted", JsonValue::Bool(e.encrypted)),
                ("unsafePath", JsonValue::Bool(e.unsafe_path)),
            ]));
        }
    };

    match target {
        InspectedTarget::Zip { ref entries, .. } => {
            container_type = Some("ZIP");
            push_zip_entries(entries, &mut items);
        }
        InspectedTarget::Jar { ref entries, .. } => {
            container_type = Some("JAR");
            push_zip_entries(entries, &mut items);
        }
        InspectedTarget::Apk { ref entries, .. } => {
            container_type = Some("APK");
            push_zip_entries(entries, &mut items);
        }
        InspectedTarget::PyInstaller { ref info, .. } => {
            container_type = Some("PyInstaller");
            for e in &info.entries {
                let member_name = format!("pyi:{}", e.name);
                if let Some(ref ql) = q_low {
                    if !member_name.to_ascii_lowercase().contains(ql)
                        && !e.name.to_ascii_lowercase().contains(ql)
                    {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&member_name)),
                    ("rawName", JsonValue::str_val(&e.name)),
                    ("typecode", JsonValue::str_val(e.typecode.to_string())),
                    ("compressedSize", JsonValue::Uint(e.compressed_size)),
                    ("uncompressedSize", JsonValue::Uint(e.uncompressed_size)),
                    ("compressed", JsonValue::Bool(e.compressed)),
                    ("offset", JsonValue::str_val(hex_u64(e.offset))),
                ]));
            }
            if !info.encrypted_pyz {
                if let Some(ref pyz_name) = info.pyz_archive {
                    let pyz_bytes_opt = if let Some(ref p) = payload.source_file_path {
                        File::open(p).ok().and_then(|mut f| {
                            extract_pyi_entry(&mut f, info, pyz_name, MAX_MEMBER_DECOMPRESS_BYTES).ok()
                        })
                    } else if !payload.data.is_empty() {
                        let mut cur = Cursor::new(payload.data.as_slice());
                        extract_pyi_entry(&mut cur, info, pyz_name, MAX_MEMBER_DECOMPRESS_BYTES).ok()
                    } else {
                        None
                    };
                    if let Some(pyz_bytes) = pyz_bytes_opt {
                        if let Ok((enc, mods)) = list_pyz_modules(&pyz_bytes) {
                            for m in mods {
                                let member_name = format!("pyz:{}", m);
                                if let Some(ref ql) = q_low {
                                    if !member_name.to_ascii_lowercase().contains(ql)
                                        && !m.to_ascii_lowercase().contains(ql)
                                    {
                                        continue;
                                    }
                                }
                                items.push(JsonValue::obj(vec![
                                    ("name", JsonValue::str_val(&member_name)),
                                    ("module", JsonValue::str_val(&m)),
                                    ("typecode", JsonValue::str_val("pyz_module")),
                                    ("encrypted", JsonValue::Bool(enc)),
                                ]));
                            }
                        }
                    }
                }
            }
        }
        InspectedTarget::Pyz {
            encrypted,
            ref modules,
            ..
        } => {
            container_type = Some("PYZ");
            for m in modules {
                let member_name = format!("pyz:{}", m);
                if let Some(ref ql) = q_low {
                    if !member_name.to_ascii_lowercase().contains(ql)
                        && !m.to_ascii_lowercase().contains(ql)
                    {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&member_name)),
                    ("module", JsonValue::str_val(m)),
                    ("encrypted", JsonValue::Bool(encrypted)),
                ]));
            }
        }
        InspectedTarget::Native {
            is_fat: true,
            ref fat_slices,
            ..
        } => {
            container_type = Some("FatMachO");
            for s in fat_slices {
                let member_name = format!("slice:{}", s.arch);
                if let Some(ref ql) = q_low {
                    if !member_name.to_ascii_lowercase().contains(ql)
                        && !s.arch.to_ascii_lowercase().contains(ql)
                    {
                        continue;
                    }
                }
                items.push(JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&member_name)),
                    ("arch", JsonValue::str_val(&s.arch)),
                    ("offset", JsonValue::str_val(hex_u64(s.offset))),
                    ("size", JsonValue::Uint(s.size)),
                ]));
            }
        }
        _ => {
            note = Some("Target is not a container archive or Mach-O Fat binary".to_string());
        }
    }

    let total = items.len();
    let page: Vec<JsonValue> = items.into_iter().skip(req.offset).take(req.limit).collect();
    let returned = page.len();
    let mut root = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("query")),
        ("kind", JsonValue::str_val("members")),
        ("status", JsonValue::str_val("succeeded")),
        (
            "containerType",
            JsonValue::opt_str(container_type.map(ToString::to_string)),
        ),
        ("items", JsonValue::Array(page)),
        (
            "budget",
            JsonValue::obj(vec![
                ("stdoutBytes", JsonValue::Uint(0)),
                ("truncated", JsonValue::Bool(false)),
                ("total", JsonValue::Uint(total as u64)),
                ("returned", JsonValue::Uint(returned as u64)),
                ("offset", JsonValue::Uint(req.offset as u64)),
                ("limit", JsonValue::Uint(req.limit as u64)),
            ]),
        ),
    ];
    if let Some(n) = note {
        root.push(("note", JsonValue::str_val(n)));
    }
    if !payload.member_chain.is_empty() {
        root.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    Ok(JsonValue::obj(root))
}

// ============================================================================
// Action: `bytes`
// ============================================================================

fn parse_xor_key(raw: &str) -> Result<u8, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid XOR hex key '{}': expected 0x00..0xff", raw))
    } else {
        s.parse::<u8>()
            .map_err(|_| format!("invalid XOR key '{}': expected 0xNN or 0..255", raw))
    }
}

fn encode_base64_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let end_trim = raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.len());
    let cleaned: Vec<u8> = raw[..end_trim]
        .iter()
        .copied()
        .filter(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if cleaned.len() < 4 || cleaned.len() % 4 != 0 {
        return None;
    }
    let b64_idx = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let a = b64_idx(chunk[0])?;
        let b = b64_idx(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || idx + 1 != cleaned.len() / 4 {
                return None;
            }
            break;
        }
        let c = b64_idx(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] != b'=' {
            let d = b64_idx(chunk[3])?;
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn hexdump_lines_to_json(data: &[u8], base_off: u64) -> JsonValue {
    let view = format_hexdump(data, 0, data.len());
    JsonValue::Array(
        view.lines
            .into_iter()
            .map(|l| {
                let abs_off = base_off.saturating_add(l.offset);
                JsonValue::obj(vec![
                    ("off", JsonValue::str_val(format!("0x{:08x}", abs_off))),
                    ("hex", JsonValue::str_val(l.hex)),
                    ("ascii", JsonValue::str_val(l.ascii)),
                ])
            })
            .collect(),
    )
}

/// Runs the `bytes` action reading a bounded byte window and applying an optional decode transform.
pub(crate) fn run_bytes(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<JsonValue, String> {
    progress.emit("parse", 30, "Resolving target byte window");
    let req_len = req.length.clamp(16, 4096);

    let (file_off, va_opt, chunk): (u64, Option<u64>, Vec<u8>) = if payload.container_kind.is_some()
    {
        let path = payload
            .source_file_path
            .as_deref()
            .ok_or_else(|| "missing source file path for container bytes read".to_string())?;
        let off = match req.target.as_deref() {
            None => 0,
            Some(raw) => match parse_address_ref(raw) {
                AddressRef::FileOffset(o) => o,
                AddressRef::Va(o)
                    if !raw.trim().to_ascii_lowercase().starts_with("va:") =>
                {
                    o
                }
                _ => {
                    return Err(format!(
                        "container archive requires 'off:0x...' (or pass 'member' first) instead of '{}'",
                        raw
                    ));
                }
            },
        };
        let mut f = File::open(path)
            .map_err(|e| format!("failed opening '{}': {}", path.display(), e))?;
        let file_len = f
            .metadata()
            .map_err(|e| format!("failed stating '{}': {}", path.display(), e))?
            .len();
        if off >= file_len {
            return Err(format!(
                "offset 0x{:x} is past EOF ({} bytes)",
                off, file_len
            ));
        }
        let to_read = (req_len as u64).min(file_len - off) as usize;
        f.seek(SeekFrom::Start(off))
            .map_err(|e| format!("failed seeking offset 0x{:x}: {}", off, e))?;
        let mut buf = vec![0u8; to_read];
        f.read_exact(&mut buf)
            .map_err(|e| format!("failed reading bytes at 0x{:x}: {}", off, e))?;
        (off, None, buf)
    } else {
        let data = &payload.data;
        if data.is_empty() {
            return Err("empty input payload".to_string());
        }
        let native_opt = parse_native_rich(data);
        let (off, va_opt) = match req.target.as_deref() {
            None => match native_opt {
                Some(ref info) => {
                    let o = info.entry_off.unwrap_or(0);
                    let v = offset_to_va(info, o);
                    (o, v)
                }
                None => (0, None),
            },
            Some(raw) => match parse_address_ref(raw) {
                AddressRef::FileOffset(o) => {
                    let v = native_opt.as_ref().and_then(|n| offset_to_va(n, o));
                    (o, v)
                }
                AddressRef::Va(va) => {
                    if let Some(ref info) = native_opt {
                        let o = va_to_offset(info, va).ok_or_else(|| {
                            format!("VA 0x{:x} does not map to a file offset", va)
                        })?;
                        (o, Some(va))
                    } else if !raw.trim().to_ascii_lowercase().starts_with("va:") {
                        (va, None)
                    } else {
                        return Err(format!(
                            "VA 0x{:x} cannot be resolved on non-native binary; use 'off:0x...'",
                            va
                        ));
                    }
                }
                AddressRef::Rva(rva) => {
                    let info = native_opt.as_ref().ok_or_else(|| {
                        "RVA target requires a native PE/ELF/Mach-O binary".to_string()
                    })?;
                    let va = rva_to_va(info, rva);
                    let o = va_to_offset(info, va).ok_or_else(|| {
                        format!(
                            "RVA 0x{:x} (VA 0x{:x}) does not map to a file offset",
                            rva, va
                        )
                    })?;
                    (o, Some(va))
                }
                AddressRef::Symbol(sym) => {
                    let info = native_opt.as_ref().ok_or_else(|| {
                        format!(
                            "symbol '{}' target requires a native PE/ELF/Mach-O binary",
                            sym
                        )
                    })?;
                    let (va, _, _) = find_native_symbol_va(info, &sym).ok_or_else(|| {
                        format!("symbol '{}' not found", sym)
                    })?;
                    let o = va_to_offset(info, va).ok_or_else(|| {
                        format!("symbol '{}' at VA 0x{:x} has no file offset", sym, va)
                    })?;
                    (o, Some(va))
                }
            },
        };

        let start = usize::try_from(off).map_err(|_| "file offset overflow".to_string())?;
        if start >= data.len() {
            return Err(format!(
                "offset 0x{:x} is past EOF ({} bytes)",
                off,
                data.len()
            ));
        }
        let end = start.saturating_add(req_len).min(data.len());
        (off, va_opt, data[start..end].to_vec())
    };

    progress.emit("bytes", 75, "Formatting byte window");
    let transform_raw = req.transform.as_deref().unwrap_or("raw").trim();
    let transform_low = transform_raw.to_ascii_lowercase();

    let mut entries = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("action", JsonValue::str_val("bytes")),
        ("status", JsonValue::str_val("succeeded")),
        ("off", JsonValue::str_val(hex_u64(file_off))),
        ("va", JsonValue::opt_str(va_opt.map(hex_u64))),
        ("length", JsonValue::Uint(chunk.len() as u64)),
        ("transform", JsonValue::str_val(transform_raw)),
    ];
    if !payload.member_chain.is_empty() {
        entries.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
    if let Some(native) = parse_native_rich(&payload.data) {
        if let Some(sec) = native.sections.iter().find(|s| {
            s.size > 0 && file_off >= s.offset && file_off < s.offset.saturating_add(s.size)
        }) {
            let sec_end = sec.offset.saturating_add(sec.size);
            if file_off.saturating_add(chunk.len() as u64) > sec_end {
                let in_sec = sec_end.saturating_sub(file_off);
                entries.push((
                    "sectionBoundaryNote",
                    JsonValue::str_val(format!(
                        "read crossed end of {} ({} byte(s) in section)",
                        sec.name, in_sec
                    )),
                ));
            }
        }
    }

    if transform_low == "raw" || transform_low.is_empty() {
        let ent = shannon_entropy(&chunk);
        entries.push(("entropy", JsonValue::Float(ent)));
        entries.push(("lines", hexdump_lines_to_json(&chunk, file_off)));
    } else if let Some(key_str) = transform_low.strip_prefix("xor:hex:") {
        let cleaned: String = key_str
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-' && *c != '_')
            .collect();
        if cleaned.is_empty() || cleaned.len() % 2 != 0 {
            return Err(format!(
                "invalid multi-byte xor hex key '{}': expected an even number of hex digits",
                key_str
            ));
        }
        let mut key_bytes = Vec::with_capacity(cleaned.len() / 2);
        for pair in cleaned.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(pair).map_err(|_| "invalid hex key encoding".to_string())?;
            let b = u8::from_str_radix(s, 16)
                .map_err(|_| format!("invalid hex byte '{}' in xor key", s))?;
            key_bytes.push(b);
        }
        let xored: Vec<u8> = chunk
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()])
            .collect();
        let decoded_ascii: String = xored
            .iter()
            .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
            .collect();
        entries.push(("xorKey", JsonValue::str_val(format!("hex:{}", cleaned))));
        entries.push(("decodedAscii", JsonValue::str_val(decoded_ascii)));
        entries.push(("lines", hexdump_lines_to_json(&xored, file_off)));
    } else if let Some(key_str) = transform_low.strip_prefix("xor:") {
        let key = parse_xor_key(key_str)?;
        let xored = apply_single_byte_xor(&chunk, key);
        let decoded_ascii: String = xored
            .iter()
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        entries.push(("xorKey", JsonValue::str_val(format!("0x{:02x}", key))));
        entries.push(("decodedAscii", JsonValue::str_val(decoded_ascii)));
        entries.push(("lines", hexdump_lines_to_json(&xored, file_off)));
    } else if transform_low == "u32_le" || transform_low == "u32_be" {
        let is_le = transform_low == "u32_le";
        let values: Vec<JsonValue> = chunk
            .chunks_exact(4)
            .map(|c| {
                let v = if is_le {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                JsonValue::str_val(format!("0x{:08x}", v))
            })
            .collect();
        entries.push(("values", JsonValue::Array(values)));
        entries.push(("trailingBytes", JsonValue::Uint((chunk.len() % 4) as u64)));
    } else if transform_low == "base64" {
        entries.push(("encoded", JsonValue::str_val(encode_base64_std(&chunk))));
        if let Some(decoded) = decode_base64_bytes(&chunk) {
            let mut hex_s = String::with_capacity(decoded.len() * 2);
            for b in &decoded {
                hex_s.push_str(&format!("{:02x}", b));
            }
            entries.push(("decodedHex", JsonValue::str_val(hex_s)));
            if decoded
                .iter()
                .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
            {
                entries.push((
                    "decodedText",
                    JsonValue::str_val(String::from_utf8_lossy(&decoded).into_owned()),
                ));
            }
        }
    } else if transform_low == "utf16le" {
        let mut units = Vec::with_capacity(chunk.len() / 2);
        for pair in chunk.chunks_exact(2) {
            let u = u16::from_le_bytes([pair[0], pair[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        let text = String::from_utf16_lossy(&units);
        entries.push(("text", JsonValue::str_val(text)));
        entries.push(("u16Count", JsonValue::Uint(units.len() as u64)));
    } else {
        return Err(format!(
            "unknown bytes transform '{}': expected raw, xor:0xNN, xor:hex:..., u32_le, u32_be, base64, or utf16le",
            transform_raw
        ));
    }

    entries.push((
        "budget",
        JsonValue::obj(vec![
            ("stdoutBytes", JsonValue::Uint(0)),
            ("truncated", JsonValue::Bool(false)),
            ("length", JsonValue::Uint(chunk.len() as u64)),
        ]),
    ));
    Ok(JsonValue::obj(entries))
}

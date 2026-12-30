//! v0.3.0 Agent-First static analysis engine modules and unified 5-action `dispatch` pipeline.

pub mod actions;
pub mod container;
pub mod disasm_arm64;
pub mod disasm_vm;
pub mod disasm_x86;
pub mod model;
pub mod request;
pub mod triage;
pub mod xrefs;

pub use model::*;
pub use request::*;

use std::env;
use std::fs;
use std::path::Path;

use crate::engine::container::resolve_target_payload;
use crate::json::JsonValue;
use crate::progress::ProgressReporter;
use crate::sha256::sha256_hex;

const MAX_FLAT_OUTPUT_FILES: usize = 32;

/// Validates a flat output artifact filename against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` without `..`.
pub fn is_valid_flat_filename(filename: &str) -> bool {
    let bytes = filename.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || filename.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Builds a deterministic, <= 16 KiB structured rejection envelope matching EdgeAgentsTools rules.
pub fn build_rejected_envelope(action: Option<&str>, code: &str, message: &str) -> JsonValue {
    let mut clipped = message.to_string();
    let mut truncated = false;
    let max_msg_chars = 8192usize;
    if clipped.chars().count() > max_msg_chars {
        clipped = clipped.chars().take(max_msg_chars.saturating_sub(3)).collect();
        clipped.push_str("...");
        truncated = true;
    }

    let make = |msg: &str, trunc: bool, bytes: u64| {
        let mut entries = vec![
            ("schemaVersion", JsonValue::str_val("3.0.0")),
            ("tool", JsonValue::str_val(crate::TOOL_ID)),
            ("version", JsonValue::str_val(crate::TOOL_VERSION)),
        ];
        if let Some(act) = action {
            entries.push(("action", JsonValue::str_val(act)));
        }
        entries.extend([
            ("status", JsonValue::str_val("rejected")),
            (
                "error",
                JsonValue::obj(vec![
                    ("code", JsonValue::str_val(code)),
                    ("message", JsonValue::str_val(msg)),
                ]),
            ),
            (
                "budget",
                JsonValue::obj(vec![
                    ("truncated", JsonValue::Bool(trunc)),
                    ("bytes", JsonValue::Uint(bytes)),
                    ("limit", JsonValue::Uint(MAX_STDOUT_BYTES as u64)),
                ]),
            ),
        ]);
        JsonValue::obj(entries)
    };

    let mut env = make(&clipped, truncated, 0);
    for _ in 0..3 {
        let len = env.to_compact_string().len() as u64;
        set_budget_field(&mut env, "bytes", JsonValue::Uint(len));
    }
    if env.to_compact_string().len() > MAX_STDOUT_BYTES {
        clipped = clipped.chars().take(512).collect();
        clipped.push_str("...");
        truncated = true;
        env = make(&clipped, truncated, 0);
        for _ in 0..3 {
            let len = env.to_compact_string().len() as u64;
            set_budget_field(&mut env, "bytes", JsonValue::Uint(len));
        }
    }
    env
}

fn reject_with(action: &str, code: &str, message: impl Into<String>) -> (String, JsonValue) {
    let msg = message.into();
    let json = build_rejected_envelope(Some(action), code, &msg);
    (msg, json)
}

fn set_obj_field(obj: &mut JsonValue, key: &str, val: JsonValue) {
    if let JsonValue::Object(ref mut entries) = obj {
        if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
            *slot = val;
        } else {
            entries.push((key.to_string(), val));
        }
    }
}

fn get_obj_field_mut<'a>(obj: &'a mut JsonValue, key: &str) -> Option<&'a mut JsonValue> {
    match obj {
        JsonValue::Object(entries) => entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v),
        _ => None,
    }
}

fn set_budget_field(root: &mut JsonValue, key: &str, val: JsonValue) {
    if let Some(budget) = get_obj_field_mut(root, "budget") {
        set_obj_field(budget, key, val);
    }
}

fn recompute_stdout_bytes_fixpoint(root: &mut JsonValue) -> usize {
    for _ in 0..3 {
        let len = root.to_compact_string().len();
        set_budget_field(root, "stdoutBytes", JsonValue::Uint(len as u64));
    }
    root.to_compact_string().len()
}

fn collect_array_candidates<'a>(
    val: &'a JsonValue,
    path: &mut Vec<String>,
    best: &mut Option<(Vec<String>, usize, usize)>,
) {
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                path.push(k.clone());
                collect_array_candidates(v, path, best);
                path.pop();
            }
        }
        JsonValue::Array(arr) => {
            if arr.is_empty() {
                return;
            }
            let leaf_key = path.last().map(|s| s.as_str()).unwrap_or("");
            // Prefer keeping structural hints/memberChain intact over payload data arrays.
            let is_protected = matches!(leaf_key, "memberChain" | "hints" | "context")
                && arr.len() <= 4;
            if is_protected {
                return;
            }
            let approx_bytes = val.to_compact_string().len();
            let priority_len = if arr.len() > 1 {
                approx_bytes
            } else {
                approx_bytes / 2
            };
            let take = match best {
                None => true,
                Some((_, best_prio, best_arr_len)) => {
                    (arr.len() > 1 && *best_arr_len <= 1)
                        || (priority_len > *best_prio && (arr.len() > 1 || *best_arr_len <= 1))
                }
            };
            if take {
                *best = Some((path.clone(), priority_len, arr.len()));
            }
        }
        _ => {}
    }
}

fn truncate_array_at_path(root: &mut JsonValue, path: &[String], current_len: usize, cap: usize) -> bool {
    let mut cur = root;
    for seg in path {
        let Some(next) = get_obj_field_mut(cur, seg) else {
            return false;
        };
        cur = next;
    }
    if let JsonValue::Array(ref mut arr) = cur {
        if arr.is_empty() {
            return false;
        }
        if arr.len() > 1 {
            let excess_ratio = (current_len.saturating_sub(cap)) as f64 / (current_len.max(1) as f64);
            let keep_frac = (1.0 - excess_ratio).clamp(0.25, 0.75);
            let mut new_len = ((arr.len() as f64) * keep_frac).floor() as usize;
            if new_len >= arr.len() {
                new_len = arr.len() - 1;
            }
            new_len = new_len.max(if excess_ratio > 0.8 { 0 } else { 1 });
            arr.truncate(new_len);
            return true;
        } else {
            // Single oversized item: clip huge strings inside it or drop it if still too large.
            let item_bytes = arr[0].to_compact_string().len();
            if item_bytes > 512 && clip_long_strings(&mut arr[0], 256) {
                return true;
            }
            arr.clear();
            return true;
        }
    }
    false
}

fn clip_long_strings(val: &mut JsonValue, max_chars: usize) -> bool {
    let mut changed = false;
    match val {
        JsonValue::Str(ref mut s) => {
            if s.chars().count() > max_chars {
                let mut clipped: String = s.chars().take(max_chars.saturating_sub(3)).collect();
                clipped.push_str("...");
                *s = clipped;
                changed = true;
            }
        }
        JsonValue::Array(items) => {
            for it in items {
                changed |= clip_long_strings(it, max_chars);
            }
        }
        JsonValue::Object(entries) => {
            for (_, v) in entries {
                changed |= clip_long_strings(v, max_chars);
            }
        }
        _ => {}
    }
    changed
}

fn enforce_stdout_budget(root: &mut JsonValue, cap: usize) -> bool {
    let initial = recompute_stdout_bytes_fixpoint(root);
    if initial <= cap {
        return false;
    }

    set_budget_field(root, "truncated", JsonValue::Bool(true));

    for _ in 0..128 {
        let cur_len = recompute_stdout_bytes_fixpoint(root);
        if cur_len <= cap {
            break;
        }
        let mut path_buf = Vec::new();
        let mut best: Option<(Vec<String>, usize, usize)> = None;
        collect_array_candidates(root, &mut path_buf, &mut best);

        if let Some((best_path, _, _)) = best {
            let trimmed = truncate_array_at_path(root, &best_path, cur_len, cap);
            if best_path.as_slice() == ["mainDisasm", "lines"] {
                if let Some(md) = get_obj_field_mut(root, "mainDisasm") {
                    set_obj_field(md, "truncated", JsonValue::Bool(true));
                }
            } else if best_path.as_slice() == ["lines"] {
                set_obj_field(root, "truncated", JsonValue::Bool(true));
                let new_lines = root
                    .get("lines")
                    .and_then(|v| match v {
                        JsonValue::Array(a) => Some(a.len() as u64),
                        _ => None,
                    })
                    .unwrap_or(0);
                set_budget_field(root, "lineCount", JsonValue::Uint(new_lines));
            } else if best_path.as_slice() == ["items"] {
                let new_ret = root
                    .get("items")
                    .and_then(|v| match v {
                        JsonValue::Array(a) => Some(a.len() as u64),
                        _ => None,
                    })
                    .unwrap_or(0);
                set_budget_field(root, "returned", JsonValue::Uint(new_ret));
            }
            if trimmed {
                continue;
            }
        }

        // Fallback: clip large string values at top-level objects (e.g. long decodedAscii/summary)
        if clip_long_strings(root, 256) {
            continue;
        }
        break;
    }

    // Safety final pass: if exact bound changed by fixpoint, verify `stdoutBytes` doesn't overshoot cap.
    let final_len = recompute_stdout_bytes_fixpoint(root);
    if final_len > cap {
        clip_long_strings(root, 128);
        recompute_stdout_bytes_fixpoint(root);
    }
    true
}

fn validate_flat_output_dir(out_dir: &Path, planned_names: &[&str]) -> Result<(), String> {
    if !out_dir.exists() {
        fs::create_dir_all(out_dir).map_err(|e| {
            format!(
                "failed creating output directory '{}': {}",
                out_dir.display(),
                e
            )
        })?;
    }
    let meta = fs::symlink_metadata(out_dir)
        .map_err(|e| format!("failed stating output directory '{}': {}", out_dir.display(), e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "output directory '{}' must be a regular directory (not a symlink)",
            out_dir.display()
        ));
    }
    let mut existing = 0usize;
    let entries = fs::read_dir(out_dir)
        .map_err(|e| format!("failed reading output directory '{}': {}", out_dir.display(), e))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("failed iterating output directory: {}", e))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !planned_names.contains(&fname.as_str()) {
            existing += 1;
        }
    }
    if existing + planned_names.len() > MAX_FLAT_OUTPUT_FILES {
        return Err(format!(
            "output directory '{}' would exceed flat artifact limit of {} files",
            out_dir.display(),
            MAX_FLAT_OUTPUT_FILES
        ));
    }
    Ok(())
}

fn write_flat_file(out_dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), String> {
    if !is_valid_flat_filename(filename) {
        return Err(format!(
            "invalid flat artifact name '{}': must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,127}}$ without '..'",
            filename
        ));
    }
    let target = out_dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to overwrite symlink artifact '{}'", target.display()));
        }
    }
    fs::write(&target, bytes)
        .map_err(|e| format!("failed writing artifact '{}': {}", target.display(), e))
}

fn build_audit_json(
    req: &ActionRequest,
    input_sha256: &str,
    stdout_sha256: &str,
    stdout_bytes: usize,
    truncated: bool,
    rule_checks: &[(&str, bool, String)],
    progress: &ProgressReporter,
    artifacts_written: &[String],
) -> JsonValue {
    let stages = JsonValue::Array(
        progress
            .stages
            .iter()
            .map(|s| {
                JsonValue::obj(vec![
                    ("stage", JsonValue::str_val(&s.stage)),
                    ("durationMs", JsonValue::Uint(s.duration_ms)),
                    ("status", JsonValue::str_val(&s.status)),
                    ("detail", JsonValue::str_val(&s.detail)),
                ])
            })
            .collect(),
    );
    let checks = JsonValue::Array(
        rule_checks
            .iter()
            .map(|(rule, passed, detail)| {
                JsonValue::obj(vec![
                    ("rule", JsonValue::str_val(*rule)),
                    ("passed", JsonValue::Bool(*passed)),
                    ("detail", JsonValue::str_val(detail)),
                ])
            })
            .collect(),
    );

    let mut entries = vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("tool", JsonValue::str_val(crate::TOOL_ID)),
        ("version", JsonValue::str_val(crate::TOOL_VERSION)),
        ("action", JsonValue::str_val(req.action.as_str())),
    ];
    if let Some(kind) = req.kind {
        entries.push(("kind", JsonValue::str_val(kind.as_str())));
    }
    entries.extend([
        ("deterministic", JsonValue::Bool(true)),
        ("maxInputBytes", JsonValue::Uint(req.max_input_bytes)),
        ("inputSha256", JsonValue::str_val(input_sha256)),
        ("stdoutSha256", JsonValue::str_val(stdout_sha256)),
        ("stdoutBytes", JsonValue::Uint(stdout_bytes as u64)),
        ("truncated", JsonValue::Bool(truncated)),
        ("totalElapsedMs", JsonValue::Uint(progress.elapsed_ms())),
        ("stages", stages),
        ("ruleChecks", checks),
        (
            "artifactsWritten",
            JsonValue::Array(artifacts_written.iter().map(JsonValue::str_val).collect()),
        ),
    ]);
    JsonValue::obj(entries)
}

/// Executes a parsed v0.3.0 `ActionRequest` across `triage`, `disasm`, `xrefs`, `query`, and `bytes`.
/// Enforces deterministic stdout JSON (`<= MAX_STDOUT_BYTES`) and lazy `/outputs` artifact writes.
pub fn dispatch(req: &ActionRequest) -> Result<JsonValue, (String, JsonValue)> {
    let mut progress = ProgressReporter::new(req.emit_progress);
    let mut rule_checks: Vec<(&'static str, bool, String)> = Vec::new();

    progress.emit("init", 5, "Resolving input path and safety caps");
    let input_dir_env = env::var("EDGETOOLS_INPUT_DIR").ok();
    let output_dir_env = env::var("EDGETOOLS_OUTPUT_DIR").ok();

    let action_str = req.action.as_str();
    let input_path = resolve_input_path(req.input_file.as_deref(), input_dir_env.as_deref())
        .map_err(|m| reject_with(action_str, "INVALID_INPUT", m))?;
    rule_checks.push((
        "safe_input_path",
        true,
        format!("Resolved '{}'", input_path.display()),
    ));

    let output_dir =
        resolve_output_dir_checked(req.output_dir.as_deref(), output_dir_env.as_deref())
            .map_err(|m| reject_with(action_str, "INVALID_INPUT", m))?;

    let payload = resolve_target_payload(&input_path, req.member.as_deref(), req.max_input_bytes)
        .map_err(|m| reject_with(action_str, "INVALID_INPUT", m))?;
    rule_checks.push((
        "bounded_container_resolution",
        true,
        format!(
            "Resolved '{}' ({} hop(s))",
            payload.display_name,
            payload.member_chain.len()
        ),
    ));

    let (mut report, symbols_artifact, pyi_main_pyc, input_sha256) = match req.action {
        ActionKind::Triage => {
            let out = triage::run_triage(&payload, req, &mut progress)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            (
                out.report,
                out.symbols_artifact,
                out.pyi_main_pyc,
                out.input_sha256,
            )
        }
        ActionKind::Disasm => {
            let (sha, _) = triage::compute_payload_sha256(&payload)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            let r = actions::run_disasm(&payload, req, &mut progress)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            (r, None, None, sha)
        }
        ActionKind::Xrefs => {
            let (sha, _) = triage::compute_payload_sha256(&payload)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            let r = actions::run_xrefs(&payload, req, &mut progress)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            (r, None, None, sha)
        }
        ActionKind::Query => {
            let (sha, _) = triage::compute_payload_sha256(&payload)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            let r = actions::run_query(&payload, req, &mut progress)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            (r, None, None, sha)
        }
        ActionKind::Bytes => {
            let (sha, _) = triage::compute_payload_sha256(&payload)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            let r = actions::run_bytes(&payload, req, &mut progress)
                .map_err(|m| reject_with(action_str, "ANALYSIS_FAILED", m))?;
            (r, None, None, sha)
        }
    };

    if req.action == ActionKind::Triage && output_dir.is_some() {
        let mut art_entries = vec![
            ("triageFull", JsonValue::str_val("triage_full.json")),
            ("audit", JsonValue::str_val("audit.json")),
        ];
        if symbols_artifact.is_some() {
            art_entries.push(("symbols", JsonValue::str_val("symbols.json")));
        }
        if pyi_main_pyc.is_some() {
            art_entries.push(("pyiMainPyc", JsonValue::str_val("pyi_main.pyc")));
        }
        set_obj_field(&mut report, "artifacts", JsonValue::obj(art_entries));
    }

    set_budget_field(&mut report, "limit", JsonValue::Uint(MAX_STDOUT_BYTES as u64));
    let initial_len = recompute_stdout_bytes_fixpoint(&mut report);
    let untruncated_report = report.clone();
    let was_truncated = if initial_len > MAX_STDOUT_BYTES {
        let full_name = format!("{}_full.json", req.action.as_str());
        if output_dir.is_some() {
            set_budget_field(&mut report, "overflowFile", JsonValue::str_val(&full_name));
            if req.action != ActionKind::Triage {
                set_obj_field(
                    &mut report,
                    "artifacts",
                    JsonValue::obj(vec![
                        ("fullOutput", JsonValue::str_val(&full_name)),
                        ("audit", JsonValue::str_val("audit.json")),
                    ]),
                );
            }
        }
        enforce_stdout_budget(&mut report, MAX_STDOUT_BYTES)
    } else {
        false
    };

    let final_compact = report.to_compact_string();
    let final_stdout_bytes = final_compact.len();
    let stdout_sha256 = sha256_hex(final_compact.as_bytes());
    rule_checks.push((
        "stdout_hard_cap",
        final_stdout_bytes <= MAX_STDOUT_BYTES,
        format!("{} <= {} bytes", final_stdout_bytes, MAX_STDOUT_BYTES),
    ));

    progress.emit("done", 100, "Analysis complete");

    if let Some(ref out_dir) = output_dir {
        let full_filename = format!("{}_full.json", req.action.as_str());
        let mut planned: Vec<&str> = vec!["audit.json"];
        if req.action == ActionKind::Triage {
            planned.push("triage_full.json");
            if symbols_artifact.is_some() {
                planned.push("symbols.json");
            }
            if pyi_main_pyc.is_some() {
                planned.push("pyi_main.pyc");
            }
        } else if was_truncated {
            planned.push(&full_filename);
        }

        validate_flat_output_dir(out_dir, &planned)
            .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
        let mut written_names: Vec<String> = Vec::new();

        if req.action == ActionKind::Triage {
            write_flat_file(
                out_dir,
                "triage_full.json",
                untruncated_report.to_compact_string().as_bytes(),
            )
            .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
            written_names.push("triage_full.json".to_string());

            if let Some(ref syms) = symbols_artifact {
                write_flat_file(
                    out_dir,
                    "symbols.json",
                    syms.to_compact_string().as_bytes(),
                )
                .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
                written_names.push("symbols.json".to_string());
            }
            if let Some(ref pyc) = pyi_main_pyc {
                write_flat_file(out_dir, "pyi_main.pyc", pyc)
                    .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
                written_names.push("pyi_main.pyc".to_string());
            }
        } else if was_truncated {
            write_flat_file(
                out_dir,
                &full_filename,
                untruncated_report.to_compact_string().as_bytes(),
            )
            .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
            written_names.push(full_filename);
        }

        written_names.push("audit.json".to_string());
        let audit_json = build_audit_json(
            req,
            &input_sha256,
            &stdout_sha256,
            final_stdout_bytes,
            was_truncated,
            &rule_checks,
            &progress,
            &written_names,
        );
        write_flat_file(
            out_dir,
            "audit.json",
            audit_json.to_compact_string().as_bytes(),
        )
        .map_err(|m| reject_with(action_str, "OUTPUT_ERROR", m))?;
    }

    Ok(report)
}

//! 5-action request parser, address reference parsing, input/output path resolution, and member-hop validation.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::json::{parse_json, JsonValue};
use crate::DEFAULT_MAX_INPUT_BYTES;

pub const MAX_MEMBER_DECOMPRESS_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TOTAL_DECOMPRESS_BYTES: usize = 48 * 1024 * 1024;
pub const MAX_MEMBER_HOPS: usize = 3;
pub const MAX_STDOUT_BYTES: usize = 16 * 1024;
pub const DEFAULT_DISASM_INSNS: usize = 80;
pub const MAX_DISASM_INSNS: usize = 300;
pub const DEFAULT_TRIAGE_INLINE_INSNS: usize = 60;
pub const MAX_XREF_SCAN_INSNS: usize = 250_000;

/// Supported v0.3.0 engine actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Triage,
    Disasm,
    Xrefs,
    Query,
    Bytes,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::Triage => "triage",
            ActionKind::Disasm => "disasm",
            ActionKind::Xrefs => "xrefs",
            ActionKind::Query => "query",
            ActionKind::Bytes => "bytes",
        }
    }
}

/// Supported sub-views for the `query` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    Strings,
    Functions,
    Imports,
    Crypto,
    Members,
}

impl QueryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            QueryKind::Strings => "strings",
            QueryKind::Functions => "functions",
            QueryKind::Imports => "imports",
            QueryKind::Crypto => "crypto",
            QueryKind::Members => "members",
        }
    }
}

/// Parsed target location reference for `disasm`, `xrefs`, and `bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressRef {
    Va(u64),
    Rva(u64),
    FileOffset(u64),
    Symbol(String),
}

/// Unified request parameters across all 5 actions (`triage`, `disasm`, `xrefs`, `query`, `bytes`).
#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub action: ActionKind,
    pub kind: Option<QueryKind>,
    pub input_file: Option<String>,
    pub member: Option<String>,
    pub output_dir: Option<String>,
    pub target: Option<String>,
    pub detail_level: String,
    pub include_main_disasm: bool,
    pub filter: String,
    pub query: Option<String>,
    pub section: Option<String>,
    pub tags: Vec<String>,
    pub category: Option<String>,
    pub library: Option<String>,
    pub include_crt: bool,
    pub include_code_sections: bool,
    pub annotate_xrefs: bool,
    pub enable_xor_scan: Option<bool>,
    pub min_len: usize,
    pub min_array_bytes: usize,
    pub limit: usize,
    pub offset: usize,
    pub max_insns: usize,
    pub length: usize,
    pub transform: Option<String>,
    pub max_input_bytes: u64,
    pub emit_progress: bool,
    pub pretty: bool,
}

impl Default for ActionRequest {
    fn default() -> Self {
        Self {
            action: ActionKind::Triage,
            kind: None,
            input_file: None,
            member: None,
            output_dir: None,
            target: None,
            detail_level: "compact".to_string(),
            include_main_disasm: true,
            filter: "user".to_string(),
            query: None,
            section: None,
            tags: Vec::new(),
            category: None,
            library: None,
            include_crt: false,
            include_code_sections: false,
            annotate_xrefs: true,
            enable_xor_scan: None,
            min_len: 4,
            min_array_bytes: 16,
            limit: 50,
            offset: 0,
            max_insns: DEFAULT_DISASM_INSNS,
            length: 128,
            transform: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            emit_progress: true,
            pretty: false,
        }
    }
}

fn opt_trimmed_str(val: &JsonValue, key: &str) -> Result<Option<String>, String> {
    match val.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("'{}' must be a string", key))?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

fn opt_bool(val: &JsonValue, key: &str) -> Result<Option<bool>, String> {
    match val.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("'{}' must be a boolean", key)),
    }
}

fn opt_u64(val: &JsonValue, key: &str) -> Result<Option<u64>, String> {
    match val.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{}' must be a non-negative integer", key)),
    }
}

fn parse_action_kind(raw: &str) -> Result<ActionKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "triage" => Ok(ActionKind::Triage),
        "disasm" => Ok(ActionKind::Disasm),
        "xrefs" => Ok(ActionKind::Xrefs),
        "query" => Ok(ActionKind::Query),
        "bytes" => Ok(ActionKind::Bytes),
        other => Err(format!(
            "unknown action '{}': expected one of triage, disasm, xrefs, query, bytes",
            other
        )),
    }
}

fn parse_query_kind(raw: &str) -> Result<QueryKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "strings" => Ok(QueryKind::Strings),
        "functions" => Ok(QueryKind::Functions),
        "imports" => Ok(QueryKind::Imports),
        "crypto" => Ok(QueryKind::Crypto),
        "members" => Ok(QueryKind::Members),
        other => Err(format!(
            "unknown query kind '{}': expected one of strings, functions, imports, crypto, members",
            other
        )),
    }
}

/// Parses a v0.3.0 (or legacy v0.2.0) JSON request payload into an `ActionRequest`.
pub fn parse_action_request_json(raw: &str) -> Result<ActionRequest, String> {
    let val = parse_json(raw)?;
    if !matches!(val, JsonValue::Object(_)) {
        return Err("request JSON must be an object".to_string());
    }

    let action = match opt_trimmed_str(&val, "action")? {
        Some(s) => parse_action_kind(&s)?,
        None => ActionKind::Triage,
    };

    let parsed_kind = match opt_trimmed_str(&val, "kind")? {
        Some(s) => Some(parse_query_kind(&s)?),
        None => None,
    };
    let kind = match (action, parsed_kind) {
        (ActionKind::Query, None) => Some(QueryKind::Strings),
        (_, k) => k,
    };

    let max_input_bytes = match opt_u64(&val, "max_input_bytes")? {
        Some(n) => {
            if n == 0 || n > DEFAULT_MAX_INPUT_BYTES {
                return Err(format!(
                    "'max_input_bytes' must be between 1 and {}",
                    DEFAULT_MAX_INPUT_BYTES
                ));
            }
            n
        }
        None => DEFAULT_MAX_INPUT_BYTES,
    };

    let explicit_target = opt_trimmed_str(&val, "target")?;
    let legacy_offset = opt_u64(&val, "hexdump_offset")?;
    let target = explicit_target.or_else(|| legacy_offset.map(|off| format!("off:0x{:x}", off)));

    let raw_length = match opt_u64(&val, "length")? {
        Some(n) => Some(n),
        None => opt_u64(&val, "hexdump_len")?,
    };
    let length = raw_length
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).clamp(16, 4096))
        .unwrap_or(128);

    let tags = match val.get("tags") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "'tags' entries must be strings".to_string())?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            out
        }
        Some(_) => return Err("'tags' must be an array of strings".to_string()),
    };

    let detail_level = opt_trimmed_str(&val, "detail_level")?
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "compact".to_string());
    let filter = opt_trimmed_str(&val, "filter")?
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "user".to_string());

    let min_len = opt_u64(&val, "min_len")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).max(1))
        .unwrap_or(4);
    let min_array_bytes = opt_u64(&val, "min_array_bytes")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).max(1))
        .unwrap_or(16);
    let limit = opt_u64(&val, "limit")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX).clamp(1, 200))
        .unwrap_or(50);
    let offset = opt_u64(&val, "offset")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        .unwrap_or(0);
    let max_insns = opt_u64(&val, "max_insns")?
        .map(|n| {
            usize::try_from(n)
                .unwrap_or(usize::MAX)
                .clamp(1, MAX_DISASM_INSNS)
        })
        .unwrap_or(DEFAULT_DISASM_INSNS);

    Ok(ActionRequest {
        action,
        kind,
        input_file: opt_trimmed_str(&val, "input_file")?,
        member: opt_trimmed_str(&val, "member")?,
        output_dir: opt_trimmed_str(&val, "output_dir")?,
        target,
        detail_level,
        include_main_disasm: opt_bool(&val, "include_main_disasm")?.unwrap_or(true),
        filter,
        query: opt_trimmed_str(&val, "query")?,
        section: opt_trimmed_str(&val, "section")?,
        tags,
        category: opt_trimmed_str(&val, "category")?,
        library: opt_trimmed_str(&val, "library")?,
        include_crt: opt_bool(&val, "include_crt")?.unwrap_or(false),
        include_code_sections: opt_bool(&val, "include_code_sections")?.unwrap_or(false),
        annotate_xrefs: opt_bool(&val, "annotate_xrefs")?.unwrap_or(true),
        enable_xor_scan: opt_bool(&val, "enable_xor_scan")?,
        min_len,
        min_array_bytes,
        limit,
        offset,
        max_insns,
        length,
        transform: opt_trimmed_str(&val, "transform")?,
        max_input_bytes,
        emit_progress: opt_bool(&val, "emit_progress")?.unwrap_or(true),
        pretty: opt_bool(&val, "pretty")?.unwrap_or(false),
    })
}

fn parse_u64_flexible(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if s.is_empty() {
        None
    } else {
        s.parse::<u64>().ok()
    }
}

/// Parses `"va:0x..."`, `"va:123"`, `"rva:0x..."`, `"off:0x..."`, raw `"0x..."`, or a symbol name.
pub fn parse_address_ref(raw: &str) -> AddressRef {
    let trimmed = raw.trim();
    if let Some(colon_idx) = trimmed.find(':') {
        let (prefix, rest) = trimmed.split_at(colon_idx);
        let value_part = &rest[1..];
        match prefix.to_ascii_lowercase().as_str() {
            "va" => {
                if let Some(v) = parse_u64_flexible(value_part) {
                    return AddressRef::Va(v);
                }
            }
            "rva" => {
                if let Some(v) = parse_u64_flexible(value_part) {
                    return AddressRef::Rva(v);
                }
            }
            "off" => {
                if let Some(v) = parse_u64_flexible(value_part) {
                    return AddressRef::FileOffset(v);
                }
            }
            _ => {}
        }
        return AddressRef::Symbol(trimmed.to_string());
    }

    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if !hex.is_empty() {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                return AddressRef::Va(v);
            }
        }
    }

    AddressRef::Symbol(trimmed.to_string())
}

fn is_abs_or_rooted(p: &Path, raw: &str) -> bool {
    // Treat leading '/' or '\' as absolute even on Windows so Unix container paths are not joined to input_dir.
    p.is_absolute() || raw.starts_with('/') || raw.starts_with('\\')
}

fn has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_)) | None
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_canonical_prefix(path: &Path) -> PathBuf {
    let mut remainder: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            if let Ok(mut canon) = fs::canonicalize(cur) {
                for seg in remainder.into_iter().rev() {
                    canon.push(seg);
                }
                return canon;
            }
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) if parent != cur => {
                remainder.push(name.to_os_string());
                cur = parent;
            }
            _ => return normalize_lexical(path),
        }
    }
}

fn is_within_base(candidate: &Path, base: &Path) -> bool {
    let base_cmp = if fs::symlink_metadata(base).is_ok() {
        fs::canonicalize(base).unwrap_or_else(|_| normalize_lexical(base))
    } else {
        normalize_lexical(base)
    };
    let cand_cmp = if fs::symlink_metadata(base).is_ok() {
        resolve_canonical_prefix(candidate)
    } else {
        normalize_lexical(candidate)
    };
    cand_cmp.starts_with(&base_cmp)
}

fn check_no_symlink_components(candidate: &Path, base: &Path) -> Result<(), String> {
    let mut cur = candidate;
    loop {
        if cur == base {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink path '{}'",
                    cur.display()
                ));
            }
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    Ok(())
}

/// Resolves the target input binary path from explicit `input_file` or single-file auto-discovery in `input_dir`.
///
/// When `input_dir_env` is explicitly set (sandbox/container mode), `input_file` is strictly confined
/// inside `input_dir`: NUL bytes, `..` traversal, out-of-bounds absolute paths, and symlinks are rejected.
pub fn resolve_input_path(
    input_file: Option<&str>,
    input_dir_env: Option<&str>,
) -> Result<PathBuf, String> {
    let trimmed_env = input_dir_env.map(str::trim).filter(|s| !s.is_empty());
    let sandboxed = trimmed_env.is_some();
    let input_dir_str = trimmed_env.unwrap_or("/inputs");
    let input_dir = Path::new(input_dir_str);

    if let Some(raw) = input_file.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains('\0') {
            return Err("invalid input_file: contains NUL byte".to_string());
        }
        let p = Path::new(raw);
        if sandboxed {
            if has_parent_dir(p) {
                return Err(format!(
                    "invalid input_file '{}': '..' path traversal is not allowed",
                    raw
                ));
            }
            let candidate = if is_abs_or_rooted(p, raw) {
                p.to_path_buf()
            } else {
                input_dir.join(p)
            };
            check_no_symlink_components(&candidate, input_dir)?;
            if !is_within_base(&candidate, input_dir) {
                return Err(format!(
                    "invalid input_file '{}': path escapes EDGETOOLS_INPUT_DIR '{}'",
                    raw,
                    input_dir.display()
                ));
            }
            return Ok(candidate);
        }

        if is_abs_or_rooted(p, raw) {
            return Ok(p.to_path_buf());
        }
        let candidate = input_dir.join(p);
        if input_dir.is_dir() && candidate.is_file() {
            return Ok(candidate);
        }
        return Ok(PathBuf::from(raw));
    }

    if let Ok(meta) = fs::symlink_metadata(input_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "input directory '{}' must not be a symlink",
                input_dir.display()
            ));
        }
    }

    let entries = fs::read_dir(input_dir).map_err(|e| {
        format!(
            "no input_file specified and cannot read input directory '{}': {}",
            input_dir.display(),
            e
        )
    })?;

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "failed reading entry in input directory '{}': {}",
                input_dir.display(),
                e
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            format!("failed stating entry '{}': {}", path.display(), e)
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink entry '{}' in input directory '{}'",
                entry.file_name().to_string_lossy(),
                input_dir.display()
            ));
        }
        if meta.file_type().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.push((name, path));
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    match files.len() {
        0 => Err(format!(
            "no input_file specified and no regular files found in '{}'",
            input_dir.display()
        )),
        1 => Ok(files.into_iter().next().expect("single element").1),
        _ => {
            let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
            Err(format!(
                "no input_file specified and multiple files found in '{}': {}",
                input_dir.display(),
                names.join(", ")
            ))
        }
    }
}

/// Resolves and validates the output artifact directory against `EDGETOOLS_OUTPUT_DIR` when set.
pub fn resolve_output_dir_checked(
    output_dir: Option<&str>,
    output_dir_env: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    let env_base = output_dir_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new);

    if let Some(explicit) = output_dir.map(str::trim).filter(|s| !s.is_empty()) {
        if explicit.contains('\0') {
            return Err("invalid output_dir: contains NUL byte".to_string());
        }
        let p = Path::new(explicit);
        if let Some(base) = env_base {
            if has_parent_dir(p) {
                return Err(format!(
                    "invalid output_dir '{}': '..' path traversal is not allowed",
                    explicit
                ));
            }
            let candidate = if is_abs_or_rooted(p, explicit) {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            check_no_symlink_components(&candidate, base)?;
            if !is_within_base(&candidate, base) {
                return Err(format!(
                    "invalid output_dir '{}': path escapes EDGETOOLS_OUTPUT_DIR '{}'",
                    explicit,
                    base.display()
                ));
            }
            return Ok(Some(candidate));
        }
        return Ok(Some(p.to_path_buf()));
    }

    if let Some(base) = env_base {
        if let Ok(meta) = fs::symlink_metadata(base) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "output directory '{}' must not be a symlink",
                    base.display()
                ));
            }
            if meta.file_type().is_dir() {
                return Ok(Some(base.to_path_buf()));
            }
        }
    }
    Ok(None)
}

/// Resolves the output artifact directory from an explicit parameter or an existing env directory.
pub fn resolve_output_dir(
    output_dir: Option<&str>,
    output_dir_env: Option<&str>,
) -> Option<PathBuf> {
    resolve_output_dir_checked(output_dir, output_dir_env)
        .ok()
        .flatten()
}

/// Parses and validates `::`-delimited nested container member hops (`1..=3` hops, traversal-safe).
pub fn parse_member_hops(member: &str) -> Result<Vec<String>, String> {
    let raw_hops: Vec<&str> = member.split("::").collect();
    if raw_hops.len() > MAX_MEMBER_HOPS {
        return Err(format!(
            "member path exceeds maximum of {} hops via '::'",
            MAX_MEMBER_HOPS
        ));
    }

    let mut hops = Vec::with_capacity(raw_hops.len());
    for raw_hop in raw_hops {
        let hop = raw_hop.trim().replace('\\', "/");
        if hop.is_empty() {
            return Err("invalid member path: empty hop".to_string());
        }
        if hop.contains('\0') {
            return Err("invalid member path: contains NUL byte".to_string());
        }

        let (prefix, remainder) = if let Some(rest) = hop.strip_prefix("pyi:") {
            ("pyi:", rest)
        } else if let Some(rest) = hop.strip_prefix("pyz:") {
            ("pyz:", rest)
        } else if let Some(rest) = hop.strip_prefix("slice:") {
            ("slice:", rest)
        } else {
            ("", hop.as_str())
        };

        if remainder.is_empty() {
            return Err(format!("invalid member hop '{}': empty target after prefix", hop));
        }
        if remainder.starts_with('/') {
            return Err(format!(
                "invalid member hop '{}': leading '/' is not allowed",
                hop
            ));
        }
        if remainder.contains(':') {
            return Err(format!(
                "invalid member hop '{}': unexpected ':' in member path",
                hop
            ));
        }
        if remainder.split('/').any(|seg| seg == "..") {
            return Err(format!(
                "invalid member hop '{}': '..' path traversal is not allowed",
                hop
            ));
        }

        hops.push(format!("{}{}", prefix, remainder));
    }

    Ok(hops)
}

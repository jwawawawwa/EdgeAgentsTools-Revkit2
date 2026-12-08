//! Core analysis pipeline, risk scoring, deterministic report hashing, and audit trail generation.

pub mod carve;
pub mod crypto;
pub mod disasm;
pub mod engine;
pub mod entropy;
pub mod fingerprint;
pub mod formats;
pub mod hunter;
pub mod json;
pub mod progress;
pub mod sha256;
pub mod strings;

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::carve::{detect_overlay_and_artifacts, CarveReport};
use crate::crypto::scan_crypto_constants;
use crate::disasm::{format_hexdump, preview_entry_disasm, resolve_entry_file_offset, DisasmPreview, HexDumpView};
use crate::entropy::{analyze_sections, EntropySummary};
use crate::fingerprint::{fingerprint_binary, FingerprintReport};
use crate::formats::{parse_binary, ParsedBinary};
use crate::hunter::{hunt_patterns, HunterReport};
use crate::json::{parse_json, JsonValue};
use crate::progress::ProgressReporter;
use crate::sha256::sha256_hex;
use crate::strings::{extract_and_classify, IndicatorSummary};

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const DEFAULT_HEXDUMP_LEN: usize = 256;
pub const MAX_HEXDUMP_LEN: usize = 4096;
pub const TOOL_ID: &str = "edgetools-revkit2-rs";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "2.0.0";

#[derive(Debug, Clone)]
pub struct TaskRequest {
    pub input_file: String,
    pub output_dir: Option<String>,
    pub max_input_bytes: u64,
    pub enable_xor_scan: bool,
    pub hexdump_offset: Option<u64>,
    pub hexdump_len: usize,
    pub emit_progress: bool,
}

impl Default for TaskRequest {
    fn default() -> Self {
        Self {
            input_file: String::new(),
            output_dir: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            enable_xor_scan: true,
            hexdump_offset: None,
            hexdump_len: DEFAULT_HEXDUMP_LEN,
            emit_progress: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleCheck {
    pub rule: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RiskSummary {
    pub level: String,
    pub score: u32,
    pub reasons: Vec<String>,
}

pub fn parse_task_request_json(raw: &str) -> Result<TaskRequest, String> {
    let val = parse_json(raw)?;
    let input_file = val
        .get("input_file")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing required string field 'input_file'".to_string())?;

    let output_dir = val
        .get("output_dir")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let max_input_bytes = match val.get("max_input_bytes") {
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "'max_input_bytes' must be a positive integer".to_string())?;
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

    let enable_xor_scan = val
        .get("enable_xor_scan")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let hexdump_offset = val.get("hexdump_offset").and_then(|v| v.as_u64());
    let hexdump_len = val
        .get("hexdump_len")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(16, MAX_HEXDUMP_LEN))
        .unwrap_or(DEFAULT_HEXDUMP_LEN);

    Ok(TaskRequest {
        input_file,
        output_dir,
        max_input_bytes,
        enable_xor_scan,
        hexdump_offset,
        hexdump_len,
        emit_progress: true,
    })
}

fn validate_safe_path(path_str: &str) -> Result<PathBuf, String> {
    if path_str.is_empty() || path_str.contains('\0') {
        return Err("invalid path: empty or contains NUL byte".to_string());
    }
    let path = PathBuf::from(path_str);
    let meta = fs::metadata(&path).map_err(|e| format!("cannot stat input file: {}", e))?;
    if !meta.is_file() {
        return Err("input path is not a regular file".to_string());
    }
    Ok(path)
}

pub fn run_analysis(req: &TaskRequest) -> Result<JsonValue, (String, JsonValue)> {
    let mut progress = ProgressReporter::new(req.emit_progress);
    let mut rule_checks = Vec::new();

    progress.emit("init", 0, "Validating input path and safety limits");

    let path = match validate_safe_path(&req.input_file) {
        Ok(p) => {
            rule_checks.push(RuleCheck {
                rule: "safe_input_path".to_string(),
                passed: true,
                detail: "Input exists and is a regular file".to_string(),
            });
            p
        }
        Err(msg) => {
            rule_checks.push(RuleCheck {
                rule: "safe_input_path".to_string(),
                passed: false,
                detail: msg.clone(),
            });
            progress.emit("done", 100, "Rejected: invalid input path");
            return Err((
                msg.clone(),
                build_error_json("rejected", &msg, &req.input_file, &rule_checks, &progress),
            ));
        }
    };

    let meta = fs::metadata(&path).map_err(|e| {
        let msg = format!("failed to read metadata: {}", e);
        (
            msg.clone(),
            build_error_json("failed", &msg, &req.input_file, &rule_checks, &progress),
        )
    })?;
    let file_size = meta.len();

    if file_size == 0 {
        let msg = "input file is empty (0 bytes)".to_string();
        rule_checks.push(RuleCheck {
            rule: "non_empty_input".to_string(),
            passed: false,
            detail: msg.clone(),
        });
        progress.emit("done", 100, "Rejected: empty input file");
        return Err((
            msg.clone(),
            build_error_json("rejected", &msg, &req.input_file, &rule_checks, &progress),
        ));
    }
    rule_checks.push(RuleCheck {
        rule: "non_empty_input".to_string(),
        passed: true,
        detail: format!("File size is {} bytes", file_size),
    });

    if file_size > req.max_input_bytes {
        let msg = format!(
            "input file size {} exceeds max_input_bytes limit {}",
            file_size, req.max_input_bytes
        );
        rule_checks.push(RuleCheck {
            rule: "max_input_bytes".to_string(),
            passed: false,
            detail: msg.clone(),
        });
        progress.emit("done", 100, "Rejected: input exceeds size limit");
        return Err((
            msg.clone(),
            build_error_json("rejected", &msg, &req.input_file, &rule_checks, &progress),
        ));
    }
    rule_checks.push(RuleCheck {
        rule: "max_input_bytes".to_string(),
        passed: true,
        detail: format!("{} <= {} bytes", file_size, req.max_input_bytes),
    });

    let mut file = File::open(&path).map_err(|e| {
        let msg = format!("failed to open input file: {}", e);
        (
            msg.clone(),
            build_error_json("failed", &msg, &req.input_file, &rule_checks, &progress),
        )
    })?;
    let mut data = Vec::with_capacity((file_size as usize).min(16 * 1024 * 1024));
    let mut limited = file.by_ref().take(req.max_input_bytes + 1);
    limited.read_to_end(&mut data).map_err(|e| {
        let msg = format!("failed to read input file: {}", e);
        (
            msg.clone(),
            build_error_json("failed", &msg, &req.input_file, &rule_checks, &progress),
        )
    })?;
    if (data.len() as u64) > req.max_input_bytes {
        let msg = format!(
            "input grew beyond max_input_bytes limit {}",
            req.max_input_bytes
        );
        return Err((
            msg.clone(),
            build_error_json("rejected", &msg, &req.input_file, &rule_checks, &progress),
        ));
    }

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&req.input_file)
        .to_string();

    let (full_report, audit_trail) = analyze_bytes_internal(
        &data,
        &req.input_file,
        &filename,
        req.max_input_bytes,
        req.enable_xor_scan,
        req.hexdump_offset,
        req.hexdump_len,
        rule_checks,
        &mut progress,
    );

    if let Some(ref out_dir) = req.output_dir {
        if let Err(e) = write_output_artifacts(Path::new(out_dir), &full_report, &audit_trail) {
            let msg = format!("failed to write output_dir artifacts: {}", e);
            return Err((
                msg.clone(),
                build_error_json("failed", &msg, &req.input_file, &[], &progress),
            ));
        }
    }

    progress.emit("done", 100, "Analysis complete");
    Ok(full_report)
}

/// Analyze an in-memory binary slice directly (used by the standalone GUI server).
pub fn analyze_bytes(
    data: &[u8],
    filename: &str,
    enable_xor_scan: bool,
    hexdump_offset: Option<u64>,
    hexdump_len: usize,
) -> JsonValue {
    let mut progress = ProgressReporter::new(false);
    let rule_checks = vec![
        RuleCheck {
            rule: "non_empty_input".to_string(),
            passed: !data.is_empty(),
            detail: format!("In-memory buffer size is {} bytes", data.len()),
        },
        RuleCheck {
            rule: "max_input_bytes".to_string(),
            passed: (data.len() as u64) <= DEFAULT_MAX_INPUT_BYTES,
            detail: format!("{} <= {} bytes", data.len(), DEFAULT_MAX_INPUT_BYTES),
        },
    ];
    progress.emit("init", 0, "Analyzing in-memory buffer");
    let (report, _) = analyze_bytes_internal(
        data,
        filename,
        filename,
        DEFAULT_MAX_INPUT_BYTES,
        enable_xor_scan,
        hexdump_offset,
        hexdump_len.clamp(16, MAX_HEXDUMP_LEN),
        rule_checks,
        &mut progress,
    );
    progress.emit("done", 100, "Analysis complete");
    report
}

#[allow(clippy::too_many_arguments)]
fn analyze_bytes_internal(
    data: &[u8],
    path_label: &str,
    filename: &str,
    max_input_bytes: u64,
    enable_xor_scan: bool,
    hexdump_offset: Option<u64>,
    hexdump_len: usize,
    mut rule_checks: Vec<RuleCheck>,
    progress: &mut ProgressReporter,
) -> (JsonValue, JsonValue) {
    // Stage 2: SHA-256 hash
    let file_sha256 = sha256_hex(data);
    progress.emit(
        "hash",
        12,
        &format!("Computed SHA-256 ({} bytes)", data.len()),
    );

    // Stage 3: Format parsing
    let mut parsed = parse_binary(data);
    progress.emit(
        "format_parse",
        25,
        &format!(
            "Detected {} ({}, {} sections)",
            parsed.format.kind,
            parsed.format.architecture,
            parsed.sections.len()
        ),
    );

    let archive_safe = !parsed.format.warnings.iter().any(|w| {
        w.contains("Unsafe archive")
            || w.contains("compression ratio")
            || w.contains("safety budget")
    });
    rule_checks.push(RuleCheck {
        rule: "archive_safety".to_string(),
        passed: archive_safe,
        detail: if archive_safe {
            "No archive traversal or zip-bomb anomalies detected".to_string()
        } else {
            "Archive safety warnings detected".to_string()
        },
    });

    // Stage 4: Compiler/Packer fingerprinting + Anti-Debug/API profiling
    let fp = fingerprint_binary(data, &parsed.format, &parsed.sections);
    if let Some(canary) = fp.has_stack_canary {
        parsed
            .format
            .mitigations
            .push(("stack_canary".to_string(), canary));
    }
    progress.emit(
        "fingerprint",
        38,
        &format!(
            "Fingerprinted {} compiler/lang(s), {} packer(s), {} API risk(s)",
            fp.compilers_and_languages.len(),
            fp.packers.len(),
            fp.api_risks.len()
        ),
    );

    // Stage 5: Entropy & packer heuristics
    let entropy_summary = analyze_sections(data, &mut parsed.sections, &parsed.format.kind);
    progress.emit(
        "entropy",
        50,
        &format!(
            "File entropy {:.2} bits/byte (max section {:.2})",
            entropy_summary.file_entropy, entropy_summary.max_section_entropy
        ),
    );

    // Stage 6: Strings & indicators
    let indicators = extract_and_classify(data);
    progress.emit(
        "strings",
        64,
        &format!(
            "Scanned {} strings ({} ASCII, {} UTF-16LE)",
            indicators.total_strings_scanned, indicators.ascii_count, indicators.utf16le_count
        ),
    );

    // Stage 7: CTF/Encoded pattern hunting (flags, JWT/PEM, Base64/Hex/ROT13, 1-byte XOR)
    let hunter = hunt_patterns(data, enable_xor_scan);
    progress.emit(
        "pattern_hunt",
        76,
        &format!(
            "Found {} secret(s), {} decoded hit(s), {} XOR hit(s)",
            hunter.secrets.len(),
            hunter.decoded_hits.len(),
            hunter.xor_hits.len()
        ),
    );

    // Stage 8: Crypto constant scan + overlay/embedded carving hints + disasm/hexdump
    let crypto_findings = scan_crypto_constants(data);
    let carve = detect_overlay_and_artifacts(data, &parsed.format, &parsed.sections);
    let disasm_view = preview_entry_disasm(data, &parsed.format, &parsed.sections, 32);
    let hex_off = hexdump_offset
        .unwrap_or_else(|| resolve_entry_file_offset(&parsed.format, &parsed.sections, data.len()).0);
    let hex_view = format_hexdump(data, hex_off, hexdump_len);
    progress.emit(
        "crypto_scan",
        88,
        &format!(
            "Detected {} crypto constant(s), {} embedded artifact(s), {} disasm insn(s)",
            crypto_findings.len(),
            carve.embedded_artifacts.len(),
            disasm_view.instructions.len()
        ),
    );

    // Risk scoring
    let risk = compute_risk_summary(
        &parsed,
        &entropy_summary,
        &indicators,
        &crypto_findings,
        &fp,
        &hunter,
        &carve,
    );

    let input_json = JsonValue::obj(vec![
        ("path", JsonValue::str_val(path_label)),
        ("filename", JsonValue::str_val(filename)),
        ("sizeBytes", JsonValue::Uint(data.len() as u64)),
        ("sha256", JsonValue::str_val(&file_sha256)),
    ]);

    let tool_json = JsonValue::obj(vec![
        ("id", JsonValue::str_val(TOOL_ID)),
        ("version", JsonValue::str_val(TOOL_VERSION)),
        ("engine", JsonValue::str_val("rust-std-offline")),
    ]);

    let format_json = serialize_format(&parsed.format);
    let fingerprint_json = serialize_fingerprint(&fp);
    let risk_json = serialize_risk(&risk, &entropy_summary);
    let sections_json = serialize_sections(&parsed.sections);
    let indicators_json = serialize_indicators(&indicators);
    let hunter_json = serialize_hunter(&hunter);
    let crypto_json = serialize_crypto(&crypto_findings);
    let carve_json = serialize_carve(&carve);
    let disasm_json = serialize_disasm(&disasm_view);
    let hexdump_json = serialize_hexdump(&hex_view);

    let canonical_payload = JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        ("tool", tool_json.clone()),
        ("status", JsonValue::str_val("succeeded")),
        ("input", input_json.clone()),
        ("format", format_json.clone()),
        ("fingerprint", fingerprint_json.clone()),
        ("riskSummary", risk_json.clone()),
        ("sections", sections_json.clone()),
        ("indicators", indicators_json.clone()),
        ("encodedFindings", hunter_json.clone()),
        ("cryptoFindings", crypto_json.clone()),
        ("carveHints", carve_json.clone()),
        ("entryDisasm", disasm_json.clone()),
        ("hexdump", hexdump_json.clone()),
    ]);
    let report_sha256 = sha256_hex(canonical_payload.to_compact_string().as_bytes());

    progress.emit(
        "report",
        95,
        &format!(
            "Assembled deterministic report (sha256:{})",
            &report_sha256[..12]
        ),
    );

    let audit_trail = build_audit_trail(max_input_bytes, &rule_checks, progress, &report_sha256);

    let full_report = JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        ("tool", tool_json),
        ("status", JsonValue::str_val("succeeded")),
        ("input", input_json),
        ("format", format_json),
        ("fingerprint", fingerprint_json),
        ("riskSummary", risk_json),
        ("sections", sections_json),
        ("indicators", indicators_json),
        ("encodedFindings", hunter_json),
        ("cryptoFindings", crypto_json),
        ("carveHints", carve_json),
        ("entryDisasm", disasm_json),
        ("hexdump", hexdump_json),
        ("auditTrail", audit_trail.clone()),
    ]);

    (full_report, audit_trail)
}

fn write_output_artifacts(
    out_dir: &Path,
    report: &JsonValue,
    audit: &JsonValue,
) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all failed: {}", e))?;
    fs::write(out_dir.join("report.json"), report.to_pretty_string())
        .map_err(|e| format!("write report.json failed: {}", e))?;
    fs::write(out_dir.join("audit.json"), audit.to_pretty_string())
        .map_err(|e| format!("write audit.json failed: {}", e))?;
    Ok(())
}

fn compute_risk_summary(
    parsed: &ParsedBinary,
    entropy: &EntropySummary,
    indicators: &IndicatorSummary,
    crypto: &[crypto::CryptoFinding],
    fp: &FingerprintReport,
    hunter: &HunterReport,
    carve: &CarveReport,
) -> RiskSummary {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();

    if entropy.rwx_sections > 0 {
        score += 25;
        reasons.push(format!(
            "{} section(s) marked simultaneously writable and executable (RWX)",
            entropy.rwx_sections
        ));
    }
    if entropy.high_entropy_sections > 0 {
        score += 20;
        reasons.push(format!(
            "{} high-entropy section(s) (>= 7.2 bits/byte) suggesting packing or obfuscation",
            entropy.high_entropy_sections
        ));
    }
    if !fp.packers.is_empty() {
        score += 20;
        reasons.push(format!("Detected packer(s): {}", fp.packers.join(", ")));
    }
    let anti_dbg_count = fp
        .api_risks
        .iter()
        .filter(|h| h.category == "anti_debug" || h.category == "anti_vm")
        .count();
    if anti_dbg_count > 0 {
        score += 15;
        reasons.push(format!(
            "Detected {} anti-debug / anti-VM indicator(s)",
            anti_dbg_count
        ));
    }
    let inj_count = fp
        .api_risks
        .iter()
        .filter(|h| h.category == "injection_exec" && h.severity == "high")
        .count();
    if inj_count > 0 {
        score += 15;
        reasons.push(format!(
            "Detected {} high-severity process injection / memory protection API(s)",
            inj_count
        ));
    }
    if !indicators.suspicious_commands.is_empty() {
        score += 15;
        reasons.push(format!(
            "Found {} suspicious command string(s)",
            indicators.suspicious_commands.len()
        ));
    }
    if !indicators.registry_keys.is_empty() {
        score += 10;
        reasons.push(format!(
            "Found {} Windows registry key reference(s)",
            indicators.registry_keys.len()
        ));
    }
    if !indicators.urls.is_empty() || !indicators.ips.is_empty() {
        score += 5;
        reasons.push(format!(
            "Embedded network indicators ({} URL(s), {} IP(s))",
            indicators.urls.len(),
            indicators.ips.len()
        ));
    }
    if !hunter.xor_hits.is_empty() {
        score += 15;
        reasons.push(format!(
            "Recovered {} single-byte XOR hidden string(s)",
            hunter.xor_hits.len()
        ));
    }
    if carve.overlay.is_some() {
        score += 10;
        reasons.push("Trailing overlay data detected past format end".to_string());
    }
    if !parsed.format.warnings.is_empty() {
        score += 15;
        reasons.push(format!(
            "Format/container warnings: {}",
            parsed.format.warnings.join("; ")
        ));
    }
    if !crypto.is_empty() {
        score += 5;
        reasons.push(format!(
            "Detected {} cryptographic constant table(s)",
            crypto.len()
        ));
    }

    let capped = score.min(100);
    let level = if capped >= 60 {
        "high"
    } else if capped >= 25 {
        "medium"
    } else {
        "low"
    };

    RiskSummary {
        level: level.to_string(),
        score: capped,
        reasons,
    }
}

fn serialize_fingerprint(fp: &FingerprintReport) -> JsonValue {
    let api_risks = JsonValue::Array(
        fp.api_risks
            .iter()
            .map(|h| {
                JsonValue::obj(vec![
                    ("category", JsonValue::str_val(&h.category)),
                    ("severity", JsonValue::str_val(&h.severity)),
                    ("api", JsonValue::str_val(&h.api)),
                    ("source", JsonValue::str_val(&h.source)),
                ])
            })
            .collect(),
    );
    JsonValue::obj(vec![
        (
            "compilersAndLanguages",
            JsonValue::Array(
                fp.compilers_and_languages
                    .iter()
                    .map(JsonValue::str_val)
                    .collect(),
            ),
        ),
        (
            "packers",
            JsonValue::Array(fp.packers.iter().map(JsonValue::str_val).collect()),
        ),
        ("apiRisks", api_risks),
    ])
}

fn serialize_hunter(h: &HunterReport) -> JsonValue {
    let secrets = JsonValue::Array(
        h.secrets
            .iter()
            .map(|s| {
                JsonValue::obj(vec![
                    ("kind", JsonValue::str_val(&s.kind)),
                    ("offset", JsonValue::Uint(s.offset)),
                    ("offsetHex", JsonValue::str_val(format!("0x{:x}", s.offset))),
                    ("value", JsonValue::str_val(&s.value)),
                ])
            })
            .collect(),
    );
    let map_decoded = |list: &[hunter::DecodedHit]| {
        JsonValue::Array(
            list.iter()
                .map(|d| {
                    JsonValue::obj(vec![
                        ("encoding", JsonValue::str_val(&d.encoding)),
                        ("offset", JsonValue::Uint(d.offset)),
                        ("offsetHex", JsonValue::str_val(format!("0x{:x}", d.offset))),
                        (
                            "xorKey",
                            JsonValue::opt_str(d.key.map(|k| format!("0x{:02x}", k))),
                        ),
                        ("rawPreview", JsonValue::str_val(&d.raw_preview)),
                        ("decoded", JsonValue::str_val(&d.decoded)),
                    ])
                })
                .collect(),
        )
    };
    JsonValue::obj(vec![
        ("secrets", secrets),
        ("autoDecoded", map_decoded(&h.decoded_hits)),
        ("xorDecoded", map_decoded(&h.xor_hits)),
    ])
}

fn serialize_carve(c: &CarveReport) -> JsonValue {
    let overlay = match &c.overlay {
        Some(o) => JsonValue::obj(vec![
            ("offset", JsonValue::Uint(o.offset)),
            ("offsetHex", JsonValue::str_val(format!("0x{:x}", o.offset))),
            ("size", JsonValue::Uint(o.size)),
            ("entropy", JsonValue::Float(o.entropy)),
            ("magicHint", JsonValue::str_val(&o.magic_hint)),
        ]),
        None => JsonValue::Null,
    };
    let embedded = JsonValue::Array(
        c.embedded_artifacts
            .iter()
            .map(|a| {
                JsonValue::obj(vec![
                    ("kind", JsonValue::str_val(&a.kind)),
                    ("offset", JsonValue::Uint(a.offset)),
                    ("offsetHex", JsonValue::str_val(format!("0x{:x}", a.offset))),
                    ("detail", JsonValue::str_val(&a.detail)),
                ])
            })
            .collect(),
    );
    JsonValue::obj(vec![
        ("overlay", overlay),
        ("embeddedArtifacts", embedded),
    ])
}

fn serialize_disasm(d: &DisasmPreview) -> JsonValue {
    let insns = JsonValue::Array(
        d.instructions
            .iter()
            .map(|i| {
                JsonValue::obj(vec![
                    ("offset", JsonValue::Uint(i.offset)),
                    ("address", JsonValue::str_val(format!("0x{:x}", i.address))),
                    ("bytes", JsonValue::str_val(&i.bytes)),
                    ("mnemonic", JsonValue::str_val(&i.mnemonic)),
                    ("operands", JsonValue::str_val(&i.operands)),
                ])
            })
            .collect(),
    );
    JsonValue::obj(vec![
        ("architecture", JsonValue::str_val(&d.architecture)),
        ("startOffset", JsonValue::Uint(d.start_offset)),
        (
            "startAddress",
            JsonValue::str_val(format!("0x{:x}", d.start_address)),
        ),
        ("instructions", insns),
    ])
}

pub fn serialize_hexdump(h: &HexDumpView) -> JsonValue {
    let lines = JsonValue::Array(
        h.lines
            .iter()
            .map(|l| {
                JsonValue::obj(vec![
                    ("offset", JsonValue::Uint(l.offset)),
                    ("offsetHex", JsonValue::str_val(&l.offset_hex)),
                    ("hex", JsonValue::str_val(&l.hex)),
                    ("ascii", JsonValue::str_val(&l.ascii)),
                ])
            })
            .collect(),
    );
    JsonValue::obj(vec![
        ("offset", JsonValue::Uint(h.offset)),
        ("offsetHex", JsonValue::str_val(format!("0x{:x}", h.offset))),
        ("length", JsonValue::Uint(h.length as u64)),
        ("lines", lines),
    ])
}

fn serialize_format(f: &formats::FormatInfo) -> JsonValue {
    let mitigations = JsonValue::Object(
        f.mitigations
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Bool(*v)))
            .collect(),
    );
    let imports = JsonValue::Array(
        f.imports
            .iter()
            .map(|imp| {
                JsonValue::obj(vec![
                    ("library", JsonValue::str_val(&imp.library)),
                    ("symbol", JsonValue::str_val(&imp.symbol)),
                ])
            })
            .collect(),
    );
    let exports = JsonValue::Array(f.exports.iter().map(JsonValue::str_val).collect());
    let symbols = JsonValue::Array(f.symbols.iter().map(JsonValue::str_val).collect());
    let archive_entries = JsonValue::Array(
        f.archive_entries
            .iter()
            .map(|e| {
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&e.name)),
                    ("offset", JsonValue::Uint(e.offset)),
                    ("compressedSize", JsonValue::Uint(e.compressed_size)),
                    ("uncompressedSize", JsonValue::Uint(e.uncompressed_size)),
                    ("method", JsonValue::str_val(&e.method)),
                    ("encrypted", JsonValue::Bool(e.encrypted)),
                    (
                        "flags",
                        JsonValue::Array(e.flags.iter().map(JsonValue::str_val).collect()),
                    ),
                ])
            })
            .collect(),
    );
    let warnings = JsonValue::Array(f.warnings.iter().map(JsonValue::str_val).collect());

    JsonValue::obj(vec![
        ("kind", JsonValue::str_val(&f.kind)),
        ("subtype", JsonValue::str_val(&f.subtype)),
        ("architecture", JsonValue::str_val(&f.architecture)),
        ("bitness", JsonValue::opt_u64(f.bitness.map(|b| b as u64))),
        ("endianness", JsonValue::opt_str(f.endianness.clone())),
        (
            "entryPoint",
            JsonValue::opt_str(f.entry_point.map(|ep| format!("0x{:x}", ep))),
        ),
        ("securityMitigations", mitigations),
        ("importCount", JsonValue::Uint(f.imports.len() as u64)),
        ("exportCount", JsonValue::Uint(f.exports.len() as u64)),
        ("imports", imports),
        ("exports", exports),
        ("symbols", symbols),
        ("archiveEntries", archive_entries),
        ("warnings", warnings),
    ])
}

fn serialize_risk(risk: &RiskSummary, ent: &EntropySummary) -> JsonValue {
    JsonValue::obj(vec![
        ("level", JsonValue::str_val(&risk.level)),
        ("score", JsonValue::Uint(risk.score as u64)),
        ("fileEntropy", JsonValue::Float(ent.file_entropy)),
        ("maxSectionEntropy", JsonValue::Float(ent.max_section_entropy)),
        (
            "packerSignals",
            JsonValue::Array(ent.packer_signals.iter().map(JsonValue::str_val).collect()),
        ),
        (
            "reasons",
            JsonValue::Array(risk.reasons.iter().map(JsonValue::str_val).collect()),
        ),
    ])
}

fn serialize_sections(sections: &[formats::SectionInfo]) -> JsonValue {
    JsonValue::Array(
        sections
            .iter()
            .map(|s| {
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&s.name)),
                    ("offset", JsonValue::Uint(s.offset)),
                    ("size", JsonValue::Uint(s.size)),
                    ("virtualAddress", JsonValue::Uint(s.virtual_address)),
                    ("virtualSize", JsonValue::Uint(s.virtual_size)),
                    ("permissions", JsonValue::str_val(&s.permissions)),
                    ("entropy", JsonValue::Float(s.entropy)),
                    (
                        "flags",
                        JsonValue::Array(s.flags.iter().map(JsonValue::str_val).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

fn serialize_indicators(ind: &IndicatorSummary) -> JsonValue {
    JsonValue::obj(vec![
        (
            "totalStringsScanned",
            JsonValue::Uint(ind.total_strings_scanned),
        ),
        ("asciiCount", JsonValue::Uint(ind.ascii_count)),
        ("utf16leCount", JsonValue::Uint(ind.utf16le_count)),
        (
            "urls",
            JsonValue::Array(ind.urls.iter().map(JsonValue::str_val).collect()),
        ),
        (
            "ips",
            JsonValue::Array(ind.ips.iter().map(JsonValue::str_val).collect()),
        ),
        (
            "filePaths",
            JsonValue::Array(ind.file_paths.iter().map(JsonValue::str_val).collect()),
        ),
        (
            "registryKeys",
            JsonValue::Array(ind.registry_keys.iter().map(JsonValue::str_val).collect()),
        ),
        (
            "suspiciousCommands",
            JsonValue::Array(
                ind.suspicious_commands
                    .iter()
                    .map(JsonValue::str_val)
                    .collect(),
            ),
        ),
        (
            "sampleStrings",
            JsonValue::Array(ind.sample_strings.iter().map(JsonValue::str_val).collect()),
        ),
    ])
}

fn serialize_crypto(findings: &[crypto::CryptoFinding]) -> JsonValue {
    JsonValue::Array(
        findings
            .iter()
            .map(|c| {
                JsonValue::obj(vec![
                    ("algorithm", JsonValue::str_val(&c.algorithm)),
                    ("variant", JsonValue::str_val(&c.variant)),
                    ("offset", JsonValue::Uint(c.offset)),
                    ("offsetHex", JsonValue::str_val(format!("0x{:x}", c.offset))),
                    ("length", JsonValue::Uint(c.length as u64)),
                    ("confidence", JsonValue::str_val(&c.confidence)),
                ])
            })
            .collect(),
    )
}

fn build_audit_trail(
    max_input_bytes: u64,
    rule_checks: &[RuleCheck],
    progress: &ProgressReporter,
    report_sha256: &str,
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
            .map(|r| {
                JsonValue::obj(vec![
                    ("rule", JsonValue::str_val(&r.rule)),
                    ("passed", JsonValue::Bool(r.passed)),
                    ("detail", JsonValue::str_val(&r.detail)),
                ])
            })
            .collect(),
    );

    JsonValue::obj(vec![
        ("deterministic", JsonValue::Bool(true)),
        ("maxInputBytes", JsonValue::Uint(max_input_bytes)),
        ("totalElapsedMs", JsonValue::Uint(progress.elapsed_ms())),
        ("stages", stages),
        ("ruleChecks", checks),
        ("reportSha256", JsonValue::str_val(report_sha256)),
    ])
}

fn build_error_json(
    status: &str,
    message: &str,
    input_path: &str,
    rule_checks: &[RuleCheck],
    progress: &ProgressReporter,
) -> JsonValue {
    let audit = build_audit_trail(
        DEFAULT_MAX_INPUT_BYTES,
        rule_checks,
        progress,
        &sha256_hex(message.as_bytes()),
    );
    JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        (
            "tool",
            JsonValue::obj(vec![
                ("id", JsonValue::str_val(TOOL_ID)),
                ("version", JsonValue::str_val(TOOL_VERSION)),
                ("engine", JsonValue::str_val("rust-std-offline")),
            ]),
        ),
        ("status", JsonValue::str_val(status)),
        (
            "input",
            JsonValue::obj(vec![("path", JsonValue::str_val(input_path))]),
        ),
        (
            "error",
            JsonValue::obj(vec![("message", JsonValue::str_val(message))]),
        ),
        ("auditTrail", audit),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("revkit2_rs_test_{}_{}", nanos, name))
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_json_parse_and_v2_request_fields() {
        let raw = r#"{"input_file":"/workspace/sample.elf","output_dir":"/workspace/out","max_input_bytes":1048576,"enable_xor_scan":false,"hexdump_offset":64,"hexdump_len":128}"#;
        let req = parse_task_request_json(raw).expect("valid request");
        assert_eq!(req.input_file, "/workspace/sample.elf");
        assert_eq!(req.output_dir.as_deref(), Some("/workspace/out"));
        assert_eq!(req.max_input_bytes, 1048576);
        assert!(!req.enable_xor_scan);
        assert_eq!(req.hexdump_offset, Some(64));
        assert_eq!(req.hexdump_len, 128);
    }

    #[test]
    fn test_elf64_parsing_and_sections() {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[40..48].copy_from_slice(&256u64.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());
        buf[62..64].copy_from_slice(&2u16.to_le_bytes());

        // x86_64 prologue at offset 64 (VA 0x1000): endbr64; push rbp; mov rbp, rsp; xor eax, eax; ret
        buf[64..76].copy_from_slice(&[
            0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3, 0x90,
        ]);

        let shstr = b"\0.text\0.shstrtab\0";
        buf[128..128 + shstr.len()].copy_from_slice(shstr);

        let s1 = 320;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes());
        buf[s1 + 16..s1 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&64u64.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&32u64.to_le_bytes());

        let s2 = 384;
        buf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&128u64.to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

        let parsed = parse_binary(&buf);
        assert_eq!(parsed.format.kind, "ELF");
        let dis = preview_entry_disasm(&buf, &parsed.format, &parsed.sections, 8);
        assert_eq!(dis.instructions[0].mnemonic, "endbr64");
        assert_eq!(dis.instructions[1].mnemonic, "push");
        assert_eq!(dis.instructions[2].mnemonic, "mov");
        assert_eq!(dis.instructions[3].mnemonic, "xor");
        assert_eq!(dis.instructions[4].mnemonic, "ret");
    }

    #[test]
    fn test_pe64_parsing_and_fingerprint_and_overlay() {
        let mut buf = vec![0u8; 640];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0x70u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        buf[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        buf[0x98 + 16..0x98 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x98 + 70..0x98 + 72].copy_from_slice(&0x4160u16.to_le_bytes());

        let so = 0x108;
        buf[so..so + 5].copy_from_slice(b"UPX0\0");
        buf[so + 8..so + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[so + 12..so + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[so + 16..so + 20].copy_from_slice(&0x40u32.to_le_bytes());
        buf[so + 20..so + 24].copy_from_slice(&0x140u32.to_le_bytes());
        buf[so + 36..so + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());

        // Embed anti-debug API string & PNG overlay past section end (0x180)
        buf[0x150..0x161].copy_from_slice(b"IsDebuggerPresent");
        buf[0x180..0x188].copy_from_slice(b"\x89PNG\r\n\x1a\n");

        let parsed = parse_binary(&buf);
        let fp = fingerprint_binary(&buf, &parsed.format, &parsed.sections);
        assert!(fp.packers.contains(&"UPX".to_string()));
        assert!(fp.api_risks.iter().any(|h| h.api == "IsDebuggerPresent" && h.category == "anti_debug"));

        let carve = detect_overlay_and_artifacts(&buf, &parsed.format, &parsed.sections);
        assert!(carve.overlay.is_some());
        assert_eq!(carve.overlay.unwrap().magic_hint, "PNG image");
        assert!(carve.embedded_artifacts.iter().any(|a| a.kind == "PNG" && a.offset == 0x180));
    }

    #[test]
    fn test_pyc_parsing() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3531u16.to_le_bytes()); // Python 3.12
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(&0u32.to_le_bytes()); // timestamp-based
        buf.extend_from_slice(&0u64.to_le_bytes());
        // Marshal short ASCII 'z' len=11 "secret_func"
        buf.push(b'z');
        buf.push(11);
        buf.extend_from_slice(b"secret_func");

        let parsed = parse_binary(&buf);
        assert_eq!(parsed.format.kind, "PYC");
        assert!(parsed.format.subtype.contains("Python 3.12"));
        assert!(parsed.format.symbols.contains(&"secret_func".to_string()));
    }

    #[test]
    fn test_ctf_hunter_flags_b64_hex_rot13_xor() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"plain flag{hello_revkit2} ");
        // Base64 of "CTF{base64_secret}" -> "Q1RGe2Jhc2U2NF9zZWNyZXR9"
        blob.extend_from_slice(b"Q1RGe2Jhc2U2NF9zZWNyZXR9 ");
        // Hex of "CTF{hex_ok}" -> "4354467b6865785f6f6b7d"
        blob.extend_from_slice(b"4354467b6865785f6f6b7d ");
        // ROT13 of "flag{rot13_win}" -> "synt{ebg13_jva}"
        blob.extend_from_slice(b"synt{ebg13_jva} ");
        // Single-byte XOR (key 0x42) of "flag{xor_key_42}"
        blob.push(0);
        for &b in b"flag{xor_key_42}" {
            blob.push(b ^ 0x42);
        }
        blob.push(0);

        let h = hunt_patterns(&blob, true);
        assert!(h.secrets.iter().any(|s| s.value == "flag{hello_revkit2}"));
        assert!(h.decoded_hits.iter().any(|d| d.encoding == "base64" && d.decoded == "CTF{base64_secret}"));
        assert!(h.decoded_hits.iter().any(|d| d.encoding == "hex" && d.decoded == "CTF{hex_ok}"));
        assert!(h.decoded_hits.iter().any(|d| d.encoding == "rot13" && d.decoded == "flag{rot13_win}"));
        assert!(h.xor_hits.iter().any(|d| d.key == Some(0x42) && d.decoded == "flag{xor_key_42}"));
    }

    #[test]
    fn test_wasm_and_zip_and_crypto_and_determinism() {
        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\x00asm\x01\x00\x00\x00");
        let sec = [1u8, 3, b'a', b'd', b'd', 0, 0];
        wasm.push(7);
        wasm.push(sec.len() as u8);
        wasm.extend_from_slice(&sec);
        assert_eq!(parse_binary(&wasm).format.exports, vec!["add".to_string()]);

        let sample = unique_temp_path("sample_v2.bin");
        let out_dir = unique_temp_path("out_v2");
        fs::write(&sample, b"expand 32-byte k https://edge.local/test flag{det_ok}").unwrap();

        let req = TaskRequest {
            input_file: sample.to_string_lossy().into_owned(),
            output_dir: Some(out_dir.to_string_lossy().into_owned()),
            emit_progress: false,
            ..TaskRequest::default()
        };
        let r1 = run_analysis(&req).expect("run 1");
        let r2 = run_analysis(&req).expect("run 2");
        let h1 = r1.get("auditTrail").unwrap().get("reportSha256").unwrap().as_str().unwrap();
        let h2 = r2.get("auditTrail").unwrap().get("reportSha256").unwrap().as_str().unwrap();
        assert_eq!(h1, h2);
        assert!(out_dir.join("report.json").is_file());
        assert!(out_dir.join("audit.json").is_file());

        let _ = fs::remove_file(&sample);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn test_crypto_constants_and_hexdump() {
        let mut blob = vec![0x90u8; 32];
        blob.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
            0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        ]);
        let findings = scan_crypto_constants(&blob);
        assert!(findings.iter().any(|f| f.algorithm == "AES" && f.offset == 32));
        let dump = format_hexdump(&blob, 32, 16);
        assert_eq!(dump.lines.len(), 1);
        assert!(dump.lines[0].hex.starts_with("63 7c 77 7b"));
    }

    #[test]
    fn test_in_memory_analyze_bytes_for_gui() {
        let report = analyze_bytes(b"flag{gui_ok} https://example.org/a", "mem.bin", true, Some(0), 32);
        assert_eq!(report.get("status").unwrap().as_str(), Some("succeeded"));
        assert!(report
            .get("encodedFindings")
            .unwrap()
            .get("secrets")
            .unwrap()
            .to_compact_string()
            .contains("flag{gui_ok}"));
    }
}

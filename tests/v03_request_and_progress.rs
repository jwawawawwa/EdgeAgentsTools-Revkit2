use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use edgetools_revkit2_rs::engine::model::{
    CfgSummary, DisasmResult, RichImport, RichSection, RichString, RichSymbol, SyntaxHint, XrefHit,
};
use edgetools_revkit2_rs::engine::request::{
    parse_action_request_json, parse_address_ref, parse_member_hops, resolve_input_path,
    resolve_output_dir, resolve_output_dir_checked, ActionKind, AddressRef, QueryKind,
    DEFAULT_DISASM_INSNS, DEFAULT_TRIAGE_INLINE_INSNS, MAX_DISASM_INSNS,
    MAX_MEMBER_DECOMPRESS_BYTES, MAX_MEMBER_HOPS, MAX_STDOUT_BYTES, MAX_TOTAL_DECOMPRESS_BYTES,
    MAX_XREF_SCAN_INSNS,
};
use edgetools_revkit2_rs::engine::{build_rejected_envelope, is_valid_flat_filename};
use edgetools_revkit2_rs::json::parse_json;
use edgetools_revkit2_rs::progress::{format_progress_line, ProgressReporter};
use edgetools_revkit2_rs::DEFAULT_MAX_INPUT_BYTES;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("revkit2_v03_t1_{}_{}", label, nanos))
}

#[test]
fn test_progress_line_uses_percent_and_message() {
    let line = format_progress_line("format_parse", 42, 123, "Loaded PE64 \"sample\"");
    assert!(line.ends_with('\n'));

    let parsed = parse_json(line.trim_end()).expect("valid NDJSON line");
    assert_eq!(parsed.get("type").and_then(|v| v.as_str()), Some("progress"));
    assert_eq!(
        parsed.get("stage").and_then(|v| v.as_str()),
        Some("format_parse")
    );
    assert_eq!(parsed.get("percent").and_then(|v| v.as_u64()), Some(42));
    assert_eq!(parsed.get("elapsedMs").and_then(|v| v.as_u64()), Some(123));
    assert_eq!(
        parsed.get("message").and_then(|v| v.as_str()),
        Some("Loaded PE64 \"sample\"")
    );
    assert!(parsed.get("pct").is_none());
    assert!(parsed.get("detail").is_none());

    let clamped = format_progress_line("done", 150, 999, "Finished");
    let clamped_json = parse_json(clamped.trim_end()).expect("clamped NDJSON");
    assert_eq!(
        clamped_json.get("percent").and_then(|v| v.as_u64()),
        Some(100)
    );

    let mut reporter = ProgressReporter::new(false);
    reporter.emit("init", 0, "Starting");
    assert_eq!(reporter.stages.len(), 1);
    assert_eq!(reporter.stages[0].stage, "init");
}

#[test]
fn test_parse_address_ref_variants() {
    assert_eq!(parse_address_ref("va:0x4014f0"), AddressRef::Va(0x4014f0));
    assert_eq!(parse_address_ref("VA:0X401000"), AddressRef::Va(0x401000));
    assert_eq!(parse_address_ref("va:4199664"), AddressRef::Va(4199664));
    assert_eq!(parse_address_ref("rva:0x14f0"), AddressRef::Rva(0x14f0));
    assert_eq!(parse_address_ref("RVA:5360"), AddressRef::Rva(5360));
    assert_eq!(
        parse_address_ref("off:0x600"),
        AddressRef::FileOffset(0x600)
    );
    assert_eq!(parse_address_ref("OFF:1024"), AddressRef::FileOffset(1024));
    assert_eq!(parse_address_ref("0x4014f0"), AddressRef::Va(0x4014f0));
    assert_eq!(parse_address_ref("0Xdeadbeef"), AddressRef::Va(0xdeadbeef));
    assert_eq!(
        parse_address_ref("  main  "),
        AddressRef::Symbol("main".to_string())
    );
    assert_eq!(
        parse_address_ref("Main.checkFlag"),
        AddressRef::Symbol("Main.checkFlag".to_string())
    );
    assert_eq!(
        parse_address_ref("1234"),
        AddressRef::Symbol("1234".to_string())
    );
    assert_eq!(
        parse_address_ref("va:not_hex"),
        AddressRef::Symbol("va:not_hex".to_string())
    );
}

#[test]
fn test_resolve_input_path_auto_single_and_multi_error() {
    let dir = unique_temp_dir("inputs");
    fs::create_dir_all(&dir).expect("create temp input dir");
    let dir_str = dir.to_string_lossy().into_owned();

    // 0 files -> Err
    let err_zero = resolve_input_path(None, Some(&dir_str)).expect_err("0 files should error");
    assert!(!err_zero.is_empty());

    // Subdirectory alone does not count as a regular file
    fs::create_dir_all(dir.join("nested_dir")).expect("create subdir");
    assert!(resolve_input_path(None, Some(&dir_str)).is_err());

    // 1 regular file -> auto-selected (both None and empty string)
    let only_file = dir.join("zeta_only.bin");
    fs::write(&only_file, b"MZ").expect("write single file");
    let resolved_one = resolve_input_path(None, Some(&dir_str)).expect("single file should succeed");
    assert_eq!(resolved_one, only_file);
    let resolved_empty =
        resolve_input_path(Some("   "), Some(&dir_str)).expect("empty input_file auto-selects");
    assert_eq!(resolved_empty, only_file);

    // Relative input_file resolves strictly inside EDGETOOLS_INPUT_DIR when sandboxed
    let rel_hit =
        resolve_input_path(Some("zeta_only.bin"), Some(&dir_str)).expect("relative hit");
    assert_eq!(rel_hit, only_file);
    let rel_miss_sandboxed =
        resolve_input_path(Some("local_rel.bin"), Some(&dir_str)).expect("confined relative");
    assert_eq!(rel_miss_sandboxed, dir.join("local_rel.bin"));

    // Unsandboxed local CLI mode still allows relative fallback & absolute paths
    let rel_local = resolve_input_path(Some("local_rel.bin"), None).expect("local fallback");
    assert_eq!(rel_local, PathBuf::from("local_rel.bin"));
    assert_eq!(
        resolve_input_path(Some("/workspace/sample.elf"), None).expect("local unix abs"),
        PathBuf::from("/workspace/sample.elf")
    );

    // Absolute input_file inside EDGETOOLS_INPUT_DIR succeeds; outside escapes are rejected
    let abs_path = dir.join("abs_target.bin");
    let abs_str = abs_path.to_string_lossy().into_owned();
    assert_eq!(
        resolve_input_path(Some(&abs_str), Some(&dir_str)).expect("abs path inside input_dir"),
        abs_path
    );
    assert!(
        resolve_input_path(Some("/workspace/sample.elf"), Some(&dir_str)).is_err(),
        "absolute path escaping EDGETOOLS_INPUT_DIR must be rejected"
    );
    assert!(
        resolve_input_path(Some("../escape.bin"), Some(&dir_str)).is_err(),
        "'..' traversal in EDGETOOLS_INPUT_DIR must be rejected"
    );
    assert!(
        resolve_input_path(Some("bad\0name.bin"), Some(&dir_str)).is_err(),
        "NUL byte in input_file must be rejected"
    );

    // 2 regular files -> error listing filenames sorted deterministically
    let second_file = dir.join("alpha_second.bin");
    fs::write(&second_file, b"\x7fELF").expect("write second file");
    let err_multi =
        resolve_input_path(None, Some(&dir_str)).expect_err("multiple files should error");
    let alpha_idx = err_multi
        .find("alpha_second.bin")
        .expect("error lists alpha_second.bin");
    let zeta_idx = err_multi
        .find("zeta_only.bin")
        .expect("error lists zeta_only.bin");
    assert!(
        alpha_idx < zeta_idx,
        "filenames should be sorted deterministically: {}",
        err_multi
    );

    // resolve_output_dir & resolve_output_dir_checked behavior
    assert_eq!(
        resolve_output_dir(Some("  /custom/out  "), None),
        Some(PathBuf::from("/custom/out"))
    );
    assert!(
        resolve_output_dir_checked(Some("/custom/out"), Some(&dir_str)).is_err(),
        "output_dir escaping EDGETOOLS_OUTPUT_DIR must be rejected"
    );
    assert!(
        resolve_output_dir_checked(Some("../escape_out"), Some(&dir_str)).is_err(),
        "output_dir traversal must be rejected"
    );
    assert_eq!(
        resolve_output_dir_checked(Some("sub_out"), Some(&dir_str)).expect("inside output_dir"),
        Some(dir.join("sub_out"))
    );
    assert_eq!(resolve_output_dir(Some("/custom/out"), Some(&dir_str)), None);
    assert_eq!(resolve_output_dir(None, Some(&dir_str)), Some(dir.clone()));
    let missing_out = dir.join("does_not_exist_out");
    assert_eq!(
        resolve_output_dir(None, Some(missing_out.to_string_lossy().as_ref())),
        None
    );
    assert_eq!(resolve_output_dir(None, None), None);

    // Flat filename validation matches ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ without '..'
    assert!(is_valid_flat_filename("triage_full.json"));
    assert!(is_valid_flat_filename("audit.json"));
    assert!(is_valid_flat_filename("a"));
    assert!(!is_valid_flat_filename(""));
    assert!(!is_valid_flat_filename(".hidden"));
    assert!(!is_valid_flat_filename("sub/file.json"));
    assert!(!is_valid_flat_filename("a..b.json"));
    assert!(!is_valid_flat_filename("bad name.json"));
    assert!(!is_valid_flat_filename(&"a".repeat(129)));

    // Structured rejected envelope matches EdgeAgentsTools spec
    let rej = build_rejected_envelope(Some("triage"), "INVALID_INPUT", "bad file");
    assert_eq!(rej.get("tool").and_then(|v| v.as_str()), Some("edgetools-revkit2-rs"));
    assert_eq!(
        rej.get("version").and_then(|v| v.as_str()),
        Some(edgetools_revkit2_rs::TOOL_VERSION)
    );
    assert_eq!(rej.get("action").and_then(|v| v.as_str()), Some("triage"));
    assert_eq!(rej.get("status").and_then(|v| v.as_str()), Some("rejected"));
    assert_eq!(
        rej.get("error").and_then(|e| e.get("code")).and_then(|v| v.as_str()),
        Some("INVALID_INPUT")
    );
    let rej_len = rej.to_compact_string().len() as u64;
    assert_eq!(
        rej.get("budget").and_then(|b| b.get("bytes")).and_then(|v| v.as_u64()),
        Some(rej_len)
    );
    assert_eq!(
        rej.get("budget").and_then(|b| b.get("limit")).and_then(|v| v.as_u64()),
        Some(MAX_STDOUT_BYTES as u64)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_parse_member_hops_limits_and_traversal() {
    assert_eq!(
        parse_member_hops("pyi:main").expect("pyi:main"),
        vec!["pyi:main".to_string()]
    );
    assert_eq!(
        parse_member_hops("slice:arm64").expect("slice:arm64"),
        vec!["slice:arm64".to_string()]
    );
    assert_eq!(
        parse_member_hops(r"lib\arm64-v8a\libfoo.so").expect("normalized slashes"),
        vec!["lib/arm64-v8a/libfoo.so".to_string()]
    );
    assert_eq!(
        parse_member_hops("outer.zip::pyi:PYZ-00.pyz::pyz:secret.mod").expect("3-hop chain"),
        vec![
            "outer.zip".to_string(),
            "pyi:PYZ-00.pyz".to_string(),
            "pyz:secret.mod".to_string()
        ]
    );

    // Rejections
    assert!(parse_member_hops("a.zip::b.zip::c.zip::d.bin").is_err());
    assert!(parse_member_hops("../evil").is_err());
    assert!(parse_member_hops("sub/../../evil").is_err());
    assert!(parse_member_hops("/etc/passwd").is_err());
    assert!(parse_member_hops(r"\etc\passwd").is_err());
    assert!(parse_member_hops("pyi:../evil").is_err());
    assert!(parse_member_hops("pyi:/etc/passwd").is_err());
    assert!(parse_member_hops("pyz:a/../b").is_err());
    assert!(parse_member_hops(r"C:\Windows\System32\cmd.exe").is_err());
    assert!(parse_member_hops("pyi:C:evil").is_err());
    assert!(parse_member_hops("").is_err());
    assert!(parse_member_hops("a.zip::").is_err());
    assert!(parse_member_hops("a\0b").is_err());
    assert!(parse_member_hops("pyi:").is_err());
}

#[test]
fn test_parse_action_request_defaults_and_legacy_fields() {
    // Check required constants
    assert_eq!(MAX_MEMBER_DECOMPRESS_BYTES, 32 * 1024 * 1024);
    assert_eq!(MAX_TOTAL_DECOMPRESS_BYTES, 48 * 1024 * 1024);
    assert_eq!(MAX_MEMBER_HOPS, 3);
    assert_eq!(MAX_STDOUT_BYTES, 16 * 1024);
    assert_eq!(DEFAULT_DISASM_INSNS, 80);
    assert_eq!(MAX_DISASM_INSNS, 300);
    assert_eq!(DEFAULT_TRIAGE_INLINE_INSNS, 60);
    assert_eq!(MAX_XREF_SCAN_INSNS, 250_000);

    // Empty object -> v0.3.0 defaults
    let def = parse_action_request_json("{}").expect("empty object valid");
    assert_eq!(def.action, ActionKind::Triage);
    assert_eq!(def.kind, None);
    assert_eq!(def.input_file, None);
    assert_eq!(def.member, None);
    assert_eq!(def.output_dir, None);
    assert_eq!(def.target, None);
    assert_eq!(def.detail_level, "compact");
    assert!(def.include_main_disasm);
    assert_eq!(def.filter, "user");
    assert_eq!(def.query, None);
    assert_eq!(def.section, None);
    assert!(def.tags.is_empty());
    assert_eq!(def.category, None);
    assert_eq!(def.library, None);
    assert!(!def.include_crt);
    assert!(!def.include_code_sections);
    assert!(def.annotate_xrefs);
    assert_eq!(def.enable_xor_scan, None);
    assert_eq!(def.min_len, 4);
    assert_eq!(def.min_array_bytes, 16);
    assert_eq!(def.limit, 50);
    assert_eq!(def.offset, 0);
    assert_eq!(def.max_insns, 80);
    assert_eq!(def.length, 128);
    assert_eq!(def.transform, None);
    assert_eq!(def.max_input_bytes, DEFAULT_MAX_INPUT_BYTES);
    assert!(def.emit_progress);
    assert!(!def.pretty);

    // Legacy fields preserved with Triage default when action omitted
    let legacy = parse_action_request_json(
        r#"{"input_file":"/workspace/sample.exe","hexdump_offset":64,"hexdump_len":256,"enable_xor_scan":true}"#,
    )
    .expect("legacy request valid");
    assert_eq!(legacy.action, ActionKind::Triage);
    assert_eq!(legacy.input_file.as_deref(), Some("/workspace/sample.exe"));
    assert_eq!(legacy.target.as_deref(), Some("off:0x40"));
    assert_eq!(legacy.length, 256);
    assert_eq!(legacy.enable_xor_scan, Some(true));

    // Query with omitted kind -> defaults to Strings
    let q_def = parse_action_request_json(r#"{"action":"query"}"#).expect("query default");
    assert_eq!(q_def.action, ActionKind::Query);
    assert_eq!(q_def.kind, Some(QueryKind::Strings));

    // Clamping & full fields
    let clamped_hi = parse_action_request_json(
        r#"{"action":"disasm","target":"main","max_insns":999,"limit":999,"length":99999,"include_main_disasm":false}"#,
    )
    .expect("clamped high");
    assert_eq!(clamped_hi.action, ActionKind::Disasm);
    assert_eq!(clamped_hi.target.as_deref(), Some("main"));
    assert_eq!(clamped_hi.max_insns, 300);
    assert_eq!(clamped_hi.limit, 200);
    assert_eq!(clamped_hi.length, 4096);
    assert!(!clamped_hi.include_main_disasm);

    let clamped_lo = parse_action_request_json(
        r#"{"action":"bytes","max_insns":0,"limit":0,"length":1,"transform":"xor:0x42"}"#,
    )
    .expect("clamped low");
    assert_eq!(clamped_lo.action, ActionKind::Bytes);
    assert_eq!(clamped_lo.max_insns, 1);
    assert_eq!(clamped_lo.limit, 1);
    assert_eq!(clamped_lo.length, 16);
    assert_eq!(clamped_lo.transform.as_deref(), Some("xor:0x42"));

    let q_crypto = parse_action_request_json(
        r#"{"action":"query","kind":"crypto","tags":["aes","xor"],"include_crt":true,"pretty":true,"emit_progress":false}"#,
    )
    .expect("query crypto");
    assert_eq!(q_crypto.action, ActionKind::Query);
    assert_eq!(q_crypto.kind, Some(QueryKind::Crypto));
    assert_eq!(q_crypto.tags, vec!["aes".to_string(), "xor".to_string()]);
    assert!(q_crypto.include_crt);
    assert!(q_crypto.pretty);
    assert!(!q_crypto.emit_progress);

    // Unknown action/kind & out-of-range max_input_bytes rejections
    assert!(parse_action_request_json(r#"{"action":"decompile"}"#).is_err());
    assert!(parse_action_request_json(r#"{"action":"query","kind":"decompile"}"#).is_err());
    assert!(parse_action_request_json(r#"{"max_input_bytes":0}"#).is_err());
    assert!(parse_action_request_json(r#"{"max_input_bytes":67108865}"#).is_err());

    // Compile-check all model structs
    let _sec = RichSection {
        name: ".text".into(),
        va: 0x401000,
        rva: 0x1000,
        offset: 0x400,
        size: 0x200,
        virtual_size: 0x200,
        permissions: "r-x".into(),
        entropy: 6.1,
        is_code: true,
        is_debug: false,
    };
    let _sym = RichSymbol {
        name: "main".into(),
        va: 0x4014f0,
        rva: 0x14f0,
        offset: Some(0x8f0),
        size: 64,
        kind: "func".into(),
        section: Some(".text".into()),
        is_user: true,
    };
    let _imp = RichImport {
        library: "msvcrt.dll".into(),
        symbol: "scanf".into(),
        category: "io".into(),
        likely_crt: false,
        iat_va: Some(0x404000),
    };
    let _str = RichString {
        value: "%d%d".into(),
        offset: 0x1000,
        va: Some(0x402000),
        section: ".rdata".into(),
        tag: "format".into(),
        xrefs: vec!["0x401510".into()],
    };
    let _xref = XrefHit {
        from_va: 0x401510,
        from_func: Some("main".into()),
        kind: "lea".into(),
        insn: "lea rcx, [0x402000]".into(),
        context: vec!["0x40150c: sub rsp, 0x20".into()],
    };
    let _disasm = DisasmResult {
        arch: "x86_64".into(),
        start_va: Some(0x4014f0),
        symbol: Some("main".into()),
        lines: vec!["0x4014f0: push rbp".into()],
        cfg: CfgSummary {
            blocks: 1,
            callees: vec!["scanf".into()],
            refs_strings: vec!["%d%d".into()],
            has_loop: false,
        },
        truncated: false,
        note: None,
    };
    let _hint = SyntaxHint {
        action: "triage".into(),
        member: Some("pyi:main".into()),
        target: None,
        kind: None,
    };
}

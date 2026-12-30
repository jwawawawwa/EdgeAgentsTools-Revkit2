use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use edgetools_revkit2_rs::json::{parse_json, JsonValue};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_edgetools-revkit2-rs");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "revkit_v03_e2e_{}_{}_{}",
            std::process::id(),
            nanos,
            label
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn push_u16_le(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn json_contains_key(val: &JsonValue, target_key: &str) -> bool {
    match val {
        JsonValue::Object(entries) => entries
            .iter()
            .any(|(k, v)| k == target_key || json_contains_key(v, target_key)),
        JsonValue::Array(items) => items.iter().any(|it| json_contains_key(it, target_key)),
        _ => false,
    }
}

fn build_synthetic_mingw_pe64() -> Vec<u8> {
    let mut pe = vec![0u8; 0xc00];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let nt = 0x80usize;
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes());
    pe[coff + 8..coff + 12].copy_from_slice(&0xc00u32.to_le_bytes());
    pe[coff + 12..coff + 16].copy_from_slice(&2u32.to_le_bytes());
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    pe[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let dd = opt + 112;
    pe[dd + 8..dd + 12].copy_from_slice(&0x3020u32.to_le_bytes());
    pe[dd + 12..dd + 16].copy_from_slice(&60u32.to_le_bytes());

    let sec0 = opt + 240;
    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsize: u32,
                     rva: u32,
                     rsize: u32,
                     roff: u32,
                     chars: u32| {
        let s = sec0 + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&roff.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(&mut pe, 0, b".text\0\0\0", 0x100, 0x1000, 0x200, 0x400, 0x6000_0020);
    write_sec(&mut pe, 1, b".rdata\0\0", 0x100, 0x2000, 0x200, 0x600, 0x4000_0040);
    write_sec(&mut pe, 2, b".idata\0\0", 0x100, 0x3000, 0x200, 0x800, 0xc000_0040);
    write_sec(&mut pe, 3, b"/4\0\0\0\0\0\0", 0x40, 0x4000, 0x200, 0xa00, 0x4200_0040);

    let crt_stub: [u8; 14] = [
        0x48, 0x83, 0xec, 0x28, 0xe8, 0x17, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    pe[0x400..0x400 + crt_stub.len()].copy_from_slice(&crt_stub);

    let main_code: [u8; 29] = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x0d, 0xd1, 0x0f, 0x00, 0x00,
        0xff, 0x15, 0xcb, 0x1f, 0x00, 0x00, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3,
    ];
    pe[0x420..0x420 + main_code.len()].copy_from_slice(&main_code);

    pe[0x600..0x60e].copy_from_slice(b"Enter key: %s\0");
    let user_src = b"C:\\Users\\alice\\ctf\\easy_check.cpp\0";
    pe[0x620..0x620 + user_src.len()].copy_from_slice(user_src);
    let comp_src = b"C:/msys64/mingw64/include/c++/13.2.0/iostream\0";
    pe[0x660..0x660 + comp_src.len()].copy_from_slice(comp_src);

    pe[0x800..0x808].copy_from_slice(&0x30b0u64.to_le_bytes());
    pe[0x810..0x818].copy_from_slice(&0x30c0u64.to_le_bytes());
    pe[0x820..0x824].copy_from_slice(&0x3060u32.to_le_bytes());
    pe[0x82c..0x830].copy_from_slice(&0x3090u32.to_le_bytes());
    pe[0x830..0x834].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[0x834..0x838].copy_from_slice(&0x3070u32.to_le_bytes());
    pe[0x840..0x844].copy_from_slice(&0x309cu32.to_le_bytes());
    pe[0x844..0x848].copy_from_slice(&0x3010u32.to_le_bytes());
    pe[0x860..0x868].copy_from_slice(&0x30b0u64.to_le_bytes());
    pe[0x870..0x878].copy_from_slice(&0x30c0u64.to_le_bytes());
    pe[0x890..0x89b].copy_from_slice(b"msvcrt.dll\0");
    pe[0x89c..0x8a9].copy_from_slice(b"KERNEL32.dll\0");
    pe[0x8b2..0x8b7].copy_from_slice(b"puts\0");
    pe[0x8c2..0x8d1].copy_from_slice(b"VirtualProtect\0");

    pe[0xa00..0xa08].copy_from_slice(b"DWARFv04");

    pe.extend_from_slice(b"main\0\0\0\0");
    push_u32_le(&mut pe, 0x20);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2);
    pe.push(0);

    push_u32_le(&mut pe, 0);
    push_u32_le(&mut pe, 16);
    push_u32_le(&mut pe, 0x00);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2);
    pe.push(0);

    let strtab_len = 4u32 + 12u32 + 19u32;
    push_u32_le(&mut pe, strtab_len);
    pe.extend_from_slice(b".debug_info\0");
    pe.extend_from_slice(b"__mingw_CRTStartup\0");
    pe
}

fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN_PATH);
    cmd.args(args)
        .env_remove("EDGETOOLS_INPUT_DIR")
        .env_remove("EDGETOOLS_OUTPUT_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn edgetools-revkit2-rs CLI");
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("open stdin");
        stdin.write_all(bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait CLI output")
}

#[test]
fn test_cli_stdin_env_input_and_output_dirs() {
    let dir = TempDirGuard::new("env_dirs");
    let in_dir = dir.0.join("inputs");
    let out_dir = dir.0.join("outputs");
    fs::create_dir_all(&in_dir).expect("create input dir");
    fs::create_dir_all(&out_dir).expect("create output dir");

    let sample_path = in_dir.join("sample.exe");
    fs::write(&sample_path, build_synthetic_mingw_pe64()).expect("write synthetic PE");

    let in_str = in_dir.to_string_lossy().into_owned();
    let out_str = out_dir.to_string_lossy().into_owned();
    let out = run_cli(
        &[],
        Some(b"{}"),
        &[
            ("EDGETOOLS_INPUT_DIR", &in_str),
            ("EDGETOOLS_OUTPUT_DIR", &out_str),
        ],
    );

    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0; stdout={}, stderr={}",
        stdout,
        stderr
    );

    let trimmed = stdout.trim();
    assert!(!trimmed.is_empty(), "stdout must not be empty");
    assert!(
        !trimmed.contains('\n'),
        "default stdout must be compact single-line JSON:\n{}",
        trimmed
    );

    let root = parse_json(trimmed).expect("valid stdout JSON");
    assert_eq!(
        root.get("schemaVersion").and_then(|v| v.as_str()),
        Some("3.0.0")
    );
    assert_eq!(
        root.get("status").and_then(|v| v.as_str()),
        Some("succeeded")
    );
    assert_eq!(root.get("action").and_then(|v| v.as_str()), Some("triage"));

    let progress_lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert!(
        !progress_lines.is_empty(),
        "expected NDJSON progress lines on stderr"
    );
    for line in &progress_lines {
        let p = parse_json(line).expect("valid progress NDJSON line");
        assert_eq!(p.get("type").and_then(|v| v.as_str()), Some("progress"));
        assert!(p.get("percent").and_then(|v| v.as_u64()).is_some());
        assert!(p.get("message").and_then(|v| v.as_str()).is_some());
        assert!(
            p.get("detail").is_none(),
            "progress NDJSON must use 'message', NOT 'detail': {}",
            line
        );
        assert!(p.get("pct").is_none());
    }

    assert!(
        out_dir.join("triage_full.json").is_file(),
        "triage_full.json must exist in EDGETOOLS_OUTPUT_DIR"
    );
    assert!(
        out_dir.join("audit.json").is_file(),
        "audit.json must exist in EDGETOOLS_OUTPUT_DIR"
    );
}

#[test]
fn test_cli_determinism_identical_sha256() {
    let dir = TempDirGuard::new("determinism");
    let sample_path = dir.0.join("det_sample.exe");
    fs::write(&sample_path, build_synthetic_mingw_pe64()).expect("write fixture");
    let sample_str = sample_path.to_string_lossy().into_owned();

    let out1 = run_cli(&["--input", &sample_str], None, &[]);
    let out2 = run_cli(&["--input", &sample_str], None, &[]);

    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(
        out1.stdout, out2.stdout,
        "repeated CLI invocations must emit byte-for-byte identical stdout"
    );

    let stdout_str = String::from_utf8(out1.stdout).expect("utf8");
    let parsed = parse_json(stdout_str.trim()).expect("valid json");
    let sha = parsed
        .get("target")
        .and_then(|t| t.get("sha256"))
        .and_then(|v| v.as_str())
        .expect("target.sha256");
    assert_eq!(sha.len(), 64);
}

#[test]
fn test_cli_error_exit_codes_and_legacy_hexdump() {
    let dir = TempDirGuard::new("errors_and_legacy");
    let sample_path = dir.0.join("sample.exe");
    fs::write(&sample_path, build_synthetic_mingw_pe64()).expect("write fixture");
    let sample_str = sample_path.to_string_lossy().into_owned();

    // 1. Invalid JSON stdin -> exit 3 with schemaVersion 3.0.0 status=rejected
    let bad_json = run_cli(&[], Some(b"{not valid json"), &[]);
    assert_eq!(bad_json.status.code(), Some(3));
    let bad_stdout = String::from_utf8(bad_json.stdout).expect("utf8");
    assert!(!bad_stdout.trim().contains('\n'));
    let err_obj = parse_json(bad_stdout.trim()).expect("valid rejected JSON");
    assert_eq!(
        err_obj.get("schemaVersion").and_then(|v| v.as_str()),
        Some("3.0.0")
    );
    assert_eq!(
        err_obj.get("tool").and_then(|v| v.as_str()),
        Some("edgetools-revkit2-rs")
    );
    assert_eq!(
        err_obj.get("version").and_then(|v| v.as_str()),
        Some(edgetools_revkit2_rs::TOOL_VERSION)
    );
    assert_eq!(
        err_obj.get("status").and_then(|v| v.as_str()),
        Some("rejected")
    );
    assert_eq!(
        err_obj
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str()),
        Some("INVALID_REQUEST")
    );
    assert!(
        err_obj
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .is_some()
    );
    assert_eq!(
        err_obj
            .get("budget")
            .and_then(|b| b.get("limit"))
            .and_then(|v| v.as_u64()),
        Some(16_384)
    );

    // 1b. Sandbox escape attempt when EDGETOOLS_INPUT_DIR is set -> exit 3 INVALID_INPUT
    let sandbox_in = TempDirGuard::new("sandbox_in");
    let sandbox_in_str = sandbox_in.0.to_string_lossy().into_owned();
    let escaped = run_cli(
        &[],
        Some(br#"{"action":"triage","input_file":"../outside.exe"}"#),
        &[("EDGETOOLS_INPUT_DIR", &sandbox_in_str)],
    );
    assert_eq!(escaped.status.code(), Some(3));
    let esc_json =
        parse_json(String::from_utf8_lossy(&escaped.stdout).trim()).expect("valid escape JSON");
    assert_eq!(
        esc_json.get("tool").and_then(|v| v.as_str()),
        Some("edgetools-revkit2-rs")
    );
    assert_eq!(
        esc_json.get("action").and_then(|v| v.as_str()),
        Some("triage")
    );
    assert_eq!(
        esc_json.get("status").and_then(|v| v.as_str()),
        Some("rejected")
    );
    assert_eq!(
        esc_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str()),
        Some("INVALID_INPUT")
    );

    // 2. Empty stdin without EDGETOOLS_INPUT_DIR -> exit 2
    let empty_stdin = run_cli(&[], Some(b"   \n"), &[]);
    assert_eq!(empty_stdin.status.code(), Some(2));

    // 2b. Empty stdin WITH EDGETOOLS_INPUT_DIR -> auto-selects single file and succeeds (exit 0)
    let auto_dir = TempDirGuard::new("empty_stdin_env");
    fs::write(auto_dir.0.join("auto.exe"), build_synthetic_mingw_pe64()).expect("write auto.exe");
    let auto_dir_str = auto_dir.0.to_string_lossy().into_owned();
    let empty_with_env = run_cli(&[], Some(b"  "), &[("EDGETOOLS_INPUT_DIR", &auto_dir_str)]);
    assert_eq!(empty_with_env.status.code(), Some(0));
    let auto_json =
        parse_json(String::from_utf8_lossy(&empty_with_env.stdout).trim()).expect("auto json");
    assert_eq!(
        auto_json.get("status").and_then(|v| v.as_str()),
        Some("succeeded")
    );

    // 3. Unknown CLI flag -> exit 2
    let unknown_flag = run_cli(&["--definitely-unknown-flag"], None, &[]);
    assert_eq!(unknown_flag.status.code(), Some(2));

    // 4. Legacy hexdump flags -> action=bytes, exit 0
    let hex_out = run_cli(
        &[
            "--input",
            &sample_str,
            "--hexdump-offset",
            "0",
            "--hexdump-len",
            "32",
        ],
        None,
        &[],
    );
    let hex_stdout = String::from_utf8(hex_out.stdout).expect("utf8");
    assert_eq!(
        hex_out.status.code(),
        Some(0),
        "legacy hexdump failed: stderr={}",
        String::from_utf8_lossy(&hex_out.stderr)
    );
    assert!(!hex_stdout.trim().contains('\n'));
    let hex_json = parse_json(hex_stdout.trim()).expect("valid bytes JSON");
    assert_eq!(
        hex_json.get("schemaVersion").and_then(|v| v.as_str()),
        Some("3.0.0")
    );
    assert_eq!(
        hex_json.get("action").and_then(|v| v.as_str()),
        Some("bytes")
    );
    assert_eq!(
        hex_json.get("status").and_then(|v| v.as_str()),
        Some("succeeded")
    );
    assert_eq!(hex_json.get("off").and_then(|v| v.as_str()), Some("0x0"));
    assert_eq!(hex_json.get("length").and_then(|v| v.as_u64()), Some(32));

    // 5. --pretty & --no-progress flags
    let pretty_out = run_cli(
        &[
            "--action",
            "query",
            "--kind",
            "strings",
            "--limit",
            "5",
            "--no-progress",
            "--pretty",
            "--input",
            &sample_str,
        ],
        None,
        &[],
    );
    assert_eq!(pretty_out.status.code(), Some(0));
    let pretty_stdout = String::from_utf8(pretty_out.stdout).expect("utf8");
    assert!(
        pretty_stdout.trim().contains('\n'),
        "--pretty must emit multi-line JSON"
    );
    assert!(
        String::from_utf8_lossy(&pretty_out.stderr)
            .trim()
            .is_empty(),
        "--no-progress must suppress stderr progress lines"
    );
    let q_json = parse_json(&pretty_stdout).expect("valid query JSON");
    assert_eq!(q_json.get("action").and_then(|v| v.as_str()), Some("query"));
    assert_eq!(q_json.get("kind").and_then(|v| v.as_str()), Some("strings"));
}

#[test]
fn test_easyre_golden_if_present() {
    let Ok(easyre_env) = std::env::var("REVKIT_EASYRE_PATH") else {
        eprintln!("skipping easyre golden test: REVKIT_EASYRE_PATH not set");
        return;
    };
    let easyre = Path::new(&easyre_env);
    if !easyre.is_file() {
        eprintln!("skipping easyre golden test: {} not found", easyre.display());
        return;
    }
    let easyre_str = easyre.to_string_lossy().into_owned();

    // 1. One-shot triage
    let out = run_cli(&["--action", "triage", "--input", &easyre_str], None, &[]);
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
    assert_eq!(
        out.status.code(),
        Some(0),
        "easyre triage failed: stdout={}, stderr={}",
        stdout,
        stderr
    );

    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains('\n'),
        "triage stdout must be compact single-line JSON"
    );
    assert!(
        trimmed.len() < 6_000,
        "easyre triage stdout must be < 6,000 bytes (got {} bytes)",
        trimmed.len()
    );
    assert!(
        !trimmed.contains("\"advice\""),
        "stdout must NOT contain 'advice' key"
    );

    let root = parse_json(trimmed).expect("valid easyre triage JSON");
    assert!(!json_contains_key(&root, "advice"));
    assert_eq!(
        root.get("schemaVersion").and_then(|v| v.as_str()),
        Some("3.0.0")
    );
    assert_eq!(root.get("action").and_then(|v| v.as_str()), Some("triage"));
    assert_eq!(
        root.get("status").and_then(|v| v.as_str()),
        Some("succeeded")
    );

    let main_cand = root
        .get("target")
        .and_then(|t| t.get("mainCandidate"))
        .expect("target.mainCandidate");
    assert_eq!(
        main_cand.get("va").and_then(|v| v.as_str()),
        Some("0x4014f0")
    );
    assert_eq!(
        main_cand.get("symbol").and_then(|v| v.as_str()),
        Some("main")
    );

    let sections = match root.get("sections") {
        Some(JsonValue::Array(arr)) => arr,
        other => panic!("expected sections array, got {:?}", other),
    };
    let mut saw_collapsed_debug = false;
    for sec in sections {
        let name = sec.get("name").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            !name.starts_with('/'),
            "raw COFF long section name '{}' must be resolved/collapsed",
            name
        );
        if name.starts_with(".debug_*") {
            saw_collapsed_debug = true;
        }
    }
    assert!(saw_collapsed_debug, "expected collapsed .debug_* entry");

    assert_eq!(
        root.get("highlights").and_then(|h| h.get("overlay")),
        Some(&JsonValue::Null),
        "COFF symtab must NOT be reported as overlay"
    );
    assert_eq!(
        root.get("risk")
            .and_then(|r| r.get("level"))
            .and_then(|v| v.as_str()),
        Some("low"),
        "easyre.exe must be low risk: {:?}",
        root.get("risk")
    );

    let lines = match root.get("mainDisasm").and_then(|m| m.get("lines")) {
        Some(JsonValue::Array(arr)) => arr,
        other => panic!("expected mainDisasm.lines array, got {:?}", other),
    };
    assert!(!lines.is_empty() && lines.len() <= 60);
    let mut joined = String::new();
    for item in lines {
        let line = item.as_str().expect("disasm line string");
        let after_addr = line
            .split_once(": ")
            .map(|(_, rhs)| rhs.trim_start())
            .unwrap_or(line);
        assert!(
            !after_addr.starts_with("db ") && !after_addr.starts_with("(bad)"),
            "unexpected desync line in mainDisasm: {}",
            line
        );
        joined.push_str(line);
        joined.push('\n');
    }
    assert!(
        joined.contains("%d%d"),
        "expected '%d%d' string annotation in mainDisasm:\n{}",
        joined
    );
    assert!(
        joined.contains("scanf"),
        "expected 'scanf' call annotation in mainDisasm:\n{}",
        joined
    );

    let total_imports = root
        .get("budget")
        .and_then(|b| b.get("totalImports"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        total_imports >= 50,
        "expected MinGW PE32+ unaligned ILT imports to be parsed (got {})",
        total_imports
    );

    // 2. Follow-up disasm(target="main")
    let dis_out = run_cli(
        &[
            "--action",
            "disasm",
            "--target",
            "main",
            "--input",
            &easyre_str,
        ],
        None,
        &[],
    );
    assert_eq!(dis_out.status.code(), Some(0));
    let dis_json = parse_json(String::from_utf8_lossy(&dis_out.stdout).trim()).expect("disasm JSON");
    assert_eq!(
        dis_json.get("action").and_then(|v| v.as_str()),
        Some("disasm")
    );
    let dis_lines = match dis_json.get("lines") {
        Some(JsonValue::Array(arr)) => arr,
        other => panic!("expected disasm lines, got {:?}", other),
    };
    assert!(!dis_lines.is_empty());

    // 3. Follow-up xrefs(target="%d%d") and xrefs(target="0x429000")
    for xref_tgt in ["%d%d", "0x429000"] {
        let xref_out = run_cli(
            &[
                "--action",
                "xrefs",
                "--target",
                xref_tgt,
                "--input",
                &easyre_str,
            ],
            None,
            &[],
        );
        assert_eq!(xref_out.status.code(), Some(0));
        let xref_json =
            parse_json(String::from_utf8_lossy(&xref_out.stdout).trim()).expect("xrefs JSON");
        assert_eq!(
            xref_json.get("action").and_then(|v| v.as_str()),
            Some("xrefs")
        );
        let xref_items = match xref_json.get("items") {
            Some(JsonValue::Array(arr)) => arr,
            other => panic!("expected xrefs items array, got {:?}", other),
        };
        assert!(
            !xref_items.is_empty(),
            "expected xrefs hitting '{}' in easyre.exe: {:?}",
            xref_tgt,
            xref_json
        );
        assert!(
            xref_items
                .iter()
                .any(|it| it.get("fromFunc").and_then(|v| v.as_str()) == Some("main")),
            "expected main xref for '{}': {:?}",
            xref_tgt,
            xref_items
        );
    }
}

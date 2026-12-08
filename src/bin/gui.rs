//! Standalone interactive Web GUI & self-contained HTML report exporter for edgetools-revkit2-rs.
//! Kept completely separate from the headless `edgetools-revkit2-rs` CLI binary.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;

use edgetools_revkit2_rs::disasm::format_hexdump;
use edgetools_revkit2_rs::hunter::apply_single_byte_xor;
use edgetools_revkit2_rs::json::JsonValue;
use edgetools_revkit2_rs::{
    analyze_bytes, serialize_hexdump, DEFAULT_HEXDUMP_LEN, DEFAULT_MAX_INPUT_BYTES, MAX_HEXDUMP_LEN,
    TOOL_VERSION,
};

struct SessionState {
    filename: String,
    bytes: Vec<u8>,
}

fn print_usage() {
    eprintln!(
        "edgetools-revkit2-gui v{} (standalone local RE/CTF workbench)\n\
         Usage:\n\
         \x20 edgetools-revkit2-gui [--host 127.0.0.1] [--port 7878]\n\
         \x20 edgetools-revkit2-gui --export-html <input_binary> <output_report.html>",
        TOOL_VERSION
    );
}

fn main() {
    let mut args = env::args().skip(1);
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 7878;
    let mut export_pair: Option<(String, String)> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("edgetools-revkit2-gui {}", TOOL_VERSION);
                process::exit(0);
            }
            "--host" => {
                host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
            }
            "--port" | "-p" => {
                let raw = args.next().unwrap_or_else(|| "7878".to_string());
                port = raw.parse().unwrap_or(7878);
            }
            "--export-html" => {
                let input = args.next().unwrap_or_else(|| {
                    eprintln!("error: --export-html requires <input_binary> <output_report.html>");
                    process::exit(2);
                });
                let output = args.next().unwrap_or_else(|| {
                    eprintln!("error: --export-html requires <output_report.html>");
                    process::exit(2);
                });
                export_pair = Some((input, output));
            }
            other => {
                eprintln!("error: unknown argument '{}'", other);
                print_usage();
                process::exit(2);
            }
        }
    }

    if let Some((input, output)) = export_pair {
        if let Err(e) = export_static_html(&input, &output) {
            eprintln!("error: {}", e);
            process::exit(1);
        }
        println!("Exported self-contained HTML report to {}", output);
        return;
    }

    let addr = format!("{}:{}", host, port);
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("failed to bind {}: {}", addr, e);
        process::exit(1);
    });

    eprintln!(
        "edgetools-revkit2-gui v{} listening on http://{}",
        TOOL_VERSION, addr
    );
    eprintln!("Press Ctrl+C to stop.");

    let state = Arc::new(Mutex::new(SessionState {
        filename: String::new(),
        bytes: Vec::new(),
    }));

    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _ = handle_client(stream, st);
        });
    }
}

fn export_static_html(input_path: &str, output_path: &str) -> Result<(), String> {
    let data = fs::read(input_path).map_err(|e| format!("failed to read {}: {}", input_path, e))?;
    if data.is_empty() {
        return Err("input file is empty".to_string());
    }
    if (data.len() as u64) > DEFAULT_MAX_INPUT_BYTES {
        return Err(format!(
            "input file exceeds {} bytes limit",
            DEFAULT_MAX_INPUT_BYTES
        ));
    }
    let filename = std::path::Path::new(input_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(input_path);
    let report = analyze_bytes(&data, filename, true, None, DEFAULT_HEXDUMP_LEN);
    let html = render_html_page(Some(&report.to_compact_string()));
    if let Some(parent) = std::path::Path::new(output_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(output_path, html).map_err(|e| format!("failed to write {}: {}", output_path, e))
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<SessionState>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return write_response(&mut stream, 400, "text/plain", b"Bad Request");
    }
    let method = parts[0];
    let full_path = parts[1];
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut content_length: usize = 0;
    let mut filename = "sample.bin".to_string();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if kl == "x-filename" && !val.is_empty() {
                filename = percent_decode(val);
            }
        }
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let html = render_html_page(None);
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
            )
        }
        ("POST", "/api/analyze") => {
            if content_length == 0 || (content_length as u64) > DEFAULT_MAX_INPUT_BYTES {
                return write_response(
                    &mut stream,
                    400,
                    "application/json",
                    b"{\"error\":\"invalid or oversized binary payload (max 64 MiB)\"}",
                );
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body)?;

            let enable_xor = query_param(query, "xor").map(|v| v != "0").unwrap_or(true);
            let hex_off = query_param(query, "hex_offset").and_then(|v| parse_num(&v));
            let hex_len = query_param(query, "hex_len")
                .and_then(|v| parse_num(&v))
                .map(|n| (n as usize).clamp(16, MAX_HEXDUMP_LEN))
                .unwrap_or(DEFAULT_HEXDUMP_LEN);

            let report = analyze_bytes(&body, &filename, enable_xor, hex_off, hex_len);
            if let Ok(mut guard) = state.lock() {
                guard.filename = filename;
                guard.bytes = body;
            }
            write_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                report.to_compact_string().as_bytes(),
            )
        }
        ("GET", "/api/hexdump") => {
            let offset = query_param(query, "offset")
                .and_then(|v| parse_num(&v))
                .unwrap_or(0);
            let len = query_param(query, "len")
                .and_then(|v| parse_num(&v))
                .map(|n| (n as usize).clamp(16, MAX_HEXDUMP_LEN))
                .unwrap_or(DEFAULT_HEXDUMP_LEN);

            let guard = state.lock().unwrap();
            if guard.bytes.is_empty() {
                return write_response(
                    &mut stream,
                    404,
                    "application/json",
                    b"{\"error\":\"no binary loaded in session\"}",
                );
            }
            let dump = format_hexdump(&guard.bytes, offset, len);
            let json = serialize_hexdump(&dump);
            write_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                json.to_compact_string().as_bytes(),
            )
        }
        ("GET", "/api/xor") => {
            let key = query_param(query, "key")
                .and_then(|v| parse_num(&v))
                .unwrap_or(0) as u8;
            let offset = query_param(query, "offset")
                .and_then(|v| parse_num(&v))
                .unwrap_or(0);
            let len = query_param(query, "len")
                .and_then(|v| parse_num(&v))
                .map(|n| (n as usize).clamp(16, 2048))
                .unwrap_or(256);

            let guard = state.lock().unwrap();
            if guard.bytes.is_empty() {
                return write_response(
                    &mut stream,
                    404,
                    "application/json",
                    b"{\"error\":\"no binary loaded in session\"}",
                );
            }
            let start = (offset as usize).min(guard.bytes.len());
            let end = start.saturating_add(len).min(guard.bytes.len());
            let xored = apply_single_byte_xor(&guard.bytes[start..end], key);
            let dump = format_hexdump(&xored, 0, xored.len());
            let ascii_preview: String = xored
                .iter()
                .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
                .collect();

            let resp = JsonValue::obj(vec![
                ("key", JsonValue::str_val(format!("0x{:02x}", key))),
                ("offset", JsonValue::Uint(start as u64)),
                ("length", JsonValue::Uint(xored.len() as u64)),
                ("asciiPreview", JsonValue::str_val(ascii_preview)),
                ("hexdump", serialize_hexdump(&dump)),
            ]);
            write_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                resp.to_compact_string().as_bytes(),
            )
        }
        _ => write_response(&mut stream, 404, "text/plain", b"Not Found"),
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn parse_num(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn render_html_page(embedded_json: Option<&str>) -> String {
    let safe_json = match embedded_json {
        Some(raw) => raw.replace("</", "<\\/"),
        None => "null".to_string(),
    };
    let is_static = if embedded_json.is_some() { "true" } else { "false" };

    HTML_TEMPLATE
        .replace("__EMBEDDED_REPORT__", &safe_json)
        .replace("__IS_STATIC__", is_static)
        .replace("__VERSION__", TOOL_VERSION)
}

const HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>RevKit2-RS v__VERSION__ — Obsidian Binary Triage & RE Workbench</title>
<style>
:root {
  --bg: #080c12;
  --surface: #0f1623;
  --surface2: #162033;
  --border: #1e2d44;
  --text: #e2e8f0;
  --muted: #8b9bb4;
  --accent: #38bdf8;
  --accent-dim: rgba(56, 189, 248, 0.14);
  --ok: #10b981;
  --warn: #f59e0b;
  --danger: #f43f5e;
  --mono: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  line-height: 1.5;
}
header {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 14px 24px; background: var(--surface); border-bottom: 1px solid var(--border);
  position: sticky; top: 0; z-index: 10;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .3px; }
.brand span.tag {
  font-size: 11px; padding: 2px 8px; border-radius: 999px;
  background: var(--accent-dim); color: var(--accent); border: 1px solid rgba(56,189,248,.35);
}
.actions { display: flex; gap: 10px; align-items: center; }
button, .btn {
  background: var(--surface2); color: var(--text); border: 1px solid var(--border);
  padding: 7px 13px; border-radius: 7px; cursor: pointer; font-size: 13px; font-weight: 500;
}
button:hover { border-color: var(--accent); color: var(--accent); }
button.primary { background: var(--accent); color: #05111c; border-color: var(--accent); font-weight: 600; }
button.primary:hover { opacity: .9; color: #05111c; }
main { max-width: 1360px; margin: 0 auto; padding: 22px 24px 60px; }
.dropzone {
  border: 2px dashed var(--border); border-radius: 12px; padding: 28px;
  text-align: center; background: var(--surface); margin-bottom: 20px; transition: .15s;
}
.dropzone.drag { border-color: var(--accent); background: var(--accent-dim); }
.dropzone p { margin: 6px 0; color: var(--muted); font-size: 13px; }
.progress-bar { height: 4px; background: var(--surface2); border-radius: 4px; overflow: hidden; margin-top: 12px; display: none; }
.progress-bar div { height: 100%; background: var(--accent); width: 40%; animation: slide 1s infinite linear; }
@keyframes slide { from { transform: translateX(-100%);} to { transform: translateX(300%);} }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 12px; margin-bottom: 18px; }
.kpi {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
}
.kpi .label { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
.kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
.kpi .sub { font-size: 12px; color: var(--muted); margin-top: 2px; word-break: break-all; }
.pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 18px; }
.pill {
  font-size: 12px; padding: 3px 9px; border-radius: 6px; font-family: var(--mono);
  background: var(--surface2); border: 1px solid var(--border);
}
.pill.ok { color: var(--ok); border-color: rgba(16,185,129,.35); }
.pill.warn { color: var(--warn); border-color: rgba(245,158,11,.35); }
.pill.danger { color: var(--danger); border-color: rgba(244,63,94,.4); }
.pill.accent { color: var(--accent); border-color: rgba(56,189,248,.4); }
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px 18px; margin-bottom: 18px;
}
.card h3 { margin: 0 0 12px; font-size: 14px; color: var(--accent); letter-spacing: .3px; }
.ent-row { display: grid; grid-template-columns: 140px 1fr 70px; gap: 10px; align-items: center; margin-bottom: 7px; font-size: 12px; font-family: var(--mono); }
.ent-track { height: 10px; background: var(--surface2); border-radius: 5px; overflow: hidden; }
.ent-fill { height: 100%; border-radius: 5px; }
.tabs { display: flex; flex-wrap: wrap; gap: 6px; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 14px; }
.tab { padding: 6px 12px; border-radius: 7px; font-size: 13px; cursor: pointer; background: transparent; border: 1px solid transparent; color: var(--muted); }
.tab.active { background: var(--accent-dim); color: var(--accent); border-color: rgba(56,189,248,.35); }
.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
input[type=text], input[type=number] {
  background: var(--bg); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 7px 10px; font-size: 13px; font-family: var(--mono);
}
input:focus { outline: none; border-color: var(--accent); }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; font-family: var(--mono); }
th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; }
tr:hover td { background: rgba(56,189,248,.04); }
pre.code {
  background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
  padding: 12px; overflow-x: auto; font-family: var(--mono); font-size: 12px; margin: 8px 0 0;
}
.muted { color: var(--muted); }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 900px) { .split { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span style="color:var(--accent)">&#9670;</span>
    <span>RevKit2-RS</span>
    <span class="tag">v__VERSION__</span>
    <span class="muted" style="font-weight:400;font-size:12px">Obsidian RE / CTF Workbench</span>
  </div>
  <div class="actions">
    <label id="xorToggleWrap" style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:5px;">
      <input type="checkbox" id="xorToggle" checked /> 1-byte XOR scan
    </label>
    <button id="exportBtn" class="primary" style="display:none" onclick="exportHtmlReport()">Export report.html</button>
  </div>
</header>

<main>
  <div id="dropzone" class="dropzone">
    <div style="font-size:15px;font-weight:600">Drop a binary (ELF, PE, WASM, PYC, ZIP/APK/JAR) or click to select</div>
    <p>100% offline local analysis on <code>127.0.0.1</code> — zero network egress, max 64 MiB</p>
    <input type="file" id="fileInput" style="display:none" />
    <button class="primary" style="margin-top:8px" onclick="document.getElementById('fileInput').click()">Choose Binary File</button>
    <div id="progressBar" class="progress-bar"><div></div></div>
    <div id="statusMsg" style="margin-top:8px;font-size:12px;color:var(--accent)"></div>
  </div>

  <div id="dashboard" style="display:none">
    <div id="kpis" class="kpi-grid"></div>
    <div id="badges" class="pill-row"></div>
    <div class="card">
      <h3>Per-Section Shannon Entropy Profile</h3>
      <div id="entropyChart"></div>
    </div>

    <div class="card">
      <div class="tabs" id="tabs"></div>
      <div class="toolbar">
        <input type="text" id="filterInput" placeholder="Filter rows..." style="min-width:260px" oninput="renderActiveTab()" />
        <span id="tabSummary" class="muted" style="font-size:12px"></span>
      </div>
      <div id="tabContent"></div>
    </div>
  </div>
</main>

<script>
const IS_STATIC = __IS_STATIC__;
let REPORT = __EMBEDDED_REPORT__;
let ACTIVE_TAB = 'sections';

const TABS = [
  ['sections', 'Sections'],
  ['imports', 'Imports & Exports'],
  ['strings', 'Strings & Decoded'],
  ['crypto', 'Crypto Constants'],
  ['apirisks', 'Anti-Debug & APIs'],
  ['carve', 'Embedded & Overlay'],
  ['disasm', 'Disasm & Hexdump'],
  ['audit', 'Audit Trail']
];

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(2) + ' MB';
}

function renderAll() {
  if (!REPORT) return;
  document.getElementById('dashboard').style.display = 'block';
  if (!IS_STATIC) document.getElementById('exportBtn').style.display = 'inline-block';

  const r = REPORT;
  const riskColor = r.riskSummary.level === 'high' ? 'var(--danger)' : r.riskSummary.level === 'medium' ? 'var(--warn)' : 'var(--ok)';

  document.getElementById('kpis').innerHTML = [
    ['Target File', esc(r.input.filename), fmtBytes(r.input.sizeBytes) + ' · ' + esc(r.input.sha256.slice(0, 14)) + '…'],
    ['Format', esc(r.format.kind), esc(r.format.subtype)],
    ['Architecture', esc(r.format.architecture) + (r.format.bitness ? ' (' + r.format.bitness + '-bit)' : ''), 'Entry: ' + esc(r.format.entryPoint || 'n/a')],
    ['File Entropy', Number(r.riskSummary.fileEntropy).toFixed(2) + ' / 8.0', 'Max Sec: ' + Number(r.riskSummary.maxSectionEntropy).toFixed(2)],
    ['Risk Score', `<span style="color:${riskColor}">${r.riskSummary.score}/100</span>`, 'Level: ' + esc(r.riskSummary.level.toUpperCase())],
    ['Audit Elapsed', (r.auditTrail.totalElapsedMs ?? 0) + ' ms', 'reportSha256: ' + esc(r.auditTrail.reportSha256.slice(0, 12)) + '…']
  ].map(([l, v, s]) => `<div class="kpi"><div class="label">${l}</div><div class="val">${v}</div><div class="sub">${s}</div></div>`).join('');

  const badges = [];
  (r.fingerprint?.compilersAndLanguages || []).forEach(c => badges.push(`<span class="pill accent">Compiler/Lang: ${esc(c)}</span>`));
  (r.fingerprint?.packers || []).forEach(p => badges.push(`<span class="pill danger">Packer: ${esc(p)}</span>`));
  Object.entries(r.format.securityMitigations || {}).forEach(([k, v]) => {
    badges.push(`<span class="pill ${v ? 'ok' : 'warn'}">${esc(k.toUpperCase())}: ${v ? 'ON' : 'OFF'}</span>`);
  });
  document.getElementById('badges').innerHTML = badges.join('') || '<span class="muted" style="font-size:12px">No compiler/mitigation badges detected</span>';

  document.getElementById('entropyChart').innerHTML = (r.sections || []).map(s => {
    const pct = Math.min(100, (s.entropy / 8.0) * 100);
    const col = s.entropy >= 7.2 ? 'var(--danger)' : s.entropy >= 6.5 ? 'var(--warn)' : 'var(--accent)';
    return `<div class="ent-row">
      <div title="${esc(s.name)}">${esc(s.name)}</div>
      <div class="ent-track"><div class="ent-fill" style="width:${pct.toFixed(1)}%;background:${col}"></div></div>
      <div style="text-align:right;color:${col}">${Number(s.entropy).toFixed(2)}</div>
    </div>`;
  }).join('') || '<div class="muted">No sections</div>';

  document.getElementById('tabs').innerHTML = TABS.map(([id, label]) =>
    `<button class="tab ${ACTIVE_TAB === id ? 'active' : ''}" onclick="switchTab('${id}')">${label}</button>`
  ).join('');
  renderActiveTab();
}

function switchTab(id) {
  ACTIVE_TAB = id;
  document.getElementById('filterInput').value = '';
  renderAll();
}

function renderActiveTab() {
  const r = REPORT;
  const q = document.getElementById('filterInput').value.trim().toLowerCase();
  const el = document.getElementById('tabContent');
  const sum = document.getElementById('tabSummary');
  const match = txt => !q || String(txt).toLowerCase().includes(q);

  if (ACTIVE_TAB === 'sections') {
    const rows = (r.sections || []).filter(s => match(s.name + ' ' + s.permissions + ' ' + (s.flags||[]).join(' ')));
    sum.textContent = `${rows.length} section(s)`;
    el.innerHTML = `<table><thead><tr><th>Name</th><th>Offset</th><th>Size</th><th>VirtAddr</th><th>Perms</th><th>Entropy</th><th>Flags</th></tr></thead><tbody>` +
      rows.map(s => `<tr><td>${esc(s.name)}</td><td>0x${s.offset.toString(16)}</td><td>${fmtBytes(s.size)}</td><td>0x${s.virtualAddress.toString(16)}</td><td>${esc(s.permissions)}</td><td>${Number(s.entropy).toFixed(2)}</td><td>${(s.flags||[]).map(f=>`<span class="pill danger">${esc(f)}</span>`).join(' ')}</td></tr>`).join('') +
      `</tbody></table>`;
  } else if (ACTIVE_TAB === 'imports') {
    const imps = (r.format.imports || []).filter(i => match(i.library + ' ' + i.symbol));
    const exps = (r.format.exports || []).filter(match);
    const syms = (r.format.symbols || []).filter(match);
    sum.textContent = `${imps.length} imports · ${exps.length} exports · ${syms.length} symbols`;
    el.innerHTML = `<div class="split">
      <div><h4>Imports (${imps.length})</h4><table><thead><tr><th>Library</th><th>Symbol</th></tr></thead><tbody>${imps.slice(0,250).map(i=>`<tr><td>${esc(i.library)}</td><td>${esc(i.symbol)}</td></tr>`).join('')}</tbody></table></div>
      <div><h4>Exports (${exps.length}) & Symbols (${syms.length})</h4><pre class="code">${esc(exps.concat(syms).slice(0,250).join('\n') || '(none)')}</pre></div>
    </div>`;
  } else if (ACTIVE_TAB === 'strings') {
    const ind = r.indicators || {};
    const enc = r.encodedFindings || {};
    const sec = (enc.secrets || []).filter(x => match(x.kind + ' ' + x.value));
    const dec = (enc.autoDecoded || []).concat(enc.xorDecoded || []).filter(x => match(x.encoding + ' ' + x.decoded));
    const lists = [
      ['URLs', ind.urls], ['IPv4s', ind.ips], ['File Paths', ind.filePaths],
      ['Registry Keys', ind.registryKeys], ['Suspicious Commands', ind.suspiciousCommands]
    ];
    sum.textContent = `${ind.totalStringsScanned || 0} strings scanned · ${sec.length} secrets · ${dec.length} decoded`;
    el.innerHTML = `
      <h4>Flags / Secrets (${sec.length}) & Auto-Decoded Base64 / Hex / ROT13 / XOR (${dec.length})</h4>
      <table><thead><tr><th>Type</th><th>Offset</th><th>Key</th><th>Decoded / Value</th></tr></thead><tbody>
      ${sec.map(s=>`<tr><td><span class="pill danger">${esc(s.kind)}</span></td><td>${esc(s.offsetHex)}</td><td>-</td><td>${esc(s.value)}</td></tr>`).join('')}
      ${dec.map(d=>`<tr><td><span class="pill accent">${esc(d.encoding)}</span></td><td>${esc(d.offsetHex)}</td><td>${esc(d.xorKey || '-')}</td><td>${esc(d.decoded)}</td></tr>`).join('')}
      </tbody></table>
      <div class="split" style="margin-top:14px">
        ${lists.map(([title, arr]) => {
          const f = (arr || []).filter(match);
          return `<div><h4>${title} (${f.length})</h4><pre class="code">${esc(f.join('\n') || '(none)')}</pre></div>`;
        }).join('')}
      </div>`;
  } else if (ACTIVE_TAB === 'crypto') {
    const rows = (r.cryptoFindings || []).filter(c => match(c.algorithm + ' ' + c.variant + ' ' + c.offsetHex));
    sum.textContent = `${rows.length} cryptographic constant(s)`;
    el.innerHTML = `<table><thead><tr><th>Algorithm</th><th>Variant</th><th>Offset</th><th>Length</th><th>Confidence</th></tr></thead><tbody>` +
      rows.map(c => `<tr><td><span class="pill accent">${esc(c.algorithm)}</span></td><td>${esc(c.variant)}</td><td>${esc(c.offsetHex)}</td><td>${c.length} B</td><td>${esc(c.confidence)}</td></tr>`).join('') +
      `</tbody></table>`;
  } else if (ACTIVE_TAB === 'apirisks') {
    const rows = (r.fingerprint?.apiRisks || []).filter(h => match(h.category + ' ' + h.api + ' ' + h.source));
    sum.textContent = `${rows.length} API risk indicator(s)`;
    el.innerHTML = `<table><thead><tr><th>Category</th><th>Severity</th><th>API / Opcode</th><th>Source</th></tr></thead><tbody>` +
      rows.map(h => `<tr><td>${esc(h.category)}</td><td><span class="pill ${h.severity==='high'?'danger':h.severity==='medium'?'warn':'ok'}">${esc(h.severity)}</span></td><td>${esc(h.api)}</td><td>${esc(h.source)}</td></tr>`).join('') +
      `</tbody></table>`;
  } else if (ACTIVE_TAB === 'carve') {
    const ov = r.carveHints?.overlay;
    const emb = (r.carveHints?.embeddedArtifacts || []).filter(a => match(a.kind + ' ' + a.detail + ' ' + a.offsetHex));
    sum.textContent = `${ov ? 'Overlay detected' : 'No overlay'} · ${emb.length} embedded artifact(s)`;
    el.innerHTML = `
      <div style="margin-bottom:12px">${ov ? `<span class="pill warn">Overlay @ ${esc(ov.offsetHex)} (${fmtBytes(ov.size)}, entropy ${Number(ov.entropy).toFixed(2)}, hint: ${esc(ov.magicHint)})</span>` : '<span class="muted">No trailing overlay detected.</span>'}</div>
      <table><thead><tr><th>Magic Kind</th><th>Offset</th><th>Detail</th></tr></thead><tbody>` +
      emb.map(a => `<tr><td><span class="pill accent">${esc(a.kind)}</span></td><td>${esc(a.offsetHex)}</td><td>${esc(a.detail)}</td></tr>`).join('') +
      `</tbody></table>`;
  } else if (ACTIVE_TAB === 'disasm') {
    const insns = (r.entryDisasm?.instructions || []).filter(i => match(i.mnemonic + ' ' + i.operands + ' ' + i.bytes));
    const hexLines = (r.hexdump?.lines || []).map(l => `${l.offsetHex}  ${l.hex.padEnd(47,' ')}  |${l.ascii}|`).join('\n');
    sum.textContent = `Entry @ ${esc(r.entryDisasm?.startAddress || '0x0')} (${insns.length} insns)`;
    const interactiveBar = IS_STATIC ? '' : `
      <div class="toolbar" style="margin-top:12px">
        <input type="text" id="hexOffIn" value="${esc(r.hexdump?.offsetHex || '0x0')}" placeholder="Offset (0x...)" style="width:130px" />
        <input type="number" id="hexLenIn" value="256" min="16" max="4096" style="width:90px" />
        <button onclick="fetchHex()">Inspect Hex</button>
        <input type="text" id="xorKeyIn" value="0x42" placeholder="XOR key" style="width:90px" />
        <button onclick="fetchXor()">Try 1-Byte XOR</button>
      </div>`;
    el.innerHTML = `<div class="split">
      <div><h4>Entry-Point Disassembly (${esc(r.entryDisasm?.architecture || '')})</h4>
        <table><thead><tr><th>Address</th><th>Bytes</th><th>Instruction</th></tr></thead><tbody>
        ${insns.map(i => `<tr><td>${esc(i.address)}</td><td class="muted">${esc(i.bytes)}</td><td><span style="color:var(--accent)">${esc(i.mnemonic)}</span> ${esc(i.operands)}</td></tr>`).join('')}
        </tbody></table></div>
      <div><h4>Hex + ASCII Preview (${esc(r.hexdump?.offsetHex || '0x0')}, ${r.hexdump?.length || 0} B)</h4>
        ${interactiveBar}
        <pre id="hexBox" class="code">${esc(hexLines || '(no hex data)')}</pre>
      </div>
    </div>`;
  } else if (ACTIVE_TAB === 'audit') {
    const a = r.auditTrail || {};
    sum.textContent = `Deterministic: ${a.deterministic} · reportSha256: ${a.reportSha256}`;
    el.innerHTML = `
      <div class="pill-row"><span class="pill accent">reportSha256: ${esc(a.reportSha256)}</span></div>
      <div class="split">
        <div><h4>Pipeline Stages</h4><table><thead><tr><th>Stage</th><th>Duration</th><th>Detail</th></tr></thead><tbody>
          ${(a.stages||[]).map(s=>`<tr><td>${esc(s.stage)}</td><td>${s.durationMs} ms</td><td>${esc(s.detail)}</td></tr>`).join('')}
        </tbody></table></div>
        <div><h4>Rule Checks</h4><table><thead><tr><th>Rule</th><th>Passed</th><th>Detail</th></tr></thead><tbody>
          ${(a.ruleChecks||[]).map(c=>`<tr><td>${esc(c.rule)}</td><td><span class="pill ${c.passed?'ok':'danger'}">${c.passed?'PASS':'FAIL'}</span></td><td>${esc(c.detail)}</td></tr>`).join('')}
        </tbody></table></div>
      </div>`;
  }
}

async function uploadFile(file) {
  if (!file) return;
  document.getElementById('progressBar').style.display = 'block';
  document.getElementById('statusMsg').textContent = `Analyzing ${file.name} (${fmtBytes(file.size)})...`;
  const xor = document.getElementById('xorToggle').checked ? '1' : '0';
  try {
    const res = await fetch('/api/analyze?xor=' + xor, {
      method: 'POST',
      headers: { 'X-Filename': encodeURIComponent(file.name) },
      body: file
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Analysis failed');
    REPORT = data;
    document.getElementById('statusMsg').textContent = `Completed ${file.name} in ${data.auditTrail.totalElapsedMs} ms (reportSha256: ${data.auditTrail.reportSha256.slice(0,12)}…)`;
    renderAll();
  } catch (err) {
    document.getElementById('statusMsg').textContent = 'Error: ' + err.message;
  } finally {
    document.getElementById('progressBar').style.display = 'none';
  }
}

async function fetchHex() {
  const off = document.getElementById('hexOffIn').value;
  const len = document.getElementById('hexLenIn').value;
  const res = await fetch(`/api/hexdump?offset=${encodeURIComponent(off)}&len=${encodeURIComponent(len)}`);
  const d = await res.json();
  if (d.lines) {
    document.getElementById('hexBox').textContent = d.lines.map(l => `${l.offsetHex}  ${l.hex.padEnd(47,' ')}  |${l.ascii}|`).join('\n');
  }
}

async function fetchXor() {
  const off = document.getElementById('hexOffIn').value;
  const len = document.getElementById('hexLenIn').value;
  const key = document.getElementById('xorKeyIn').value;
  const res = await fetch(`/api/xor?key=${encodeURIComponent(key)}&offset=${encodeURIComponent(off)}&len=${encodeURIComponent(len)}`);
  const d = await res.json();
  if (d.hexdump) {
    const lines = d.hexdump.lines.map(l => `${l.offsetHex}  ${l.hex.padEnd(47,' ')}  |${l.ascii}|`).join('\n');
    document.getElementById('hexBox').textContent = `[XOR key=${d.key} @ offset=${d.offset}]\n` + lines;
  }
}

function exportHtmlReport() {
  if (!REPORT) return;
  const html = '<!doctype html>\n' + document.documentElement.outerHTML
    .replace(/const IS_STATIC = false;/, 'const IS_STATIC = true;')
    .replace(/let REPORT = null;/, 'let REPORT = ' + JSON.stringify(REPORT).replace(/<\//g, '<\\/') + ';');
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = (REPORT.input?.filename || 'revkit2') + '.report.html';
  a.click();
}

if (IS_STATIC) {
  document.getElementById('dropzone').style.display = 'none';
  document.getElementById('xorToggleWrap').style.display = 'none';
  renderAll();
} else {
  const dz = document.getElementById('dropzone');
  const fi = document.getElementById('fileInput');
  fi.addEventListener('change', e => uploadFile(e.target.files[0]));
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('drag'); uploadFile(e.dataTransfer.files[0]); });
}
</script>
</body>
</html>
"##;

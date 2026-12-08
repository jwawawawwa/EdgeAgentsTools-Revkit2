# edgetools-revkit2-rs (v0.2.0)

High-performance, zero-dependency, auditable, progress-streaming Rust binary triage & RE/CTF static analysis engine for **EdgeAgentsTools**, cleanly split into two standalone binaries sharing one pure-Rust `std` core:

1. **`edgetools-revkit2-rs`** (Headless CLI for EdgeAgentsTools containers & automation):
   - Zero embedded HTML/CSS/JS or HTTP server code — ultra-lean static binary (~300 KB).
   - `cli-json` `stdin`/`stdout` JSON + real-time `stderr` NDJSON progress + deterministic `reportSha256` + `output_dir/{report.json, audit.json}`.
2. **`edgetools-revkit2-gui`** (Standalone Local RE/CTF Workbench & HTML Exporter):
   - Pure-Rust `127.0.0.1:7878` local web server with Obsidian + Ice-Blue (`#38bdf8`) UI, drag-and-drop analysis, visual entropy chart, searchable tabs, interactive Hex Offset Inspector, Custom 1-Byte XOR Workbench, and one-click `report.html` export.
   - Also supports `--export-html <binary> <report.html>` for instant self-contained HTML reports.

## Capabilities (v0.2.0)
- **Formats**: ELF32/64 (LE/BE), PE32/PE32+ (`.exe`/`.dll`), WASM, Python `.pyc` (3.8–3.14 header & marshal constants), ZIP/APK/JAR (with path-traversal & zip-bomb safety checks), and RAW binaries.
- **Compiler / Language / Packer Fingerprinting**: UPX, PyInstaller, Go (`Go buildinf:` / `.gopclntab`), Rust, .NET CLR, GCC, Clang, MSVC, plus ELF/PE security mitigations (NX, PIE, RELRO, Stack Canary, ASLR, DEP, CFG).
- **Anti-Debug / Anti-VM / Sensitive API Profiling**: Categorizes `ptrace`, `IsDebuggerPresent`, `NtQueryInformationProcess`, `rdtsc`, `VirtualProtect`, `CreateRemoteThread`, `mprotect`, `dlopen`, `execve`, network & crypto APIs.
- **CTF Pattern & Encoded String Hunter**: Flags (`flag{}`, `CTF{}`, `KEY{}`, etc.), JWTs, PEM headers, automatic Base64 / Hex / ROT13 decoding, and fast O(N) single-byte XOR recovery.
- **Overlay & Embedded Carving Hints**: Trailing overlay detection + embedded magic scanning (ZIP, ELF, PE, PNG, PDF, GZIP, ZSTD, SQLite) with exact offsets.
- **Disassembly & Hexdump Preview**: Compact x86/x86_64 entry-point instruction decoder + configurable `hexdump_offset` / `hexdump_len` for interactive Agent inspection.

## Usage
```bash
# Headless EdgeAgentsTools cli-json mode
echo '{"input_file":"/workspace/sample.bin","output_dir":"/workspace/out","hexdump_offset":0,"hexdump_len":256}' | edgetools-revkit2-rs

# Standalone local Web GUI
edgetools-revkit2-gui --port 7878

# Standalone self-contained HTML report export
edgetools-revkit2-gui --export-html ./sample.bin ./report.html
```

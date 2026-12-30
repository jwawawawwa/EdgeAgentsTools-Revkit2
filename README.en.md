# EdgeAgentsTools-Revkit2

**Official open-source reference tool for [EdgeAgentsTools](https://edgetools.xyz) (`edgetools-revkit2-rs` v0.4.0) — a pure-Rust, zero-FFI, Agent-First multi-format static binary analysis engine.**

<p>
  <img src="./docs/assets/badges/role.svg" alt="role: official reference" height="20">
  <img src="./docs/assets/badges/version.svg" alt="release: v0.4.0" height="20">
  <img src="./docs/assets/badges/runtime.svg" alt="runtime: pure Rust / zero FFI" height="20">
  <img src="./docs/assets/badges/tests.svg" alt="tests: 64 passed" height="20">
  <img src="./docs/assets/badges/stdout.svg" alt="stdout: <= 16 KiB det." height="20">
  <img src="./docs/assets/badges/license.svg" alt="license: PolyForm-NC-SA" height="20">
</p>

[中文](./README.md) · **English (current)**

[Role & Branch](#role-and-companion-branch) · [Rationale](#why-it-exists) · [Architecture](#architecture-and-data-flow) · [Quick Start](#quick-start) · [Real Output](#sample-output) · [Formats](#format-matrix) · [Contract](#edgetools-contract-summary) · [Limitations](#known-limitations) · [License](#license)

> [!IMPORTANT]
> This repository is an **official open-source reference tool** for **[EdgeAgentsTools](https://edgetools.xyz)** (`channel: official-open-source` in `tool-manifest.yaml`). It demonstrates how to build a compliant, sandbox-safe native static analysis engine (`cli-json`, `FROM scratch`, no network, no LLM gateway, read-only root, deterministic `<= 16 KiB` output).
>
> **CTF GUI Branch**: For an interactive desktop/Web workbench built for human CTF players on top of the exact same core engine (structured `F` pseudocode, interactive CFG, Win32/GDB dynamic debugger, crypto solver, and patching), see **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)**.

---

## Role and Companion Branch

Both repositories share the same pure-Rust parsing and disassembly core, cleanly split between autonomous sandbox agents and human reverse engineers:

| Dimension | `EdgeAgentsTools-Revkit2` (this repo) | [`EdgeAgentsTools-Revkit2-Studio`](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio) |
| :--- | :--- | :--- |
| **Role** | **Official reference implementation** (`official-open-source`) | **Graphical CTF branch** (standalone interactive workbench) |
| **Audience** | AI Agent sandboxes / EdgeAgentsTools orchestrators / tool authors | Human CTF players / reverse engineers |
| **Runtime** | Headless `cli-json` binary + `FROM scratch` OCI image | Single local EXE Web UI (embedded assets, default `127.0.0.1:7878`) |
| **Network & LLM** | `network: none` · `llm.allowGateway: false` | 100% offline · zero AI / zero external calls |
| **Scope** | Static only (`triage` / `disasm` / `xrefs` / `query` / `bytes`) | Static analysis + `F` pseudocode + Win32 / WSL GDB debugging + patching |
| **Output** | Deterministic compact JSON `<= 16 KiB`; overflow saved to `/outputs` | 4-view interactive UI, `.rkproj.json` persistence, offline HTML reports |
| **Portable Build** | `edgetools-revkit2-rs-v0.4.0-windows-x86_64.exe` (`1.12 MiB`) | `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe` (`2.72 MiB`) |
| **Release** | [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) | Published alongside at [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) |

---

## Why It Exists

Conventional CLI/GUI reverse-engineering tools (`readelf`, `objdump`, `strings`, `jadx`, `ghidra`) were designed for human terminals or heavy workstations and hit four practical bottlenecks inside edge Agent sandboxes:

| Sandbox Problem | Conventional Tools | RevKit2 Engineering Approach |
| :--- | :--- | :--- |
| **Token explosion & low SNR** | Dump `.text` pseudo-strings, CRT boilerplate, and unbounded hexdumps | Scans data sections and readable UTF-8 strings by default, filters CRT noise, and paginates queries (`limit: 1..200`) |
| **Desynced disasm & extra turns** | Naive linear sweeps swallow bytes on opaque jumps; missing anchors force LLM address math | `iced-x86` decoding with automatic skip for complementary `jcc` / short jumps / `call+add[rsp]+ret` trampolines; uniform `va`/`rva`/`off`/`sec` |
| **Image bloat & cold starts** | JVM/Python/Ghidra images reach hundreds of MB, risking OOM in 2 GB edge pools | Only 3 pure-Rust crates; static musl build inside `FROM scratch` (non-root `65532:65532`), budgeted at `192 MB` RAM |
| **Speculative prose** | Mixed opinions mislead downstream reasoning | **Pure structured facts only**; timestamps and timings stripped so identical inputs deterministically hit the `86400s` cache |

Four core invariants:
1. **One-Shot first**: `triage` inlines up to 60 lines of high-confidence entry disassembly plus auto-decoded hits (`decodedStrings` / `xorDecoded`).
2. **Cohesive 5-Action API**: `triage`, `disasm`, `xrefs`, `query`, and `bytes` instead of sprawling subcommands.
3. **Up to 3-hop `::` recursion**: Traverse ZIP / APK / JAR / PyInstaller / Fat Mach-O without polluting disk with temp extractions.
4. **Hard stdout budget**: Compact JSON capped at `16,384` bytes; oversized results spill lazily to `/outputs` (`budget.overflowFile`).

---

## Architecture and Data Flow

```mermaid
flowchart LR
    In["stdin (cli-json) + /inputs"] --> Req["request.rs<br/>5-Action · AddressRef"]
    Req --> Cont["container.rs<br/>File+Seek · 1..3 :: Hops"]
    Cont --> Fmt["formats/<br/>PE/ELF/Mach-O · WASM<br/>PYC/PyInstaller · APK/DEX · ZIP"]
    Fmt --> Eng["engine/<br/>iced-x86 · AArch64 · VM Disasm<br/>Single-Pass xrefs · Auto-Decode"]
    Eng --> Out1["stdout <= 16 KiB<br/>Deterministic JSON"]
    Eng --> Out2["stderr NDJSON<br/>SSE Progress"]
    Eng --> Out3["/outputs<br/>Lazy Overflow Artifacts"]
```

---

## Quick Start

### 1. Standard EdgeAgentsTools Sandbox (`cli-json`)

```bash
# Automatically picks the sole regular file in EDGETOOLS_INPUT_DIR (/inputs)
echo '{}' | edgetools-revkit2-rs

# Targeted disasm, xrefs, and nested member traversal (up to 3 '::' hops)
echo '{"action":"disasm","target":"va:0x4014e7","max_insns":60}' | edgetools-revkit2-rs
echo '{"action":"triage","member":"lib/arm64-v8a/libnative.so"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"pyi:1","max_insns":80}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"checker.wasm","target":"verify"}' | edgetools-revkit2-rs
echo '{"action":"bytes","member":"chal.c","length":128,"transform":"raw"}' | edgetools-revkit2-rs
```

### 2. Local CLI & Verification

```bash
edgetools-revkit2-rs --input ./sample --pretty --no-progress

cargo test --offline --locked
cargo build --release --locked
```

### 3. Minimal `FROM scratch` OCI Image

```bash
docker build -t edgetools-revkit2-rs:0.4.0 .
```

The multi-stage `Dockerfile` builds a fully static `x86_64-unknown-linux-musl` binary on `rust:1.86-alpine`, strips symbols, and copies only that binary into `FROM scratch` running as non-root `65532:65532`.

> Prebuilt Windows x86_64 executables (including `RevKit2 Studio`) are available under **[Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0)**.

---

## Sample Output

Verbatim output from `edgetools-revkit2-rs --input tape --pretty --no-progress` (`stdoutBytes: 1795 / 16384`, `truncated: false`):

```json
{
  "schemaVersion": "3.0.0",
  "action": "triage",
  "status": "succeeded",
  "summary": "ELF64 x86_64 (native), main @ 0x401599, 3 string(s), 0 crypto hit(s), low risk",
  "target": {
    "filename": "tape",
    "sizeBytes": 8872,
    "sha256": "cbdf7a7b086743e04884dc87615e5245d0c2fa7e9781aeafbc0b148065e17551",
    "format": "ELF64",
    "arch": "x86_64",
    "bitness": 64,
    "imageBase": "0x400000",
    "entry": "0x401599",
    "mainCandidate": { "va": "0x401599", "confidence": "low", "reason": "entry_point" },
    "stripped": true,
    "hasDebugInfo": false,
    "mitigations": { "nx": true, "pie": false, "relro": false, "full_relro": false, "canary": false }
  },
  "toolchain": { "language": "C/C++", "packers": [], "compilerPathsCount": 0 },
  "sections": [
    { "name": ".note.gnu.property", "va": "0x4001c8", "off": "0x1c8", "size": 32, "perms": "r--", "entropy": 1.8716 },
    { "name": ".init", "va": "0x401000", "off": "0x1000", "size": 163, "perms": "r-x", "entropy": 4.9614 },
    { "name": ".text", "va": "0x4010a3", "off": "0x10a3", "size": 1316, "perms": "r-x", "entropy": 5.6575 },
    { "name": ".rodata", "va": "0x402000", "off": "0x2000", "size": 100, "perms": "r--", "entropy": 4.8562 },
    { "name": ".data", "va": "0x403080", "off": "0x2080", "size": 48, "perms": "rw-", "entropy": 3.2508 },
    { "name": ".shstrtab", "va": "0x0", "off": "0x20b0", "size": 56, "perms": "---", "entropy": 3.7707 }
  ],
  "capabilities": { "notableApis": [] },
  "highlights": {
    "strings": [
      { "va": "0x402038", "off": "0x2038", "sec": ".rodata", "tag": "user_msg", "val": "Usage: ./tape <flag>", "xrefs": ["0x4014e7"] },
      { "va": "0x40204e", "off": "0x204e", "sec": ".rodata", "tag": "generic", "val": "Accepted.", "xrefs": ["0x401570"] },
      { "va": "0x402059", "off": "0x2059", "sec": ".rodata", "tag": "generic", "val": "Rejected.", "xrefs": ["0x401577"] }
    ],
    "cryptoConstants": [],
    "overlay": null
  },
  "risk": { "level": "low", "score": 0, "reasons": [] },
  "budget": {
    "stdoutBytes": 1795,
    "truncated": false,
    "totalStrings": 3,
    "totalSymbols": 0,
    "totalImports": 0,
    "totalSections": 6,
    "limit": 16384
  }
}
```

<details>
<summary>Inspect <code>decodedStrings</code> schema (real <code>Base64 + XOR</code> hit, redacted)</summary>

When a standard, URL-safe, or unpadded Base64 string decodes to non-high-confidence text, the engine runs a secondary 1-byte XOR crib pass and emits `highlights.decodedStrings`:

```json
"decodedStrings": [
  {
    "encoding": "base64+xor_1byte",
    "off": "0x2e60",
    "key": "0x12",
    "decoded": "flag{<redacted>}"
  }
]
```

</details>

---

## Format Matrix

| Family | Parsing | Disassembly / Deep Analysis |
| :--- | :--- | :--- |
| **PE / ELF / Mach-O (Fat)** | COFF symbols, `/N` long section names, `.pdata`, Rich/PDB/TLS, `.NET` CLR, PLT/GOT, Go `.gopclntab`, stripped direct-`call` target scanning | `iced-x86` (x86/x64) + AArch64 (`adrp+add` string recovery), opaque-jump/trampoline skip, single-pass `xrefs` |
| **Python** | `.pyc` **3.7–3.14** recursive Marshal (incl. 3.7 layout & headerless `0xE3`); streaming PyInstaller `MEI` CArchive / PYZ | Python **3.7–3.13** bytecode disasm (`member: "pyi:<main>"` / `"pyz:<mod>"`) |
| **Java / Android** | `.class` constant pool/fields/methods; `.jar` `Main-Class`; `.apk` AXML, `classes*.dex` (035–041), packer fingerprints, `ACC_NATIVE` JNI | JVM & Dalvik bytecode disasm; seamless `lib/*/*.so` native recursion |
| **WASM / ZIP** | WASM imports/exports/`name`/data strings; bomb-safe streaming ZIP with unique suffix fallback for non-UTF-8 entries | WASM Section 10 WAT-style disasm; up to 3-hop `::` recursion |

---

## EdgeTools Contract Summary

Mapped directly from [`tool-manifest.yaml`](./tool-manifest.yaml) (`apiVersion: edgetools.io/v1alpha1`):

| Field | Value | Notes |
| :--- | :--- | :--- |
| `metadata.channel` | `official-open-source` | Official open-source reference tool for EdgeAgentsTools |
| `runtime.protocol` | `cli-json` | `stdin` JSON request, compact `stdout` JSON, `stderr` NDJSON progress |
| `runtime.keepWarm` | `false` | Fast cold starts; no warm daemon required |
| `caching.ttlSeconds` | `86400` | Deterministic output enables 24-hour result caching |
| `permissions.network.mode` | `none` | Fully air-gapped; zero outbound network |
| `permissions.llm.allowGateway` | `false` | Zero LLM gateway calls |
| `permissions.filesystem.readOnlyRoot` | `true` | Read-only rootfs with `/workspace` mount |
| `permissions.resources` | `500m CPU` / `192 MB` / `20s` | Sized for 2 GB edge warm pools |
| `inputSchema.max_input_bytes` | `67108864` (`64 MiB`) | Input size cap; rejects path traversal and symlinks |

---

## Deep Reference

<details>
<summary>Complete 5-Action Parameters & Bounds</summary>

| `action` | Purpose | Key Parameters & Limits |
| :--- | :--- | :--- |
| **`triage`** *(default)* | One-shot summary + `<= 60`-line `mainDisasm` + auto-decode + crypto magic scan | `input_file?`, `member?`, `include_main_disasm?` (`true`), `detail_level?` (`compact` \| `standard`) |
| **`disasm`** | Targeted disassembly + light CFG (x86/x64, AArch64, Python, JVM, Dalvik, WASM) | `target`, `member?`, `max_insns?` (`1..300`, default `80`), `annotate_xrefs?` (`true`) |
| **`xrefs`** | Code references to VA/RVA/string/constant/API with `+/-2` context lines | `target`, `member?`, `limit?` (`1..200`, default `50`) |
| **`query`** | Lazy paginated search: `strings` \| `functions` \| `imports` \| `crypto` \| `members` | `kind`, `member?`, `filter?`, `query?`, `section?`, `tags?`, `category?`, `library?`, `include_crt?`, `include_code_sections?`, `min_len?` (`4`), `min_array_bytes?` (`16`), `limit?` (`1..200`), `offset?` |
| **`bytes`** | Read raw or decoded bytes (`raw` / `xor:0xNN` / `xor:hex:<key>` / `u32_le` / `u32_be` / `base64` / `utf16le`) | `target`, `member?`, `length?` (`16..4096`, default `128`), `transform?` |

</details>

<details>
<summary>Dependencies & Repository Layout</summary>

| Crate | Version | Role | Features |
| :--- | :--- | :--- | :--- |
| `iced-x86` | `1.21` | x86 / x86_64 decoding & Intel formatting | `std, decoder, intel` |
| `miniz_oxide` | `0.8` | Bounded RFC 1950/1951 zlib/deflate streaming | `with-alloc` |
| `object` | `0.36` | PE32/PE32+, ELF32/64, Mach-O 32/64/Fat parsing | `read_core, pe, elf, macho, archive, std` |

```text
EdgeAgentsTools-Revkit2/
├── Cargo.toml              # Single headless CLI definition (opt-level = "z", LTO)
├── Cargo.lock              # Locked zero-C/FFI dependency tree
├── Dockerfile              # Multi-stage static musl -> FROM scratch (65532:65532)
├── LICENSE                 # LicenseRef-PolyForm-NC-SA
├── tool-manifest.yaml      # EdgeAgentsTools manifest & 5-Action schema (v0.4.0)
├── docs/assets/badges/     # Local static SVG badges (zero external requests)
├── src/
│   ├── main.rs / lib.rs    # CLI & cli-json entrypoint and library exports
│   ├── progress.rs         # stderr NDJSON progress stream
│   ├── hunter.rs / crypto.rs / entropy.rs / fingerprint.rs / carve.rs / sha256.rs / strings.rs / json.rs
│   ├── engine/             # 5-Action dispatch, container, triage, actions, disasm_{x86,arm64,vm}, xrefs
│   └── formats/            # native/pe/elf/wasm/pyc/pyinstaller/classfile/axml/dex/zip
└── tests/                  # 7 test suites, 64 passing unit/integration/e2e/safety tests
```

</details>

<details>
<summary><code>v0.4.0</code> Highlights</summary>

- **Auto-decode pipeline**: standard, URL-safe, and unpadded Base64 plus secondary `base64+xor_1byte` crib scanning under `highlights.decodedStrings`; tightened Base64 false-positive filtering.
- **Stripped function discovery**: `scan_stripped_x86_call_targets` scans executable sections for direct `call` targets, excludes `.bss`/`.rodata` and trampolines, and estimates sizes.
- **Anti-disasm trampoline skip**: automatically skips `call + junk + add [rsp/esp], imm; ret` patterns.
- **UTF-8 strings & `xref` trimming**: supports multibyte CJK/curly-quote UTF-8 extraction and trims accidental suffix-reference prefixes.
- **Python 3.7 & 3.11**: adds Python 3.7 `.pyc`/PyInstaller (magic `3394`) and headerless `0xE3` parsing; fixes Python 3.11 `CALL` callee drift; raises tuple preview cap to 48.
- **WASM & non-UTF-8 ZIP**: adds WASM Section 10 bytecode disasm, unique-suffix fallback for non-UTF-8 ZIP entries, and `sectionBoundaryNote` on cross-section `bytes` reads.

</details>

---

## Known Limitations

- **Static-only**: no emulation, dynamic execution, or SMT solving. Use **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)** for interactive pseudocode and live debugging.
- **GHCR digest placeholder**: `runtime.image` in `tool-manifest.yaml` currently carries a `sha256:0000...0000` placeholder; build and replace it with an immutable pushed digest before production deployment (never use `:latest`).
- **Obfuscated entrypoints**: for heavily obfuscated stripped binaries, `mainCandidate` may fall back to `entry_point` (`confidence: "low"`). Combine `query(kind="functions")` with string `xrefs` to locate the real logic.
- **License status**: `LicenseRef-PolyForm-NC-SA` is a custom source-available license, **not** an OSI-approved open-source license.

---

## License

This project uses **`LicenseRef-PolyForm-NC-SA`** (see [`LICENSE`](./LICENSE)), combining the unmodified **PolyForm Noncommercial License 1.0.0** with mandatory Share-Alike terms:

- **Noncommercial only**: permitted strictly for noncommercial purposes; any commercial use requires prior written permission from the copyright holder.
- **Mandatory open-source derivatives**: any modified version, fork, derivative work, or hosted service must remain under this exact license and provide the complete corresponding source code, build scripts, and copyright notices free of charge.
- **Third-party crates**: `iced-x86`, `miniz_oxide`, and `object` are permissively licensed (MIT / Apache-2.0 / Zlib).
- **Commercial licensing & PRs**: open an Issue to request commercial permission; expect a brief CLA notice before external pull requests are merged.

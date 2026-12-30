# EdgeAgentsTools-Revkit2

**面向 [EdgeAgentsTools](https://edgetools.xyz) 的官方开源参考工具（`edgetools-revkit2-rs` v0.4.0）—— 纯 Rust、零 C/FFI、Agent-First 多格式静态二进制分析引擎。**

<p>
  <img src="./docs/assets/badges/role.svg" alt="role: official reference" height="20">
  <img src="./docs/assets/badges/version.svg" alt="release: v0.4.0" height="20">
  <img src="./docs/assets/badges/runtime.svg" alt="runtime: pure Rust / zero FFI" height="20">
  <img src="./docs/assets/badges/tests.svg" alt="tests: 64 passed" height="20">
  <img src="./docs/assets/badges/stdout.svg" alt="stdout: <= 16 KiB det." height="20">
  <img src="./docs/assets/badges/license.svg" alt="license: PolyForm-NC-SA" height="20">
</p>

**中文（当前）** · [English](./README.en.md)

[定位与分支](#定位与分支) · [设计取舍](#为什么需要它) · [架构](#架构与数据流) · [快速开始](#快速开始) · [真实输出](#真实输出示例) · [格式矩阵](#多格式支持矩阵) · [契约规范](#edgeagentstools-契约规范摘要) · [已知限制](#已知限制与工程边界) · [许可协议](#许可协议)

> [!IMPORTANT]
> 本仓库是 **[EdgeAgentsTools](https://edgetools.xyz)** 生态中的**官方开源参考工具**（`tool-manifest.yaml` 中声明为 `channel: official-open-source`），用于完整示范如何实现一个符合沙箱约束（`cli-json`、`FROM scratch`、无网、无 LLM、只读根文件系统、确定性 `<= 16 KiB` 输出）的生产级原生静态分析工具。
>
> **图形化 CTF 分支**：如果你需要面向人类交互式解题的本地桌面/Web 工作台（结构化伪代码 `F`、交互式 CFG、Win32/GDB 动态调试、解密台与 Patch），请前往同引擎延伸出的独立分支仓库 **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)**。

---

## 定位与分支

两座仓库共享同一套纯 Rust 解析与反汇编内核，但针对完全不同的执行主体（AI Agent 沙箱 vs 人类 CTFer）做了彻底解耦：

| 维度 | `EdgeAgentsTools-Revkit2`（本仓库） | [`EdgeAgentsTools-Revkit2-Studio`](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio) |
| :--- | :--- | :--- |
| **角色定位** | **官方开源参考实现**（`official-open-source`） | **图形化 CTF 分支工具**（独立扩展工作台） |
| **面向用户** | AI Agent 沙箱 / EdgeAgentsTools 调度器 / 工具开发者 | 人类 CTFer / 逆向分析人员 |
| **运行形态** | 无头 `cli-json` CLI + `FROM scratch` OCI 容器 | 本地单 EXE Web 工作台（内嵌全部前端，默认 `127.0.0.1:7878`） |
| **网络与 LLM** | `network: none` · `llm.allowGateway: false` | 100% 离线运行 · 零 AI / 零外网调用 |
| **分析边界** | 纯静态（`triage` / `disasm` / `xrefs` / `query` / `bytes`） | 静态分析 + 结构化伪代码 `F` + Win32 / WSL GDB 动态调试 + Patch |
| **输出约束** | 确定性紧凑 JSON `<= 16 KiB`，全量按需落盘 `/outputs` | 交互式四视图 UI、`.rkproj.json` 项目持久化、离线 HTML 报告导出 |
| **预编译产物** | `edgetools-revkit2-rs-v0.4.0-windows-x86_64.exe`（`1.12 MiB`） | `edgetools-revkit2-webui-v0.9.0-windows-x86_64.exe`（`2.72 MiB`） |
| **发布与下载** | [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) | 同步发布于 [Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0) |

---

## 为什么需要它

传统逆向工具（`readelf` / `objdump` / `strings` / `jadx` / `ghidra`）面向人类终端或重型桌面环境设计，直接塞进边缘 Agent 沙箱会暴露四个典型工程瓶颈：

| 沙箱痛点 | 传统工具表现 | RevKit2 的工程解法 |
| :--- | :--- | :--- |
| **Token 爆炸与低信噪比** | 无差别扫描 `.text` 伪字符串、展开大量 CRT 样板、默认吐出长 hexdump | 默认仅扫描数据段与可读 UTF-8 字符串，过滤 CRT 噪音，支持按 `tag`/`section`/`filter` 分页检索（`limit: 1..200`） |
| **反汇编失同步与多轮往返** | 简易线性扫描易被花指令吞字节；缺少坐标锚点迫使模型手算 `VA <-> RVA <-> Off` | `iced-x86` 精准解码 + 自动跳过互补 `jcc`/短跳/`call+add[rsp]+ret` 跳板；每条事实统一携带 `va`/`rva`/`off`/`sec` |
| **容器体积与冷启动失控** | 重型 JVM/Python/Ghidra 镜像动辄数百 MB，难以常驻 2 GB 边缘热池 | 仅依赖 3 个纯 Rust crate，musl 静态编译进 `FROM scratch`（非 root `65532:65532`），清单配额仅 `192 MB` |
| **硬编码主观结论误导推理** | 混合启发式猜测与原始事实，增加模型幻觉风险 | **只输出可验证的结构化事实**，剥离时间戳/耗时以保证相同输入 100% 确定性命中平台 `86400s` 缓存 |

四条核心不变量：
1. **One-Shot 优先**：`triage` 一次调用即可内联入口高置信度 `<= 60` 行反汇编与自动解码线索（`decodedStrings` / `xorDecoded`），简单目标 1 轮收敛。
2. **高内聚 5-Action**：收敛为 `triage` / `disasm` / `xrefs` / `query` / `bytes`，拒绝碎片化子命令矩阵。
3. **最多 3 层 `::` 嵌套穿透**：统一 `member` 语法穿过 ZIP / APK / JAR / PyInstaller / Fat Mach-O，零临时解压污染。
4. **严格输出预算**：`stdout` 紧凑 JSON 硬限 `16,384` 字节；超限时自动裁剪并把全量数据落盘 `/outputs`（`budget.overflowFile`）。

---

## 架构与数据流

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

## 快速开始

### 1. EdgeAgentsTools 沙箱标准调用（`cli-json`）

```bash
# 省略 input_file 时自动选择 EDGETOOLS_INPUT_DIR (/inputs) 下的唯一常规文件
echo '{}' | edgetools-revkit2-rs

# 定向反汇编、交叉引用与嵌套成员穿透（最多 3 层 ::）
echo '{"action":"disasm","target":"va:0x4014e7","max_insns":60}' | edgetools-revkit2-rs
echo '{"action":"triage","member":"lib/arm64-v8a/libnative.so"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"pyi:1","max_insns":80}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"checker.wasm","target":"verify"}' | edgetools-revkit2-rs
echo '{"action":"bytes","member":"chal.c","length":128,"transform":"raw"}' | edgetools-revkit2-rs
```

### 2. 本地 CLI 调试与验证

```bash
# 人读友好缩进输出（关闭 stderr 进度流）
edgetools-revkit2-rs --input ./sample --pretty --no-progress

# 编译、测试（64 项单元/集成/防爆/确定性测试）与发布构建
cargo test --offline --locked
cargo build --release --locked
```

### 3. 构建最简 `FROM scratch` OCI 镜像

```bash
docker build -t edgetools-revkit2-rs:0.4.0 .
```

多阶段 `Dockerfile` 基于 `rust:1.86-alpine` 进行 `x86_64-unknown-linux-musl` 全静态编译并 `strip`，最终镜像为纯 `scratch`，仅包含单个可执行文件，以非 root `65532:65532` 运行。

> Windows x86_64 预编译可执行文件（含配套 `RevKit2 Studio`）可直接从 **[Releases (`v0.4.0`)](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases/tag/v0.4.0)** 获取。

---

## 真实输出示例

以下为实跑 `edgetools-revkit2-rs --input tape --pretty --no-progress` 的完整未经改写输出（`stdoutBytes: 1795 / 16384`，`truncated: false`）：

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
<summary>查看 <code>decodedStrings</code> 自动解码字段结构（来自真实 <code>Base64 + XOR</code> 样本，内容已脱敏）</summary>

当目标含有标准/URL-safe/无填充 Base64 且解码结果不是高置信可读文本时，引擎会自动追加单字节 XOR crib 扫描并在 `highlights.decodedStrings` 输出：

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

## 多格式支持矩阵

| 格式家族 | 解析能力 | 反汇编 / 深度分析 |
| :--- | :--- | :--- |
| **PE / ELF / Mach-O (Fat)** | COFF 符号、`/N` 长节名、`.pdata`、Rich/PDB/TLS、`.NET` CLR、PLT/GOT、Go `.gopclntab`、剥离二进制直接 `call` 目标扫描 | `iced-x86` (x86/x64) + 定长 AArch64 (`adrp+add` 字符串还原)、花指令/跳板跳过、单遍线性 `xrefs` |
| **Python** | `.pyc` **3.7–3.14** 递归 Marshal（支持 3.7 无 `posonlyargcount` 与无头 `0xE3` 探测）；PyInstaller `MEI` CArchive / PYZ 流式提取 | Python **3.7–3.13** 字节码反汇编（`member: "pyi:<main>"` / `"pyz:<mod>"`） |
| **Java / Android** | `.class` 常量池/字段/方法；`.jar` `Main-Class` 自动浅析；`.apk` AXML、`classes*.dex`（035–041）、加固壳指纹、`ACC_NATIVE` JNI | JVM 字节码与 Dalvik 反汇编；`lib/*/*.so` 原生库无缝穿透 |
| **WASM / ZIP** | WASM 导入/导出/`name` 段/数据段字符串；流式 ZIP 防爆与非 UTF-8 成员唯一后缀回退匹配 | WASM Section 10 Code 段 WAT 风格反汇编；最多 3 层 `::` 递归容器穿透 |

---

## `EdgeAgentsTools` 契约规范摘要

直接映射自 [`tool-manifest.yaml`](./tool-manifest.yaml)（`apiVersion: edgetools.io/v1alpha1`）：

| 字段 | 值 | 说明 |
| :--- | :--- | :--- |
| `metadata.channel` | `official-open-source` | EdgeAgentsTools 官方开源参考工具 |
| `runtime.protocol` | `cli-json` | `stdin` JSON 请求，`stdout` 紧凑 JSON，`stderr` NDJSON 进度 |
| `runtime.keepWarm` | `false` | 无需常驻预热；冷启动轻量可控 |
| `caching.ttlSeconds` | `86400` | 确定性输出支持 24 小时结果缓存 |
| `permissions.network.mode` | `none` | 完全禁止外网访问 |
| `permissions.llm.allowGateway` | `false` | 不调用任何大模型网关 |
| `permissions.filesystem.readOnlyRoot` | `true` | 只读根文件系统，工作区挂载 `/workspace` |
| `permissions.resources` | `500m CPU` / `192 MB` / `20s` | 适合 2 GB 边缘热池并发调度 |
| `inputSchema.max_input_bytes` | `67108864`（`64 MiB`） | 单样本最大体积限制；防路径穿越与符号链接逃逸 |

---

## 深度参考

<details>
<summary>5-Action 完整接口与参数边界</summary>

| `action` | 用途 | 关键参数与边界 |
| :--- | :--- | :--- |
| **`triage`** *(默认)* | 一键全貌 + 内联 `<= 60` 行 `mainDisasm` + 自动解码 + 加密魔数快扫 | `input_file?`, `member?`, `include_main_disasm?` (`true`), `detail_level?` (`compact` \| `standard`) |
| **`disasm`** | 精准反汇编 + 轻量 CFG（x86/x64、AArch64、Python、JVM、Dalvik、WASM） | `target`, `member?`, `max_insns?` (`1..300`, 默认 `80`), `annotate_xrefs?` (`true`) |
| **`xrefs`** | 查询代码对 VA/RVA/字符串/常量/API 的引用（附 `+/-2` 上下文指令） | `target`, `member?`, `limit?` (`1..200`, 默认 `50`) |
| **`query`** | 按 `kind` 懒加载检索：`strings` \| `functions` \| `imports` \| `crypto` \| `members` | `kind`, `member?`, `filter?`, `query?`, `section?`, `tags?`, `category?`, `library?`, `include_crt?`, `include_code_sections?`, `min_len?` (`4`), `min_array_bytes?` (`16`), `limit?` (`1..200`), `offset?` |
| **`bytes`** | 读取原始字节或解码（`raw` / `xor:0xNN` / `xor:hex:<key>` / `u32_le` / `u32_be` / `base64` / `utf16le`） | `target`, `member?`, `length?` (`16..4096`, 默认 `128`), `transform?` |

</details>

<details>
<summary>核心依赖裁剪与仓库目录结构</summary>

| Crate | 版本 | 职责 | 特性裁剪 |
| :--- | :--- | :--- | :--- |
| `iced-x86` | `1.21` | x86 / x86_64 精准解码与 Intel 格式化 | `std, decoder, intel` |
| `miniz_oxide` | `0.8` | RFC 1950/1951 zlib / deflate 限额流式解压 | `with-alloc` |
| `object` | `0.36` | PE32/PE32+、ELF32/64、Mach-O 32/64/Fat 解析 | `read_core, pe, elf, macho, archive, std` |

```text
EdgeAgentsTools-Revkit2/
├── Cargo.toml              # 单 headless CLI 定义与 release 体积优化 (opt-level = "z", LTO)
├── Cargo.lock              # 锁定的零 C/FFI 纯 Rust 依赖树
├── Dockerfile              # 多阶段 musl 静态编译 -> FROM scratch (65532:65532)
├── LICENSE                 # LicenseRef-PolyForm-NC-SA
├── tool-manifest.yaml      # EdgeAgentsTools 工具契约与 5-Action Schema (v0.4.0)
├── docs/assets/badges/     # 本地静态工程风格 SVG 徽章（零外部请求）
├── src/
│   ├── main.rs / lib.rs    # CLI & cli-json 入口与库导出
│   ├── progress.rs         # stderr NDJSON 实时进度
│   ├── hunter.rs / crypto.rs / entropy.rs / fingerprint.rs / carve.rs / sha256.rs / strings.rs / json.rs
│   ├── engine/             # 5-Action 调度、container、triage、actions、disasm_{x86,arm64,vm}、xrefs
│   └── formats/            # native/pe/elf/wasm/pyc/pyinstaller/classfile/axml/dex/zip
└── tests/                  # 7 个测试文件共 64 项单元、集成、防爆、确定性与端到端测试
```

</details>

<details>
<summary><code>v0.4.0</code> 主要变更摘要</summary>

- **自动解码流水线**：支持标准 / URL-safe / 无填充 Base64 及 `base64+xor_1byte` 二次单字节 XOR crib 扫描，输出统一收敛至 `highlights.decodedStrings`；收紧 `looks_like_base64_candidate` 消除误报。
- **剥离函数发现**：新增 `scan_stripped_x86_call_targets`，从可执行节扫描直接 `call` 目标、剔除 `.bss`/`.rodata` 与跳板目标并估算大小。
- **反反汇编花指令跳过**：自动识别跳过 `call + junk + add [rsp/esp], imm; ret` 跳板。
- **UTF-8 字符串与 `xref` 精度**：支持多字节中文/日文/韩文/弯引号提取；自动裁剪误粘连的后缀引用前缀。
- **Python 3.7 & 3.11**：补齐 Python 3.7 `.pyc` / PyInstaller（magic `3394`）与无头 `0xE3` 探测；修复 Python 3.11 `CALL` callee 漂移；常量元组预览提高到 48 项。
- **WASM 与非 UTF-8 ZIP**：支持 WASM Section 10 Code 段反汇编；支持 GBK 等非 UTF-8 ZIP 成员唯一后缀回退；`bytes` 越节区读取附加 `sectionBoundaryNote`。

</details>

---

## 已知限制与工程边界

- **纯静态引擎**：不包含动态执行、模拟仿真或 SMT 求解；如需交互式动态调试与伪代码工作台，请使用 **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)**。
- **GHCR 镜像摘要占位符**：`tool-manifest.yaml` 中的 `runtime.image` 目前仍为 `sha256:0000...0000` 占位符，尚未推送到 GHCR 远端仓库；接入线上平台前请自行构建并替换为真实不可变摘要（切勿使用 `:latest`）。
- **剥离入口识别**：极少数无符号且含自定义混淆启动代码的二进制，`mainCandidate` 可能退化为 `entry_point`（confidence: `low`），此时可结合 `query(kind="functions")` 与字符串 `xrefs` 定位。
- **协议性质**：`LicenseRef-PolyForm-NC-SA` 属于自定义源码可用协议，**并非 OSI 认证的开源许可证**。

---

## 许可协议

本项目采用 **`LicenseRef-PolyForm-NC-SA`**（完整条款见 [`LICENSE`](./LICENSE)），由未经修改的 **PolyForm Noncommercial License 1.0.0** 原文与「同协议强制开源（Share-Alike）」附加条款组成：

- **禁止商业用途**：仅限非商业用途（学习、研究、个人/教育/公益等）；任何商业使用须事先获得著作权人书面授权。
- **二开必须开源**：任何基于本项目的修改版、分支、衍生作品或对外提供的服务，若分发、发布或对外开放访问，必须整体继续采用本协议，并免费公开完整对应的源代码、构建脚本与版权声明。
- **上游依赖**：`iced-x86`、`miniz_oxide`、`object` 均为宽松许可（MIT / Apache-2.0 / Zlib）。
- **商业授权与贡献**：如你有商业使用或合作需求，请在仓库提交 Issue 联系作者；提交外部 PR 前请留意后续可能补充的贡献者协议（CLA）说明。

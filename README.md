# EdgeAgentsTools-Revkit2 (`edgetools-revkit2-rs` v0.3.0)

专为 **[EdgeAgentsTools](https://github.com/jwawawawwa/EdgeAgentsTools)** 零信任沙箱平台打造的 **Agent-First 多格式静态二进制分析引擎**。

纯 Rust 静态编译（`FROM scratch`，非 Root `65532:65532`，Release 仅 **~1.1 MB**），无需网络、无需外部 C/C++ 运行时、无需重型反编译器，让 AI Agent 在 **1 次工具调用内** 高信噪比看透 PE / ELF / Mach-O / WASM、Python（`.pyc` / PyInstaller / `.pyz`）、Java（`.class` / `.jar`）与 Android（`.apk` / AXML / `.dex` / `.so`）的核心结构与入口逻辑。

---

## 1. 为什么专门为 EdgeAgentsTools 重新设计（核心思路）

传统的逆向/静态分析工具（`readelf` / `objdump` / `strings` / `jadx` / `ghidra`）是为人类工程师或重型桌面环境设计的，直接给 AI Agent 在边缘沙箱里调用有四大硬伤：

1. **Token 爆炸与低信噪比**：全量裸扫 `.text` 伪字符串、平铺数百条 CRT 样板导入、无条件吐出 hexdump，一次输出 30 KB 文本里 80%+ 都是噪音。
2. **反汇编失同步与多轮盲猜**：简陋解码器容易错位吞字节；缺乏统一地址锚点时，LLM 不得不自己手算 `VA ↔ RVA ↔ FileOffset`，反复试错消耗积分与往返延迟。
3. **重型工具塞不进边缘热池**：Ghidra / Radare2 / JADX 动辄数百 MB 镜像、冷启动慢，在 2GB RAM 边缘节点上极易 OOM。
4. **硬编码“分析意见”反而过时且有害**：现代前沿大模型推理极快，规则拼出来的自然语言建议既占 Token 又容易因误判锚定模型。

因此，`edgetools-revkit2-rs` v0.3.0 确立了四条 **Agent-First** 设计原则：

- **纯结构化事实，零废话建议**：不输出硬编码的自然语言 `advice`，只给高纯度、带坐标锚点（`va` / `rva` / `off` / `sec`）的确定性事实；仅在需要本工具特有的嵌套 `member` 调用语法时，附带至多 2 条极简 `hints`。
- **One-Shot 智能内联**：在 EdgeAgentsTools 中每次调用都涉及一次容器调度与大模型往返。`triage` 在识别到高置信度入口逻辑（如 `main`、PyInstaller 主 `.pyc`、JAR `Main-Class.main`、APK 启动 Activity 核心方法）时，自动内联 **最多 60 行带注释反汇编** + 轻量 CFG 摘要，简单目标 **1 次调用即看透**。
- **高内聚 5-Action + 3 层 `::` 穿透协议**：收敛为 `triage` / `disasm` / `xrefs` / `query` / `bytes` 5 个动作；任何压缩包、APK、JAR、PyInstaller 或 Fat Mach-O 均通过统一的 `member` 参数（支持最多 3 层 `::` 链式穿透，如 `outer.zip::inner.apk::lib/arm64-v8a/libnative.so`）无缝切入。
- **冷热分层 + 100% 确定性缓存**：`stdout` 紧凑 JSON 硬限 `<= 16 KB`（`triage` 默认 2.5–5.5 KB）且剔除所有动态时间戳/耗时，确保相同输入产生字节级一致的 `output_sha256`，在 EdgeAgentsTools `v1.1.4` 上重复查询直接 **0 积分命中缓存**；全量明细自动落盘 `/outputs` 成为可下载 `artifact_out`。

---

## 2. 整体架构

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"cli-json stdin + /inputs blob"| CLI["edgetools-revkit2-rs CLI<br/>(src/main.rs)"]
    CLI --> Req["Request & Env Resolver<br/>(src/engine/request.rs)"]
    Req --> Container["Streaming Multi-Hop Container<br/>File+Seek · 1..3 :: hops<br/>(src/engine/container.rs)"]

    Container --> Parsers["Multi-Format Parsers (src/formats/)<br/>PE/ELF/Mach-O (object) · WASM<br/>PYC/PyInstaller · Java .class/.jar<br/>Android AXML/DEX · Streaming ZIP"]
    Parsers --> Disasm["Disassemblers & Xrefs (src/engine/)<br/>iced-x86 (x86/x64) · AArch64<br/>Python 3.8-3.13 / JVM / Dalvik<br/>Single-Pass xrefs (250k cap)"]

    Disasm --> Dispatch["5-Action Dispatcher<br/>triage / disasm / xrefs / query / bytes"]
    Dispatch -->|"Compact Deterministic JSON <=16KB"| Stdout["stdout -> Agent Context"]
    Dispatch -->|"NDJSON percent + message"| Stderr["stderr -> Platform SSE Progress"]
    Dispatch -->|"Lazy Flat Files <=32"| Outputs["/outputs -> artifact_out"]
```

### 仓库目录结构

```text
edgetools-revkit2-rs/
├── Cargo.toml                  # 纯 Rust 三件套依赖与双二进制定义 (v0.3.0)
├── Cargo.lock                  # 锁定零 C/FFI 纯 Rust 依赖树
├── Dockerfile                  # 多阶段 musl 静态构建 -> FROM scratch (65532:65532)
├── tool-manifest.yaml          # EdgeAgentsTools v1.1.4 工具契约与 5-Action Schema
├── src/
│   ├── main.rs                 # Headless CLI & cli-json 入口（默认紧凑 JSON）
│   ├── lib.rs                  # 公开引擎导出（完整保留 GUI 兼容层）
│   ├── progress.rs             # 对齐平台 docker.go 的 stderr NDJSON 实时进度汇报
│   ├── crypto.rs               # AES/SHA/MD5/CRC32 + TEA/SM4/RC4/魔改 Base64/静态数组扫描
│   ├── engine/
│   │   ├── mod.rs              # 5-Action 统一调度、16 KB 预算裁剪与 lazy /outputs 落盘
│   │   ├── request.rs          # 5-Action 请求解析、统一 AddressRef 与 /inputs 自动探测
│   │   ├── model.rs            # 跨格式统一中间模型（Section/Symbol/Import/String/Disasm）
│   │   ├── container.rs        # 最多 3 层 :: 嵌套穿透引擎与累计解压预算控制
│   │   ├── triage.rs           # One-Shot triage、CRT/框架降噪与 <=60 行主逻辑内联反汇编
│   │   ├── actions.rs          # disasm / xrefs / query(5 kinds) / bytes 实现
│   │   ├── disasm_x86.rs       # iced-x86 解码、内联符号/IAT/PLT/字符串注释、main 定位与 CFG
│   │   ├── disasm_arm64.rs     # 纯 Rust 定长 AArch64 解码与 adrp+add 字符串还原
│   │   ├── disasm_vm.rs        # Python 3.8-3.13 (含 INLINE_CACHE) / JVM / Dalvik 反汇编
│   │   └── xrefs.rs            # 单遍线性交叉引用索引（O(1) 滑动窗口附 +/-2 上下文）
│   ├── formats/
│   │   ├── native.rs           # 基于 object 的 PE/ELF/Mach-O(Fat) 深度解析 + CLR/PDB/Rich/PLT/Go
│   │   ├── wasm.rs             # WASM 导入/导出/name 段/数据段字符串
│   │   ├── pyc.rs              # Python 3.8-3.14 递归 Marshal 解析器（防 FLAG_REF 环路）
│   │   ├── pyinstaller.rs      # File+Seek 流式 MEI CArchive/PYZ 解析与主脚本提取
│   │   ├── classfile.rs        # Java .class 常量池/字段/方法/Code（与 Fat Mach-O 精确消歧）
│   │   ├── axml.rs             # Android 二进制 AndroidManifest.xml (AXML) 解析器
│   │   ├── dex.rs              # Android DEX 035-041 解析、框架降噪与 ACC_NATIVE JNI 识别
│   │   └── zip.rs              # File+Seek 流式 ZIP/APK/JAR 解析、防爆解压与加固壳指纹
│   └── bin/
│       └── gui.rs              # 独立本地 Web 工作台（v0.2 兼容，完全解耦不打进容器）
├── tests/                      # 58 项单元、集成、防爆、确定性与端到端黄金测试
└── docs/superpowers/           # v0.3.0 架构设计文档与分阶段实施计划
```

---

## 3. 核心技术选型与安全护栏

### 3.1 纯 Rust 零 C 依赖三件套

为了兼顾工业级解析精度、`FROM scratch` 极小静态体积（~1.1 MB）与无 C/FFI 供应链风险，仅引入 3 个纯 Rust crate：

| Crate | 职责 | 特性裁剪 |
| :--- | :--- | :--- |
| **`iced-x86` `1.21`** | x86 / x86_64 100% 精准指令解码与 Intel 格式化，彻底消除反汇编失同步 | `default-features = false`, `["std", "decoder", "intel"]` |
| **`miniz_oxide` `0.8`** | RFC 1950/1951 zlib 与 raw deflate 限额流式解压（ZIP/JAR/APK/PyInstaller） | `default-features = false`, `["with-alloc"]` |
| **`object` `0.36`** | PE32/PE32+、ELF32/64、Mach-O 32/64/Fat 工业级格式与符号解析 | `default-features = false`, `["read_core", "pe", "elf", "macho", "archive", "std"]` |

其余核心（JSON 解析/序列化、SHA-256、熵值计算、AArch64 解码、Python Marshal & 字节码反汇编、Java `.class`/JVM、Android AXML/DEX/Dalvik、PyInstaller CArchive、流式 ZIP EOCD）全部由纯 Rust `std` 实现。

### 3.2 多格式支持矩阵

| 目标类别 | 解析深度 | 字节码 / 指令反汇编与穿透 |
| :--- | :--- | :--- |
| **PE32 / PE32+** | `ImageBase`、COFF 符号表、`/N` 长节名（`.debug_*`）、`.pdata` 函数边界、Rich Header、PDB、TLS、`.NET` CLR (`BSJB`/`#Strings`/`#US`)、MinGW 未对齐 ILT 兼容、消除 COFF 假 Overlay | `iced-x86` x86/x64 精准反汇编 + 自动 `main` 定位 + `xrefs` |
| **ELF32 / ELF64** | `.symtab`/`.dynsym` (VA+size)、`.rela.plt`/`.plt` 映射、`PT_INTERP`、`DT_SONAME`、NX/PIE/RELRO/Canary、Go `.gopclntab` v1.18/1.20+ | `iced-x86` + AArch64 (`adrp+add` 字符串还原) + `xrefs` |
| **Mach-O / Fat** | `LC_SEGMENT_64`、`LC_MAIN`、`LC_LOAD_DYLIB`、`LC_SYMTAB`、代码签名与 PIE | `member: "slice:arm64"` / `"slice:x86_64"` 切换架构切片 |
| **Python** | `.pyc` 3.8–3.14 递归 Marshal（`CodeObject`/`co_consts`/`co_names`/`co_varnames`）；PyInstaller `MEI` v20/v21 CArchive/PYZ 识别与自动浅析主脚本 | Python **3.8–3.13** 含精确 `INLINE_CACHE_ENTRIES` 跳过表反汇编（3.14 优雅降级）；`member: "pyi:<main>"` / `"pyz:<mod>"` |
| **Java** | `.class` 常量池/字段/方法（`0xCAFEBABE` 与 Fat Mach-O 消歧）；`.jar` 解析 `MANIFEST.MF` `Main-Class` 并自动浅析主类 | JVM 全常用指令反汇编（内联常量池字符串/方法/字段注释）；`member: "com/pkg/Main.class"` |
| **Android** | `.apk` 二进制 `AndroidManifest.xml`（包名/权限/导出组件/启动 Activity）、常见加固壳指纹；`classes*.dex` 过滤框架命名空间提取自有类与 `ACC_NATIVE` JNI | Dalvik 16-bit 字节码反汇编；`member: "classes.dex"` 或 `member: "lib/arm64-v8a/libxxx.so"`（支持 3 层 `::` 嵌套） |
| **WASM / ZIP** | WASM 导入/导出/`name` 段/数据段字符串；流式 ZIP 安全清单 | 统一 `member` 穿透任意内部成员 |

### 3.3 零信任沙箱与防 OOM 护栏

- **流式容器读取**：对 ZIP / APK / JAR / PYZ 与 PyInstaller 采用 `std::fs::File + Seek` 只读尾部目录（EOCD / MEI TOC），按需解压单个成员，避免 64 MiB 大 APK 整包入内存再叠加解压触发 OOM。
- **防爆与防放大限额**：单输入上限 `64 MiB`；单成员解压硬限 `32 MiB`（`miniz_oxide` 限额解压立即熔断 Zip Bomb）；单次调用累计解压上限 `48 MiB`（合法超大多 DEX APK 触发优雅降级警告，绝不误杀）；DEX/AXML 字符串池累计解码上限 `16 MiB`（防偏移别名 OOM 放大）；Marshal 递归深度 `32` / 节点数 `16,384`；`xrefs` 单遍扫描上限 `250,000` 指令；路径穿越（`..`、前导 `/`、NUL、软链）全面拦截。
- **确定性与预算控制**：`stdout` 硬限 `16,384 bytes`（超限渐进裁剪并标注 `budget.truncated: true`，全量落盘 `/outputs/<action>_full.json`）；零动态耗时字段确保 100% 确定性缓存。

---

## 4. 5-Action 接口与 EdgeAgentsTools `v1.1.4` 协同

### 4.1 动作总览（`cli-json`）

`input_file` 在 EdgeAgentsTools 平台上**可选**（当 `/inputs` 仅挂载单个 Blob 时自动选中）。所有地址参数统一支持 `"va:0x..."`、`"rva:0x..."`、`"off:0x..."` 或符号/方法名（如 `"main"`、`"com/pkg/Main.check"`）。

| `action` | 用途 | 关键参数 |
| :--- | :--- | :--- |
| **`triage`** *(默认)* | 一键全貌概览 + 自动内联 ≤60 行 `mainDisasm` + 毫秒级加密魔数快扫 + 极简 `member` 语法提示 | `input_file?`, `member?`, `include_main_disasm?`, `detail_level?` |
| **`disasm`** | 精准反汇编 + 轻量 CFG（支持 x86/x64、AArch64、Python、JVM、Dalvik） | `target`, `member?`, `max_insns?` (≤300), `annotate_xrefs?` |
| **`xrefs`** | 查代码对指定 VA/RVA/字符串/常量/API 的引用（附前后 2 条上下文指令） | `target`, `member?`, `limit?` |
| **`query`** | 按 `kind` 检索过滤：`strings` \| `functions` \| `imports` \| `crypto`（含深度 XOR 与静态数组）\| `members` | `kind`, `member?`, `filter?`, `query?`, `section?`, `category?`, `include_crt?`, `limit?`, `offset?` |
| **`bytes`** | 按需读取任意地址原始字节或解码（`raw` / `xor:0xNN` / `u32_le` / `u32_be` / `base64` / `utf16le`） | `target`, `member?`, `length?` (16..4096), `transform?` |

### 4.2 平台 `v1.1.4` 深度适配

- **环境变量自动衔接**：自动识别 `EDGETOOLS_INPUT_DIR`（`/inputs`）与 `EDGETOOLS_OUTPUT_DIR`（`/outputs`）。
- **Lazy 产物落盘**：`triage` 写入 `triage_full.json`、`audit.json`（及按需 `symbols.json`、`pyi_main.pyc`）；非 `triage` 轻量动作仅写 `audit.json`（仅在 stdout 截断时落盘 `<action>_full.json`），零额外开销。
- **SSE 实时进度**：`stderr` 输出 `{"type":"progress","stage":"...","percent":N,"elapsedMs":M,"message":"..."}`，与 `edgetools-platform/internal/runner/docker.go` 无缝对齐。
- **配额与缓存**：`tool-manifest.yaml` 配置 `permissions.resources: 500m CPU / 192 MB RAM / 20s timeout` 与 `caching.ttlSeconds: 86400`，在 2GB RAM 边缘节点上可高并发运行且重复查询 0 积分命中缓存。

---

## 5. 快速使用与构建

### CLI / `cli-json` 调用示例

```bash
# 1) EdgeAgentsTools 容器标准调用（自动探测 /inputs 单文件，结果落盘 /outputs）
echo '{}' | edgetools-revkit2-rs

# 2) 本地一键 triage（紧凑 JSON，默认内联 <=60 行 main 反汇编）
edgetools-revkit2-rs --input ./sample.exe --pretty

# 3) 穿透 APK 内嵌原生库或 DEX
echo '{"action":"triage","member":"lib/arm64-v8a/libnative.so"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"classes.dex","target":"com.demo.MainActivity.check"}' | edgetools-revkit2-rs

# 4) 穿透 PyInstaller 主脚本或 2 层嵌套 ZIP
echo '{"action":"disasm","member":"pyi:main","target":"<module>"}' | edgetools-revkit2-rs
echo '{"action":"query","kind":"crypto","member":"outer.zip::inner.bin"}' | edgetools-revkit2-rs
```

### 本地编译、测试与构建 `FROM scratch` OCI 镜像

```bash
# 运行全部 58 项单元 / 集成 / E2E 测试
cargo test

# 编译 Release 双二进制（headless CLI ~1.1 MB + 本地 Web GUI ~334 KB）
cargo build --release --bins

# 构建 EdgeAgentsTools 非 Root scratch 容器镜像
docker build -t edgetools-revkit2-rs:0.3.0 .
```

> **本地独立 Web GUI（可选）**：`edgetools-revkit2-gui --port 7878` 或 `edgetools-revkit2-gui --export-html ./sample.bin ./report.html`（保持独立编译，不进入容器镜像）。

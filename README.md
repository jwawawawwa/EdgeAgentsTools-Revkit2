# EdgeAgentsTools-Revkit2 (`edgetools-revkit2-rs` v0.3.0)

专为 **[EdgeAgentsTools](https://github.com/jwawawawwa/EdgeAgentsTools)** 零信任边缘沙箱平台打造的 **Agent-First 多格式静态二进制分析引擎**。

本仓库严格遵循**极简交付原则**：仅包含给 EdgeAgentsTools 平台运行的纯 Rust Headless 引擎源码、契约清单与 `FROM scratch` 构建脚本（不含 GUI 或冗余开发文档；独立本地 Web GUI 工作台已作为可选附件单独发布在 [GitHub Releases](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases)）。

---

## 1. EdgeAgentsTools 平台框架与极简交付原则

**EdgeAgentsTools** 是一个面向外部 AI Agent 的零信任工具调度与边缘算力平台，由三层组成：

```mermaid
flowchart TB
    subgraph Client["外部 AI Agent 层"]
        A["Claude / Cursor / MCP / MQP v1 Client"]
    end

    subgraph CP["EdgeAgentsTools Control Plane (Go)"]
        Auth["认证与原子积分账本<br/>(预扣 / 实结 / 0 积分缓存)"]
        Reg["不可变 OCI @sha256 契约注册表<br/>(tool-manifest.yaml)"]
        Blob["零信任内容寻址 Blob / Artifact 仓<br/>(SHA-256 去重)"]
        Hub["EventHub / SSE 实时进度 + 长轮询调度"]
    end

    subgraph Edge["EdgeNode 边缘执行节点 (NAT 穿透 · 2GB RAM 热池)"]
        SB["Zero-Trust OCI Sandbox (FROM scratch)<br/>USER 65532:65532 · --read-only · --network=none<br/>仅含单二进制 /usr/local/bin/edgetools-revkit2-rs (~1.1MB)"]
    end

    A -->|"MCP Streamable HTTP / MQP v1 (:8443/udp)"| Auth
    Auth --> Reg
    A -->|"上传待分析样本"| Blob
    Reg --> Hub
    Hub -->|"下发任务 + 挂载 /inputs (RO) & /outputs (RW)"| SB
    SB -->|"stdout: 紧凑确定性 JSON <=16KB"| Hub
    SB -->|"stderr: NDJSON percent + message"| Hub
    SB -->|"artifact_out: /outputs 扁平文件"| Blob
    Hub -->|"SSE 进度 + 结果 + resource_link"| A
```

### 提交到平台的“最简交付”机制
向 EdgeAgentsTools 平台发布工具时，**绝不上传完整 Git 仓库、源码或 GUI**，平台只需要两样最小产物：
1. **单文件 `FROM scratch` OCI 镜像（固定 `@sha256` 摘要）**：由本仓 [Dockerfile](Dockerfile) 多阶段静态编译，最终镜像里**只有 1 个 ~1.1 MB 的静态可执行文件** `/usr/local/bin/edgetools-revkit2-rs`——无操作系统、无 Shell、无 `.git`、无源码、无测试、无 GUI，以非 Root `65532:65532` + 只读根文件系统 + 断网运行。
2. **契约声明文件 [tool-manifest.yaml](tool-manifest.yaml)**：声明 `cli-json` 协议、资源配额（`500m CPU / 192 MB RAM / 20s`）、缓存策略（`ttlSeconds: 86400`）与 5-Action `inputSchema`。

---

## 2. 为什么专门为 AI Agent 重新设计（核心思路）

传统静态分析工具（`readelf` / `objdump` / `strings` / `jadx` / `ghidra`）面向人类或重型桌面环境，直接接入边缘 Agent 沙箱存在四大痛点：
- **Token 爆炸与低信噪比**：无差别扫描 `.text` 伪字符串、展开数百条 CRT 样板导入、默认吐 hexdump，一次输出 27 KB 里 80%+ 是噪音；
- **反汇编失同步与多轮往返**：手写迷你解码器易错位吞字节；缺少坐标锚点迫使 LLM 手算 `VA ↔ RVA ↔ FileOffset`，反复调用消耗延迟与积分；
- **重型引擎放不进 2GB 边缘热池**：Ghidra / Radare2 / JADX 镜像动辄数百 MB，冷启动慢且高并发易 OOM；
- **硬编码“分析意见”过时且易误导**：现代前沿大模型推理极快，规则拼接的自然语言建议既费 Token 又容易产生错误锚定。

因此 `v0.3.0` 确立了四条 **Agent-First** 设计原则：
1. **纯结构化事实，零废话建议**：不输出硬编码自然语言 `advice`，只给带统一坐标（`va` / `rva` / `off` / `sec`）的高纯度事实；仅在存在本工具特有的嵌套 `member` 语法时附带至多 2 条极简 `hints`。
2. **One-Shot 智能内联**：`triage` 识别到高置信度入口逻辑（如 `main`、PyInstaller 主 `.pyc`、JAR `Main-Class.main`、APK 启动 Activity 核心方法）时，自动内联 **≤60 行带注释反汇编 + 轻量 CFG 摘要**，简单目标 **1 次调用直接看透**。
3. **高内聚 5-Action + 3 层 `::` 穿透**：收敛为 `triage` / `disasm` / `xrefs` / `query` / `bytes` 5 个动作；任何压缩包、APK、JAR、PyInstaller 或 Fat Mach-O 均通过统一 `member` 参数（支持最多 3 层 `::` 链式穿透）无缝切入。
4. **冷热分层 + 100% 确定性缓存**：`stdout` 紧凑 JSON 硬限 `<= 16 KB`（典型 `triage` 2.5–5.5 KB）且剥离动态时间戳/耗时，保证相同输入产生完全一致的 `output_sha256`，在 EdgeAgentsTools 上重复查询直接 **0 积分命中缓存**；全量数据按需落盘 `/outputs`。

---

## 3. 引擎架构与仓库目录

```mermaid
flowchart LR
    In["stdin cli-json + /inputs"] --> Req["request.rs<br/>5-Action & AddressRef"]
    Req --> Cont["container.rs<br/>File+Seek · 1..3 :: Hops"]
    Cont --> Fmt["formats/<br/>PE/ELF/Mach-O · WASM<br/>PYC/PyInstaller · .class/.jar<br/>APK AXML/DEX · Streaming ZIP"]
    Fmt --> Core["engine/<br/>iced-x86 · AArch64<br/>Python/JVM/Dalvik VM Disasm<br/>Single-Pass xrefs (250k cap)"]
    Core --> Out["stdout <=16KB (Deterministic)<br/>stderr NDJSON (SSE Progress)<br/>/outputs (Lazy Artifacts <=32)"]
```

```text
EdgeAgentsTools-Revkit2/
├── Cargo.toml              # 纯 Rust 三件套依赖与单 headless CLI 定义 (v0.3.0)
├── Cargo.lock              # 锁定零 C/FFI 纯 Rust 依赖树
├── Dockerfile              # 多阶段 musl 静态编译 -> FROM scratch (65532:65532)
├── tool-manifest.yaml      # EdgeAgentsTools v1.1.4 工具契约与 5-Action Schema
├── src/
│   ├── main.rs             # Headless CLI & cli-json 入口（默认紧凑 JSON）
│   ├── lib.rs              # 核心库导出
│   ├── progress.rs         # 对齐平台 docker.go 的 stderr NDJSON 实时进度
│   ├── crypto.rs           # AES/SHA/MD5/CRC32 + TEA/SM4/RC4/魔改 Base64/静态数组扫描
│   ├── engine/
│   │   ├── mod.rs          # 5-Action 调度、16 KB 预算裁剪与 lazy /outputs 落盘
│   │   ├── request.rs      # 请求解析、统一 AddressRef 与 /inputs 自动探测
│   │   ├── model.rs        # 跨格式统一中间模型
│   │   ├── container.rs    # 最多 3 层 :: 嵌套穿透引擎与累计解压预算控制
│   │   ├── triage.rs       # One-Shot triage、CRT/框架降噪与 <=60 行主逻辑内联反汇编
│   │   ├── actions.rs      # disasm / xrefs / query(5 kinds) / bytes 实现
│   │   ├── disasm_x86.rs   # iced-x86 解码、内联符号/IAT/PLT/字符串注释、main 定位与 CFG
│   │   ├── disasm_arm64.rs # 纯 Rust 定长 AArch64 解码与 adrp+add 字符串还原
│   │   ├── disasm_vm.rs    # Python 3.8-3.13 (含 INLINE_CACHE) / JVM / Dalvik 反汇编
│   │   └── xrefs.rs        # 单遍线性交叉引用索引（O(1) 滑动窗口 +/-2 上下文）
│   └── formats/
│       ├── native.rs       # 基于 object 的 PE/ELF/Mach-O(Fat) 深度解析 + CLR/PDB/Rich/PLT/Go
│       ├── wasm.rs         # WASM 导入/导出/name 段/数据段字符串
│       ├── pyc.rs          # Python 3.8-3.14 递归 Marshal 解析（防 FLAG_REF 环路）
│       ├── pyinstaller.rs  # File+Seek 流式 MEI CArchive/PYZ 解析与主脚本提取
│       ├── classfile.rs    # Java .class 常量池/字段/方法/Code（与 Fat Mach-O 消歧）
│       ├── axml.rs         # Android 二进制 AndroidManifest.xml (AXML) 解析
│       ├── dex.rs          # Android DEX 035-041 解析、框架降噪与 ACC_NATIVE JNI 识别
│       └── zip.rs          # File+Seek 流式 ZIP/APK/JAR 解析、防爆解压与加固壳指纹
└── tests/                  # 58 项单元、集成、防爆、确定性与端到端黄金测试
```

---

## 4. 核心技术栈与安全护栏

### 纯 Rust 零 C 依赖三件套
| Crate | 职责 | 特性裁剪 |
| :--- | :--- | :--- |
| **`iced-x86` `1.21`** | x86 / x86_64 100% 精准解码与 Intel 格式化，彻底消除反汇编失同步 | `std, decoder, intel` |
| **`miniz_oxide` `0.8`** | RFC 1950/1951 zlib / deflate 限额流式解压（ZIP/JAR/APK/PyInstaller） | `with-alloc` |
| **`object` `0.36`** | PE32/PE32+、ELF32/64、Mach-O 32/64/Fat 工业级格式与符号解析 | `read_core, pe, elf, macho, archive, std` |

### 多格式支持矩阵
- **原生 PE / ELF / Mach-O (Fat)**：COFF 符号表、`/N` 长节名（`.debug_*`）、`.pdata` 函数边界、Rich/PDB/TLS、`.NET` CLR (`#Strings`/`#US`)、MinGW 未对齐 ILT 兼容、ELF PLT/GOT、Go `.gopclntab` v1.18/1.20+、`iced-x86` + AArch64 (`adrp+add`) 反汇编与单遍 `xrefs`。
- **Python**：`.pyc` 3.8–3.14 递归 Marshal 解析；Python **3.8–3.13** 精确 `INLINE_CACHE_ENTRIES` 字节码反汇编（3.14 优雅降级）；PyInstaller `MEI` CArchive/PYZ 流式识别与自动浅析主脚本（`member: "pyi:<main>"` / `"pyz:<mod>"`）。
- **Java**：`.class` 完整常量池与 JVM 字节码反汇编；`.jar` 自动解析 `MANIFEST.MF` `Main-Class` 并浅析主类（`member: "com/pkg/Main.class"`）。
- **Android**：`.apk` 二进制 `AndroidManifest.xml` (AXML) 解析、加固壳指纹；`classes*.dex` 框架降噪与 `ACC_NATIVE` JNI 提取 + Dalvik 16-bit 反汇编；`member: "classes.dex"` 或 `"lib/arm64-v8a/libxxx.so"` 无缝穿透。
- **WASM / ZIP**：WASM `name` 段与数据段字符串；流式 ZIP 安全清单与最多 3 层 `::` 嵌套穿透。

### 防 OOM / 防爆护栏
- **流式容器读取**：ZIP / APK / JAR / PYZ / PyInstaller 采用 `File + Seek` 按需解压，64 MiB 大 APK 不全量入内存；
- **严格配额熔断**：单输入 `<= 64 MiB`，单成员解压 `<= 32 MiB`（`miniz_oxide` 限额立即熔断 Zip Bomb），单次累计解压 `<= 48 MiB`（合法多 DEX APK 优雅降级告警不误杀），DEX/AXML 字符串池累计解码 `<= 16 MiB`（防偏移别名 OOM 放大），Marshal 深度 `32` / 节点 `16,384`，`xrefs` 上限 `250,000` 指令，路径穿越与软链全面拦截。

---

## 5. 5-Action 接口与快速使用

| `action` | 用途 | 关键参数 |
| :--- | :--- | :--- |
| **`triage`** *(默认)* | 一键全貌 + 内联 ≤60 行 `mainDisasm` + 毫秒级加密魔数快扫 + 极简 `member` 提示 | `input_file?`, `member?`, `include_main_disasm?`, `detail_level?` |
| **`disasm`** | 精准反汇编 + 轻量 CFG（x86/x64、AArch64、Python、JVM、Dalvik） | `target`, `member?`, `max_insns?` (≤300), `annotate_xrefs?` |
| **`xrefs`** | 查代码对指定 VA/RVA/字符串/常量/API 的引用（附 +/-2 上下文指令） | `target`, `member?`, `limit?` |
| **`query`** | 按 `kind` 检索：`strings` \| `functions` \| `imports` \| `crypto` \| `members` | `kind`, `member?`, `filter?`, `query?`, `section?`, `category?`, `include_crt?`, `limit?`, `offset?` |
| **`bytes`** | 按需读原始字节或解码（`raw` / `xor:0xNN` / `u32_le` / `u32_be` / `base64` / `utf16le`） | `target`, `member?`, `length?` (16..4096), `transform?` |

```bash
# EdgeAgentsTools 沙箱标准调用（自动选中 /inputs 单文件，产物写入 /outputs）
echo '{}' | edgetools-revkit2-rs

# 本地一键 triage
edgetools-revkit2-rs --input ./sample.exe --pretty

# 穿透 APK 内嵌原生库 / DEX / PyInstaller / 嵌套 ZIP
echo '{"action":"triage","member":"lib/arm64-v8a/libnative.so"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"classes.dex","target":"com.demo.MainActivity.check"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"pyi:main","target":"<module>"}' | edgetools-revkit2-rs

# 编译、测试与构建最简 FROM scratch OCI 镜像
cargo test
cargo build --release
docker build -t edgetools-revkit2-rs:0.3.0 .
```

> **需要本地图形化工作台？** 请前往 [GitHub Releases](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases) 下载独立的 `edgetools-revkit2-gui` 可执行文件及使用说明。

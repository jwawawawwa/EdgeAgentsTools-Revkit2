# EdgeAgentsTools-Revkit2 (`edgetools-revkit2-rs` v0.4.0)

专为 **[EdgeAgentsTools](https://edgetools.xyz)** 打造的 **Agent-First 多格式静态二进制分析引擎**。

本仓库仅包含纯 Rust Headless 引擎源码、契约清单与 `FROM scratch` 构建脚本。配套离线本地 Web 工作台已独立开源在 **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)**（便携 EXE 同步发布在 [GitHub Releases](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases)）。

> **开源/源码可用协议**：[`LicenseRef-PolyForm-NC-SA`](./LICENSE) — 基于 **PolyForm Noncommercial License 1.0.0** 并附加同协议强制开源条款：**禁止任何商业用途**；**任何二开、修改版、分支或对外服务必须沿用本协议并免费公开完整源码**。

---

## 1. 为什么专门为 AI Agent 重新设计

传统静态分析工具（`readelf` / `objdump` / `strings` / `jadx` / `ghidra`）面向人类或重型桌面环境，直接接入边缘 Agent 沙箱存在四大痛点：
- **Token 爆炸与低信噪比**：无差别扫描 `.text` 伪字符串、展开数百条 CRT 样板导入、默认吐 hexdump，输出里大量噪音；
- **反汇编失同步与多轮往返**：简易解码器易错位吞字节；缺少坐标锚点迫使 LLM 手算 `VA ↔ RVA ↔ FileOffset`；
- **重型引擎放不进 2GB 边缘热池**：Ghidra / Radare2 / JADX 镜像动辄数百 MB，冷启动慢且高并发易 OOM；
- **硬编码“分析意见”容易误导**：只输出高纯度结构化事实更省 Token、更利于模型推理。

核心设计原则：
1. **纯结构化事实，统一坐标**（`va` / `rva` / `off` / `sec`），仅在嵌套 `member` 语法需要时给极简 `hints`。
2. **One-Shot 智能内联**：`triage` 自动内联高置信度入口逻辑 **≤60 行带注释反汇编 + 轻量 CFG**，并附自动解码线索（`decodedStrings` / `xorDecoded`），简单目标 1 次调用看穿。
3. **高内聚 5-Action + 3 层 `::` 穿透**：收敛为 `triage` / `disasm` / `xrefs` / `query` / `bytes`；压缩包、APK、JAR、PyInstaller、Fat Mach-O 均可通过 `member`（最多 3 层 `::`）无缝切入。
4. **冷热分层 + 100% 确定性缓存**：`stdout` 紧凑 JSON 硬限 `<= 16 KiB` 且剥离动态时间戳/耗时，相同输入确定性命中缓存；全量数据按需落盘 `/outputs`。

---

## 2. `v0.4.0` 主要升级

- **自动解码流水线（Base64 / URL-safe / 无填充 / `Base64+XOR`）**：`triage` 统一输出 `highlights.decodedStrings`；支持标准及 URL-safe Base64（允许缺 `=` 填充），解码后若非高置信可读文本则自动追加单字节 XOR crib 扫描（如直接解出 `Base64(XOR(flag, key))`）；收紧 `looks_like_base64_candidate`，消除 `PDBOpenValidate5`、`====` 等误报。
- **引擎级剥离二进制函数发现**：新增 `scan_stripped_x86_call_targets`，无符号/`.pdata` 的 PE/ELF x86/x64 自动从可执行节扫描直接 `call` 目标，剔除 `.bss`/`.rodata` 数据符号与跳板目标，按目标节区归属并估算大小。
- **反反汇编花指令 / 跳板自动跳过**：自动跳过互补 `jcc`、短 `jmp` 以及 `call $+1+k; <junk>; add [rsp/esp], imm; ret; <junk>` 跳板并标注恢复地址。
- **字符串 `xref` 前缀裁剪 + 可读 UTF-8 提取**：命中后缀引用时自动裁剪误粘连的可打印表尾字节并同步 `va`/`offset`/`tag`/`str_map`；支持中文/日文/韩文/弯引号等合法 UTF-8 文本提取，不再于多字节处截断。
- **Python 3.7 `.pyc` / PyInstaller & Python 3.11 修正**：覆盖 Python **3.7–3.14**（支持 3.7 无 `posonlyargcount` 布局与无头 `0xE3` marshal 代码对象探测）；修复 Python 3.11 二元运算后的 `CALL` callee 漂移；常量元组预览上限提高到 48 项。
- **WASM 核心字节码反汇编**：解析 Code 段（Section 10），`action="disasm"` 输出 WAT 风格反汇编（含局部变量、`block`/`loop`/`if`/`else`/`end`、`call`/`call_indirect`、`local.*`、`i32`/`i64` 等）。
- **GBK / 非 UTF-8 ZIP 成员访问**：支持唯一 basename/后缀回退匹配（例如 `--member chal.c`）。
- **边界与归属加固**：`bytes` 跨节区读取附加 `sectionBoundaryNote`；零长度 CRT 存根（如 `frame_dummy`）不再吞噬相邻静态函数；统一拒绝信封 `build_rejected_envelope`。

---

## 3. 架构与目录

```mermaid
flowchart LR
    In["stdin cli-json + /inputs"] --> Req["request.rs<br/>5-Action & AddressRef"]
    Req --> Cont["container.rs<br/>File+Seek · 1..3 :: Hops"]
    Cont --> Fmt["formats/<br/>PE/ELF/Mach-O · WASM(Code)<br/>PYC 3.7-3.14/PyInstaller<br/>.class/.jar · APK AXML/DEX · ZIP"]
    Fmt --> Core["engine/<br/>iced-x86 · AArch64<br/>Python/JVM/Dalvik/WASM Disasm<br/>Single-Pass xrefs · Auto-Decode"]
    Core --> Out["stdout <=16KB (Deterministic)<br/>stderr NDJSON (SSE Progress)<br/>/outputs (Lazy Artifacts <=32)"]
```

```text
EdgeAgentsTools-Revkit2/
├── Cargo.toml              # 纯 Rust 三件套依赖与单 headless CLI 定义 (v0.4.0)
├── Cargo.lock              # 锁定零 C/FFI 纯 Rust 依赖树
├── Dockerfile              # 多阶段 musl 静态编译 -> FROM scratch (65532:65532)
├── LICENSE                 # LicenseRef-PolyForm-NC-SA（禁商用 + 二开必须开源）
├── tool-manifest.yaml      # EdgeAgentsTools 工具契约与 5-Action Schema (v0.4.0)
├── src/
│   ├── main.rs             # Headless CLI & cli-json 入口（默认紧凑 JSON）
│   ├── lib.rs              # 核心库导出
│   ├── progress.rs         # 对齐平台 docker.go 的 stderr NDJSON 实时进度
│   ├── hunter.rs           # Base64/URL-safe/Base64+XOR/Hex/ROT13 与单字节 XOR 猎手
│   ├── crypto.rs           # AES/SHA/MD5/CRC32 + TEA/SM4/RC4/魔改 Base64/静态数组扫描
│   ├── engine/
│   │   ├── mod.rs          # 5-Action 调度、16 KB 预算裁剪与 lazy /outputs 落盘
│   │   ├── request.rs      # 请求解析、统一 AddressRef 与 /inputs 自动探测
│   │   ├── model.rs        # 跨格式统一中间模型
│   │   ├── container.rs    # 最多 3 层 :: 穿透引擎（含非 UTF-8 ZIP 唯一后缀匹配）
│   │   ├── triage.rs       # One-Shot triage、UTF-8 字符串、xref 前缀裁剪、decodedStrings
│   │   ├── actions.rs      # disasm / xrefs / query(5 kinds) / bytes（含越界提示）
│   │   ├── disasm_x86.rs   # iced-x86 解码、花指令/跳板自动跳过、剥离函数扫描、main 定位
│   │   ├── disasm_arm64.rs # 纯 Rust 定长 AArch64 解码与 adrp+add 字符串还原
│   │   ├── disasm_vm.rs    # Python 3.7-3.13 / JVM / Dalvik / WASM 反汇编
│   │   └── xrefs.rs        # 单遍线性交叉引用索引（O(1) 滑动窗口 +/-2 上下文）
│   └── formats/
│       ├── native.rs       # 基于 object 的 PE/ELF/Mach-O(Fat) 解析 + CLR/PDB/Rich/PLT/Go
│       ├── wasm.rs         # WASM 导入/导出/name 段/Code 段/数据段字符串
│       ├── pyc.rs          # Python 3.7-3.14 递归 Marshal 解析（支持无头 0xE3）
│       ├── pyinstaller.rs  # File+Seek 流式 MEI CArchive/PYZ 解析与主脚本提取
│       ├── classfile.rs    # Java .class 常量池/字段/方法/Code
│       ├── axml.rs         # Android 二进制 AndroidManifest.xml (AXML) 解析
│       ├── dex.rs          # Android DEX 035-041 解析、框架降噪与 ACC_NATIVE JNI 识别
│       └── zip.rs          # File+Seek 流式 ZIP/APK/JAR 解析、防爆解压与加固壳指纹
└── tests/                  # 64 项单元、集成、防爆、确定性与端到端测试
```

---

## 4. 核心依赖与多格式矩阵

| Crate | 职责 | 特性裁剪 |
| :--- | :--- | :--- |
| **`iced-x86` `1.21`** | x86 / x86_64 精准解码与 Intel 格式化 | `std, decoder, intel` |
| **`miniz_oxide` `0.8`** | RFC 1950/1951 zlib / deflate 限额流式解压 | `with-alloc` |
| **`object` `0.36`** | PE32/PE32+、ELF32/64、Mach-O 32/64/Fat 格式与符号解析 | `read_core, pe, elf, macho, archive, std` |

- **原生 PE / ELF / Mach-O (Fat)**：COFF 符号、`/N` 长节名、`.pdata`、Rich/PDB/TLS、`.NET` CLR、PLT/GOT、Go `.gopclntab`、剥离函数 `call_target` 扫描、`iced-x86` + AArch64 (`adrp+add`) 反汇编与单遍 `xrefs`。
- **Python**：`.pyc` **3.7–3.14** 递归 Marshal 与无头 `0xE3` 解析；Python **3.7–3.13** 字节码反汇编；PyInstaller `MEI` CArchive/PYZ 流式提取（`member: "pyi:<main>"` / `"pyz:<mod>"`）。
- **Java / Android**：`.class` JVM 字节码反汇编、`.jar` `Main-Class` 自动浅析；`.apk` AXML/加固壳指纹/`classes*.dex` Dalvik 反汇编/`lib/*/*.so` 原生库穿透。
- **WASM / ZIP**：WASM 导入/导出/`name` 段/数据段与核心字节码反汇编；流式 ZIP 防爆与最多 3 层 `::` 嵌套穿透。

---

## 5. 5-Action 接口与快速使用

| `action` | 用途 | 关键参数 |
| :--- | :--- | :--- |
| **`triage`** *(默认)* | 一键全貌 + 内联 ≤60 行 `mainDisasm` + 自动解码（Base64/`Base64+XOR`/Hex/ROT13/XOR） + 加密魔数快扫 | `input_file?`, `member?`, `include_main_disasm?`, `detail_level?` |
| **`disasm`** | 精准反汇编 + 轻量 CFG（x86/x64、AArch64、Python、JVM、Dalvik、WASM） | `target`, `member?`, `max_insns?` (≤300), `annotate_xrefs?` |
| **`xrefs`** | 查代码对指定 VA/RVA/字符串/常量/API 的引用（附 +/-2 上下文指令） | `target`, `member?`, `limit?` |
| **`query`** | 按 `kind` 检索：`strings` \| `functions` \| `imports` \| `crypto` \| `members` | `kind`, `member?`, `filter?`, `query?`, `section?`, `category?`, `include_crt?`, `limit?`, `offset?` |
| **`bytes`** | 按需读原始字节或解码（`raw` / `xor:0xNN` / `xor:hex:...` / `u32_le` / `u32_be` / `base64` / `utf16le`） | `target`, `member?`, `length?` (16..4096), `transform?` |

```bash
# EdgeAgentsTools 沙箱标准调用
echo '{}' | edgetools-revkit2-rs

# 本地一键 triage（含 Base64 / Base64+XOR / 单字节 XOR 自动解码）
edgetools-revkit2-rs --input ./sample.exe --pretty

# 穿透 APK / PyInstaller / WASM / 非 UTF-8 ZIP
echo '{"action":"triage","member":"lib/arm64-v8a/libnative.so"}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"pyi:1","max_insns":80}' | edgetools-revkit2-rs
echo '{"action":"disasm","member":"checker.wasm","target":"verify"}' | edgetools-revkit2-rs
echo '{"action":"bytes","member":"chal.c","length":128}' | edgetools-revkit2-rs

# 编译、测试与构建最简 FROM scratch OCI 镜像
cargo test
cargo build --release
docker build -t edgetools-revkit2-rs:0.4.0 .
```

> 便携 Windows 可执行文件请见 **[Releases](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2/releases)**；本地可视化逆向工作台源码请见 **[EdgeAgentsTools-Revkit2-Studio](https://github.com/jwawawawwa/EdgeAgentsTools-Revkit2-Studio)**。

---

## 6. 许可协议

本项目采用 **`LicenseRef-PolyForm-NC-SA`**（见 [LICENSE](./LICENSE)）：基于 **PolyForm Noncommercial License 1.0.0** 原文并附加同协议强制开源条款：
- **禁止商用**：仅限非商业用途（学习、研究、个人/教育/公益等）；任何商业使用须事先获得作者书面授权。
- **二开必须开源**：任何修改版、分支、衍生作品或对外提供的服务，必须继续整体采用本协议，并免费公开完整对应的源代码、构建脚本与版权声明。

> 注：本项目依赖的 `iced-x86`、`miniz_oxide`、`object` 均为宽松许可（MIT / Apache-2.0 / Zlib）。

//! Compiler / Language / Packer fingerprinting and Anti-Debug / Anti-VM / Sensitive API profiling.

use std::collections::BTreeSet;

use crate::formats::{FormatInfo, SectionInfo};

#[derive(Debug, Clone)]
pub struct FingerprintReport {
    pub compilers_and_languages: Vec<String>,
    pub packers: Vec<String>,
    pub has_stack_canary: Option<bool>,
    pub api_risks: Vec<ApiRiskHit>,
}

#[derive(Debug, Clone)]
pub struct ApiRiskHit {
    pub category: String,
    pub severity: String,
    pub api: String,
    pub source: String,
}

struct ApiRule {
    category: &'static str,
    severity: &'static str,
    needle: &'static str,
}

const API_RULES: &[ApiRule] = &[
    // Anti-Debug
    ApiRule { category: "anti_debug", severity: "high", needle: "ptrace" },
    ApiRule { category: "anti_debug", severity: "high", needle: "IsDebuggerPresent" },
    ApiRule { category: "anti_debug", severity: "high", needle: "CheckRemoteDebuggerPresent" },
    ApiRule { category: "anti_debug", severity: "high", needle: "NtQueryInformationProcess" },
    ApiRule { category: "anti_debug", severity: "medium", needle: "OutputDebugStringA" },
    ApiRule { category: "anti_debug", severity: "medium", needle: "OutputDebugStringW" },
    ApiRule { category: "anti_debug", severity: "high", needle: "NtSetInformationThread" },
    ApiRule { category: "anti_debug", severity: "medium", needle: "DbgBreakPoint" },
    // Anti-VM
    ApiRule { category: "anti_vm", severity: "medium", needle: "VBoxGuest" },
    ApiRule { category: "anti_vm", severity: "medium", needle: "VMware" },
    ApiRule { category: "anti_vm", severity: "medium", needle: "VirtualBox" },
    ApiRule { category: "anti_vm", severity: "medium", needle: "SbieDll.dll" },
    // Dynamic loading / Injection / Execution
    ApiRule { category: "injection_exec", severity: "high", needle: "VirtualProtect" },
    ApiRule { category: "injection_exec", severity: "high", needle: "VirtualAllocEx" },
    ApiRule { category: "injection_exec", severity: "high", needle: "WriteProcessMemory" },
    ApiRule { category: "injection_exec", severity: "high", needle: "CreateRemoteThread" },
    ApiRule { category: "injection_exec", severity: "high", needle: "NtUnmapViewOfSection" },
    ApiRule { category: "injection_exec", severity: "high", needle: "mprotect" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "dlopen" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "dlsym" },
    ApiRule { category: "injection_exec", severity: "high", needle: "execve" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "WinExec" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "ShellExecuteA" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "ShellExecuteW" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "CreateProcessA" },
    ApiRule { category: "injection_exec", severity: "medium", needle: "CreateProcessW" },
    // Network APIs
    ApiRule { category: "network_io", severity: "medium", needle: "WSAStartup" },
    ApiRule { category: "network_io", severity: "medium", needle: "InternetOpenA" },
    ApiRule { category: "network_io", severity: "medium", needle: "InternetOpenW" },
    ApiRule { category: "network_io", severity: "medium", needle: "HttpSendRequestA" },
    ApiRule { category: "network_io", severity: "medium", needle: "HttpSendRequestW" },
    ApiRule { category: "network_io", severity: "high", needle: "URLDownloadToFileA" },
    ApiRule { category: "network_io", severity: "high", needle: "URLDownloadToFileW" },
    // Crypto APIs
    ApiRule { category: "crypto_api", severity: "low", needle: "CryptEncrypt" },
    ApiRule { category: "crypto_api", severity: "low", needle: "CryptDecrypt" },
    ApiRule { category: "crypto_api", severity: "low", needle: "BCryptEncrypt" },
    ApiRule { category: "crypto_api", severity: "low", needle: "BCryptDecrypt" },
    ApiRule { category: "crypto_api", severity: "low", needle: "EVP_EncryptInit" },
];

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut pos = 0usize;
    while pos <= limit {
        let Some(rel) = haystack[pos..=limit].iter().position(|&b| b == first) else {
            return false;
        };
        let idx = pos + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        pos = idx + 1;
    }
    false
}

pub fn fingerprint_binary(
    data: &[u8],
    format: &FormatInfo,
    sections: &[SectionInfo],
) -> FingerprintReport {
    let mut langs = BTreeSet::new();
    let mut packers = BTreeSet::new();

    // 1. Section-name based signals
    for s in sections {
        let low = s.name.to_ascii_lowercase();
        if low.starts_with("upx") {
            packers.insert("UPX".to_string());
        } else if low == ".aspack" || low == ".adata" {
            packers.insert("ASPack".to_string());
        } else if low.starts_with(".vmp") {
            packers.insert("VMProtect".to_string());
        } else if low == ".themida" {
            packers.insert("Themida".to_string());
        } else if low.starts_with(".mpress") {
            packers.insert("MPRESS".to_string());
        } else if low == ".gopclntab" || low == ".go.buildinfo" {
            langs.insert("Go".to_string());
        }
    }

    // 2. Byte-signature based compiler/language/packer signals
    if contains_bytes(data, b"UPX!") || contains_bytes(data, b"UPX0") {
        packers.insert("UPX".to_string());
    }
    if contains_bytes(data, b"MEI\x0c\x0b\x0a\x0b\x0e")
        || contains_bytes(data, b"pyi-windows-manifest-filename")
        || contains_bytes(data, b"PYZ\x00")
    {
        packers.insert("PyInstaller".to_string());
        langs.insert("Python (PyInstaller)".to_string());
    }
    if contains_bytes(data, b"\xff Go buildinf:")
        || contains_bytes(data, b"runtime.main")
        || contains_bytes(data, b"go.buildid")
    {
        langs.insert("Go".to_string());
    }
    if contains_bytes(data, b"rustc/")
        || contains_bytes(data, b"panicked at")
        || contains_bytes(data, b"core::panicking")
    {
        langs.insert("Rust".to_string());
    }
    if contains_bytes(data, b"mscoree.dll")
        || contains_bytes(data, b"_CorExeMain")
        || contains_bytes(data, b"BSJB\x01\x00")
    {
        langs.insert(".NET CLR".to_string());
    }
    if contains_bytes(data, b"GCC: (") {
        langs.insert("GCC".to_string());
    }
    if contains_bytes(data, b"clang version ") || contains_bytes(data, b"Apple clang") {
        langs.insert("Clang".to_string());
    }
    if format.kind == "PE"
        && (contains_bytes(data, b"Rich")
            || contains_bytes(data, b"VCRUNTIME140")
            || contains_bytes(data, b"Microsoft Visual C++"))
    {
        langs.insert("MSVC".to_string());
    }
    if format.kind == "PYC" {
        langs.insert("Python Bytecode".to_string());
    }

    // 3. Stack canary check for ELF / PE
    let has_stack_canary = match format.kind.as_str() {
        "ELF" => Some(
            format
                .imports
                .iter()
                .any(|i| i.symbol == "__stack_chk_fail" || i.symbol == "__stack_chk_guard")
                || format
                    .symbols
                    .iter()
                    .any(|s| s == "__stack_chk_fail" || s == "__stack_chk_guard")
                || contains_bytes(data, b"__stack_chk_fail"),
        ),
        "PE" => Some(
            contains_bytes(data, b"__security_cookie")
                || contains_bytes(data, b"__security_check_cookie"),
        ),
        _ => None,
    };

    // 4. Anti-Debug / Anti-VM / Sensitive API Profiling
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    for imp in &format.imports {
        for rule in API_RULES {
            if imp.symbol.eq_ignore_ascii_case(rule.needle)
                || imp.library.eq_ignore_ascii_case(rule.needle)
            {
                let key = (rule.category, rule.needle);
                if seen.insert(key) {
                    hits.push(ApiRiskHit {
                        category: rule.category.to_string(),
                        severity: rule.severity.to_string(),
                        api: rule.needle.to_string(),
                        source: format!("import:{}", imp.library),
                    });
                }
            }
        }
        // Also catch POSIX `system` only in exact import/symbol match (avoid noisy string false positives)
        if imp.symbol == "system" && seen.insert(("injection_exec", "system")) {
            hits.push(ApiRiskHit {
                category: "injection_exec".to_string(),
                severity: "medium".to_string(),
                api: "system".to_string(),
                source: format!("import:{}", imp.library),
            });
        }
    }

    for sym in &format.symbols {
        for rule in API_RULES {
            if sym == rule.needle && seen.insert((rule.category, rule.needle)) {
                hits.push(ApiRiskHit {
                    category: rule.category.to_string(),
                    severity: rule.severity.to_string(),
                    api: rule.needle.to_string(),
                    source: "symbol".to_string(),
                });
            }
        }
    }

    // Scan raw binary for high-signal API / VM strings not present in static IAT (e.g. dynamically resolved)
    for rule in API_RULES {
        let key = (rule.category, rule.needle);
        if seen.contains(&key) {
            continue;
        }
        // Only scan distinctive names (>= 7 chars) in raw bytes to avoid false positives
        if rule.needle.len() >= 7 && contains_bytes(data, rule.needle.as_bytes()) {
            seen.insert(key);
            hits.push(ApiRiskHit {
                category: rule.category.to_string(),
                severity: rule.severity.to_string(),
                api: rule.needle.to_string(),
                source: "string".to_string(),
            });
        }
    }

    // Detect x86 `rdtsc` opcode (0x0f 0x31) inside executable code sections when anti-debug is relevant
    if matches!(format.architecture.as_str(), "x86" | "x86_64") {
        let mut rdtsc_count = 0usize;
        for s in sections {
            if s.permissions.contains('x') {
                let start = s.offset as usize;
                let end = start.saturating_add(s.size as usize).min(data.len());
                if start < end {
                    let slice = &data[start..end];
                    for w in slice.windows(2) {
                        if w == [0x0f, 0x31] {
                            rdtsc_count += 1;
                            if rdtsc_count >= 1 {
                                break;
                            }
                        }
                    }
                }
            }
            if rdtsc_count >= 1 {
                break;
            }
        }
        if rdtsc_count > 0 && seen.insert(("anti_debug", "rdtsc")) {
            hits.push(ApiRiskHit {
                category: "anti_debug".to_string(),
                severity: "low".to_string(),
                api: "rdtsc".to_string(),
                source: "opcode:0f31".to_string(),
            });
        }
    }

    hits.sort_by(|a, b| a.category.cmp(&b.category).then(a.api.cmp(&b.api)));

    FingerprintReport {
        compilers_and_languages: langs.into_iter().collect(),
        packers: packers.into_iter().collect(),
        has_stack_canary,
        api_risks: hits,
    }
}

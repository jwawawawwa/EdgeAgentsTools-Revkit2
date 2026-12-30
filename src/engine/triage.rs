//! One-shot `triage` pipeline, shared target inspection, section-aware smart strings, and risk analysis.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek};

use iced_x86::{Decoder, DecoderOptions, Mnemonic};

use crate::crypto::{scan_extended_crypto, ExtendedCryptoHit};
use crate::engine::container::ResolvedPayload;
use crate::engine::disasm_arm64::disasm_arm64_window;
use crate::engine::disasm_vm::{disasm_dalvik_code, disasm_jvm_method, disasm_python_code};
use crate::engine::disasm_x86::{detect_x86_main_candidate, disasm_x86_window};
use crate::engine::model::{
    CfgSummary, DisasmResult, RichImport, RichSection, RichString, RichSymbol, SyntaxHint,
};
use crate::engine::request::{
    ActionRequest, DEFAULT_TRIAGE_INLINE_INSNS, MAX_MEMBER_DECOMPRESS_BYTES,
    MAX_TOTAL_DECOMPRESS_BYTES, MAX_XREF_SCAN_INSNS,
};
use crate::engine::xrefs::{build_xref_index, XrefIndex};
use crate::entropy::shannon_entropy;
use crate::formats::axml::{parse_axml, AxmlManifest};
use crate::formats::classfile::{is_java_class, parse_class_rich, ClassRichInfo, JavaMethodInfo};
use crate::formats::dex::{
    is_dex_magic, parse_dex_rich, read_dex_method_insns, DexMethodRef, DexRichInfo,
};
use crate::formats::native::{
    is_fat_macho, list_fat_slices, offset_to_va, parse_native_rich, va_to_offset, MachoFatSlice,
    NativeRichInfo,
};
use crate::formats::pyc::{is_pyc_magic, parse_headerless_pyc_code, parse_pyc_rich, PyCodeObject, PycRichInfo};
use crate::formats::pyinstaller::{
    detect_and_parse_pyinstaller, extract_pyi_entry, list_pyz_modules, PyiRichInfo,
};
use crate::formats::wasm::{parse_wasm, parse_wasm_rich, WasmRichInfo};
use crate::formats::zip::{
    detect_apk_packers, extract_apk_dex_files_budgeted, extract_zip_member_streaming,
    parse_jar_manifest, read_zip_directory_streaming, ZipEntryMeta,
};
use crate::hunter::{hunt_patterns, DecodedHit};
use crate::json::JsonValue;
use crate::progress::ProgressReporter;
use crate::sha256::{sha256_hex, Sha256};

const MAX_STRING_PREVIEW: usize = 140;
const MAX_TRIAGE_STRINGS: usize = 12;
const MAX_TRIAGE_CRYPTO: usize = 24;
const MAX_PY_COLLECT_CODES: usize = 512;

/// Parsed high-level target representation shared across `triage` and drill-down actions.
pub(crate) enum InspectedTarget {
    Native {
        info: NativeRichInfo,
        data: Vec<u8>,
        is_fat: bool,
        fat_slices: Vec<MachoFatSlice>,
    },
    Wasm {
        rich: WasmRichInfo,
        sections: Vec<RichSection>,
        data: Vec<u8>,
    },
    Pyc {
        rich: PycRichInfo,
        data: Vec<u8>,
    },
    PyInstaller {
        info: PyiRichInfo,
        main_pyc_name: Option<String>,
        main_pyc_bytes: Option<Vec<u8>>,
        main_pyc_rich: Option<PycRichInfo>,
        pyz_modules: Option<(bool, Vec<String>)>,
    },
    Pyz {
        encrypted: bool,
        modules: Vec<String>,
    },
    Class {
        rich: ClassRichInfo,
        data: Vec<u8>,
    },
    Jar {
        entries: Vec<ZipEntryMeta>,
        main_class: Option<String>,
        user_classes: Vec<String>,
        total_class_count: usize,
        inspected_class_entry: Option<String>,
        inspected_class: Option<ClassRichInfo>,
        warnings: Vec<String>,
    },
    Apk {
        entries: Vec<ZipEntryMeta>,
        manifest: Option<AxmlManifest>,
        dexes: Vec<(String, Vec<u8>, DexRichInfo)>,
        packers: Vec<String>,
        native_libs: Vec<String>,
        warnings: Vec<String>,
    },
    Dex {
        rich: DexRichInfo,
        data: Vec<u8>,
    },
    Zip {
        entries: Vec<ZipEntryMeta>,
    },
    Raw {
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct MainCandidate {
    pub va: u64,
    pub confidence: String,
    pub reason: String,
    pub symbol: Option<String>,
}

pub(crate) struct TriageOutput {
    pub report: JsonValue,
    pub symbols_artifact: Option<JsonValue>,
    pub pyi_main_pyc: Option<Vec<u8>>,
    pub input_sha256: String,
}

#[inline]
pub(crate) fn hex_u64(v: u64) -> String {
    format!("0x{:x}", v)
}

fn push_member_chain(tgt: &mut Vec<(&'static str, JsonValue)>, payload: &ResolvedPayload) {
    if !payload.member_chain.is_empty() {
        tgt.push((
            "memberChain",
            JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
        ));
    }
}

pub(crate) fn compute_payload_sha256(payload: &ResolvedPayload) -> Result<(String, u64), String> {
    if !payload.data.is_empty() || payload.container_kind.is_none() {
        return Ok((sha256_hex(&payload.data), payload.data.len() as u64));
    }
    let path = payload
        .source_file_path
        .as_deref()
        .ok_or_else(|| "missing source file path for streaming container hash".to_string())?;
    let mut file = File::open(path)
        .map_err(|e| format!("failed opening '{}' for sha256: {}", path.display(), e))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("failed stating '{}': {}", path.display(), e))?
        .len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed reading '{}' for sha256: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize_hex(), file_len))
}

fn is_jar_lib_class(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "META-INF/",
        "java/",
        "javax/",
        "sun/",
        "com/sun/",
        "jdk/",
        "org/apache/",
        "com/google/",
        "kotlin/",
        "kotlinx/",
        "org/jetbrains/",
        "org/slf4j/",
        "ch/qos/",
    ];
    name == "module-info.class" || PREFIXES.iter().any(|p| name.starts_with(p))
}

fn inspect_zip_stream<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    extract_auto_members: bool,
) -> Result<InspectedTarget, String> {
    let entries = read_zip_directory_streaming(reader, file_len)?;
    let has_axml = entries.iter().any(|e| e.name == "AndroidManifest.xml");
    let has_dex = entries.iter().any(|e| {
        e.name == "classes.dex" || (e.name.starts_with("classes") && e.name.ends_with(".dex"))
    });

    if has_axml || has_dex {
        let mut warnings = Vec::new();
        let packers = detect_apk_packers(&entries);
        let mut native_libs: Vec<String> = entries
            .iter()
            .filter(|e| {
                let norm = e.name.replace('\\', "/");
                norm.starts_with("lib/") && norm.ends_with(".so")
            })
            .map(|e| e.name.replace('\\', "/"))
            .collect();
        native_libs.sort();

        if !extract_auto_members {
            return Ok(InspectedTarget::Apk {
                entries,
                manifest: None,
                dexes: Vec::new(),
                packers,
                native_libs,
                warnings,
            });
        }

        let manifest = if let Some(m_entry) = entries.iter().find(|e| e.name == "AndroidManifest.xml")
        {
            match extract_zip_member_streaming(reader, m_entry, MAX_MEMBER_DECOMPRESS_BYTES) {
                Ok(axml_bytes) => match parse_axml(&axml_bytes) {
                    Some(m) => {
                        warnings.extend(m.warnings.clone());
                        Some(m)
                    }
                    None => {
                        warnings.push("AndroidManifest.xml present but failed AXML parsing".into());
                        None
                    }
                },
                Err(err) => {
                    warnings.push(format!("Failed extracting AndroidManifest.xml: {}", err));
                    None
                }
            }
        } else {
            None
        };

        let app_pkg = manifest.as_ref().and_then(|m| m.package.as_deref());
        let (raw_dexes, dex_warnings) =
            extract_apk_dex_files_budgeted(reader, &entries, MAX_TOTAL_DECOMPRESS_BYTES);
        warnings.extend(dex_warnings);

        let mut dexes = Vec::with_capacity(raw_dexes.len());
        for (dex_name, dex_bytes) in raw_dexes {
            if let Some(rich) = parse_dex_rich(&dex_bytes, app_pkg) {
                warnings.extend(rich.warnings.clone());
                dexes.push((dex_name, dex_bytes, rich));
            } else {
                warnings.push(format!("Skipped malformed DEX '{}'", dex_name));
            }
        }

        return Ok(InspectedTarget::Apk {
            entries,
            manifest,
            dexes,
            packers,
            native_libs,
            warnings,
        });
    }

    let has_jar_manifest = entries
        .iter()
        .any(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"));
    let class_entries: Vec<&ZipEntryMeta> = entries
        .iter()
        .filter(|e| e.name.ends_with(".class") && !e.unsafe_path)
        .collect();

    if has_jar_manifest || !class_entries.is_empty() {
        let mut warnings = Vec::new();
        let mut main_class = None;
        if let Some(mf_entry) = entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
        {
            if let Ok(mf_bytes) =
                extract_zip_member_streaming(reader, mf_entry, MAX_MEMBER_DECOMPRESS_BYTES)
            {
                main_class = parse_jar_manifest(&mf_bytes).0;
            }
        }

        let user_classes: Vec<String> = class_entries
            .iter()
            .filter(|e| !is_jar_lib_class(&e.name))
            .map(|e| e.name.clone())
            .collect();

        let target_entry: Option<&ZipEntryMeta> = main_class
            .as_deref()
            .and_then(|mc| {
                let wanted = format!("{}.class", mc.replace('.', "/"));
                entries.iter().find(|e| e.name == wanted)
            })
            .or_else(|| {
                class_entries
                    .iter()
                    .copied()
                    .find(|e| !is_jar_lib_class(&e.name) && !e.name.contains('$'))
            })
            .or_else(|| class_entries.first().copied());

        let (inspected_class_entry, inspected_class) = if extract_auto_members {
            if let Some(entry) = target_entry {
                match extract_zip_member_streaming(reader, entry, MAX_MEMBER_DECOMPRESS_BYTES) {
                    Ok(cls_bytes) => {
                        let parsed = parse_class_rich(&cls_bytes);
                        if let Some(ref c) = parsed {
                            warnings.extend(c.warnings.clone());
                        }
                        (Some(entry.name.clone()), parsed)
                    }
                    Err(e) => {
                        warnings.push(format!("Failed extracting JAR class '{}': {}", entry.name, e));
                        (Some(entry.name.clone()), None)
                    }
                }
            } else {
                (None, None)
            }
        } else {
            (target_entry.map(|e| e.name.clone()), None)
        };

        return Ok(InspectedTarget::Jar {
            total_class_count: class_entries.len(),
            entries,
            main_class,
            user_classes,
            inspected_class_entry,
            inspected_class,
            warnings,
        });
    }

    Ok(InspectedTarget::Zip { entries })
}

fn inspect_pyinstaller_stream<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    extract_auto_members: bool,
) -> Result<InspectedTarget, String> {
    let info = detect_and_parse_pyinstaller(reader, file_len)
        .ok_or_else(|| "failed parsing PyInstaller CArchive cookie/TOC".to_string())?;
    let mut main_pyc_name = None;
    let mut main_pyc_bytes = None;
    let mut main_pyc_rich = None;
    let mut pyz_modules = None;

    if extract_auto_members {
        if let Some(main_name) = info.main_scripts.first().cloned() {
            if let Ok(bytes) = extract_pyi_entry(reader, &info, &main_name, MAX_MEMBER_DECOMPRESS_BYTES)
            {
                main_pyc_rich = parse_pyc_rich(&bytes)
                    .or_else(|| parse_headerless_pyc_code(&bytes, None));
                main_pyc_bytes = Some(bytes);
                main_pyc_name = Some(main_name);
            }
        }
        if !info.encrypted_pyz {
            if let Some(ref pyz_name) = info.pyz_archive {
                if let Ok(pyz_bytes) =
                    extract_pyi_entry(reader, &info, pyz_name, MAX_MEMBER_DECOMPRESS_BYTES)
                {
                    if let Ok((enc, mods)) = list_pyz_modules(&pyz_bytes) {
                        pyz_modules = Some((enc, mods));
                    }
                }
            }
        }
    }

    Ok(InspectedTarget::PyInstaller {
        info,
        main_pyc_name,
        main_pyc_bytes,
        main_pyc_rich,
        pyz_modules,
    })
}

pub(crate) fn inspect_target(
    payload: &ResolvedPayload,
    max_input_bytes: u64,
    extract_auto_members: bool,
) -> Result<InspectedTarget, String> {
    if let Some(ref ckind) = payload.container_kind {
        let path = payload
            .source_file_path
            .as_deref()
            .ok_or_else(|| "missing file path for streaming container".to_string())?;
        let mut file = File::open(path)
            .map_err(|e| format!("failed opening '{}': {}", path.display(), e))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("failed stating '{}': {}", path.display(), e))?
            .len();

        return match ckind.as_str() {
            "ZIP" => inspect_zip_stream(&mut file, file_len, extract_auto_members),
            "PyInstaller" => inspect_pyinstaller_stream(&mut file, file_len, extract_auto_members),
            "PYZ" => {
                if file_len > max_input_bytes {
                    return Err(format!(
                        "PYZ file ({} bytes) exceeds max_input_bytes ({} bytes)",
                        file_len, max_input_bytes
                    ));
                }
                let mut data = Vec::with_capacity(file_len as usize);
                file.read_to_end(&mut data)
                    .map_err(|e| format!("failed reading PYZ file: {}", e))?;
                let (encrypted, modules) = list_pyz_modules(&data)?;
                Ok(InspectedTarget::Pyz {
                    encrypted,
                    modules,
                })
            }
            other => Err(format!("unsupported streaming container kind '{}'", other)),
        };
    }

    let data = &payload.data;
    if is_fat_macho(data) {
        let fat_slices = list_fat_slices(data);
        if let Some(info) = parse_native_rich(data) {
            return Ok(InspectedTarget::Native {
                info,
                data: data.clone(),
                is_fat: true,
                fat_slices,
            });
        }
    }

    if is_java_class(data) {
        if let Some(rich) = parse_class_rich(data) {
            return Ok(InspectedTarget::Class {
                rich,
                data: data.clone(),
            });
        }
    }

    if is_dex_magic(data) {
        if let Some(rich) = parse_dex_rich(data, None) {
            return Ok(InspectedTarget::Dex {
                rich,
                data: data.clone(),
            });
        }
    }

    if data.len() >= 8 && &data[0..4] == b"\x00asm" {
        if let Some(rich) = parse_wasm_rich(data) {
            let parsed = parse_wasm(data);
            let sections = parsed
                .sections
                .into_iter()
                .map(|s| {
                    let is_code = s.permissions.contains('x');
                    RichSection {
                        name: s.name,
                        va: s.virtual_address,
                        rva: s.virtual_address,
                        offset: s.offset,
                        size: s.size,
                        virtual_size: s.virtual_size,
                        permissions: s.permissions,
                        entropy: shannon_entropy(
                            data.get(s.offset as usize..(s.offset + s.size) as usize)
                                .unwrap_or(&[]),
                        ),
                        is_code,
                        is_debug: false,
                    }
                })
                .collect();
            return Ok(InspectedTarget::Wasm {
                rich,
                sections,
                data: data.clone(),
            });
        }
    }

    if is_pyc_magic(data) {
        if let Some(rich) = parse_pyc_rich(data) {
            return Ok(InspectedTarget::Pyc {
                rich,
                data: data.clone(),
            });
        }
    }

    if let Some(rich) = parse_headerless_pyc_code(data, None) {
        return Ok(InspectedTarget::Pyc {
            rich,
            data: data.clone(),
        });
    }

    if data.len() >= 12 && &data[0..4] == b"PYZ\x00" {
        if let Ok((encrypted, modules)) = list_pyz_modules(data) {
            return Ok(InspectedTarget::Pyz {
                encrypted,
                modules,
            });
        }
    }

    if data.len() >= 4
        && (&data[0..4] == b"PK\x03\x04"
            || &data[0..4] == b"PK\x05\x06"
            || &data[0..4] == b"PK\x07\x08")
    {
        let mut cur = Cursor::new(data.as_slice());
        if let Ok(t) = inspect_zip_stream(&mut cur, data.len() as u64, extract_auto_members) {
            return Ok(t);
        }
    }

    {
        let mut cur = Cursor::new(data.as_slice());
        if detect_and_parse_pyinstaller(&mut cur, data.len() as u64).is_some() {
            if let Ok(t) =
                inspect_pyinstaller_stream(&mut cur, data.len() as u64, extract_auto_members)
            {
                return Ok(t);
            }
        }
    }

    if let Some(info) = parse_native_rich(data) {
        return Ok(InspectedTarget::Native {
            info,
            data: data.clone(),
            is_fat: false,
            fat_slices: Vec::new(),
        });
    }

    Ok(InspectedTarget::Raw { data: data.clone() })
}

// ============================================================================
// Section-Aware Smart Strings, Compiler Path Filtering & Tagging
// ============================================================================

pub(crate) fn is_compiler_boilerplate_path(raw: &str) -> bool {
    let norm = raw.trim().replace('\\', "/").to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "msys64",
        "msys32",
        "/crossdev/",
        "winpthreads",
        "mingw-w64",
        "mingw64",
        "mingw32",
        "/mingw/",
        "/usr/include",
        "/usr/lib/",
        "/usr/src/",
        "/usr/local/include",
        "/usr/local/go/src",
        "rust/library/",
        "/rustc/",
        "/.cargo/registry",
        "/.rustup/",
        "libstdc++",
        "libgcc",
        "/gcc/",
        "program files/microsoft visual studio",
        "program files (x86)/microsoft visual studio",
        "windows kits",
        "/vctools/",
        "/ucrt/",
        "android-ndk",
        "/ndk-bundle/",
        "../libgcc",
        "../../../src/gcc",
        "pseudo-reloc.c",
        "tlssup.c",
        "crt2.c",
        "crtexe.c",
        "gccmain.c",
        "cygming",
        "mingw_helpers.c",
        "natstart.c",
        "pesect.c",
        "wildcard.c",
        "charmax.c",
        "gs_support.c",
        "xtxtmode.c",
        "binmode.c",
        "cinitexe.c",
        "conftest.",
    ];
    PATTERNS.iter().any(|p| norm.contains(p))
}

fn looks_like_file_path(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 || trimmed.len() > 260 {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("http://")
        || low.contains("https://")
        || low.contains("ftp://")
        || low.starts_with("hkey_")
        || low.starts_with("hklm\\")
        || low.starts_with("hkcu\\")
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let has_win_drive =
        bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/');
    let has_unix_abs = trimmed.starts_with('/') && trimmed[1..].contains('/');
    let has_rel_src = (trimmed.contains('/') || trimmed.contains('\\'))
        && !trimmed.contains(' ')
        && (low.ends_with(".c")
            || low.ends_with(".cc")
            || low.ends_with(".cpp")
            || low.ends_with(".cxx")
            || low.ends_with(".h")
            || low.ends_with(".hpp")
            || low.ends_with(".rs")
            || low.ends_with(".go")
            || low.ends_with(".py")
            || low.ends_with(".java")
            || low.ends_with(".kt")
            || low.ends_with(".pdb"));
    has_win_drive || has_unix_abs || has_rel_src
}

fn is_plausible_user_source_path(s: &str) -> bool {
    let trimmed = s.trim();
    if !looks_like_file_path(trimmed) || is_compiler_boilerplate_path(trimmed) {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    let has_src_ext = [
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py", ".java", ".kt", ".pdb",
        ".asm", ".s",
    ]
    .iter()
    .any(|ext| low.ends_with(ext));
    let has_user_root = low.contains("\\users\\")
        || low.contains("/users/")
        || low.starts_with("/home/")
        || low.starts_with("/workspace/")
        || low.starts_with("/work/")
        || low.contains(":\\work\\")
        || low.contains(":/work/");
    has_src_ext || has_user_root
}

pub(crate) fn is_boilerplate_string(s: &str) -> bool {
    let trimmed = s.trim();
    if is_compiler_boilerplate_path(trimmed) {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    const NOISE: &[&str] = &[
        "mingw-w64 runtime",
        "pseudo relocation",
        "virtualquery failed",
        "virtualprotect failed",
        "has no image-section",
        "argument domain error",
        "argument singularity",
        "overflow range error",
        "the result is too small to be represented",
        "total loss of significance",
        "partial loss of significance",
        "gcc: (",
        "clang version ",
        "apple clang",
        "__cxxabiv1",
        "n10__cxxabiv1",
        "n9__gnu_cxx",
        "basic_string",
        "terminate called",
        "pure virtual method called",
        "deleted virtual method called",
        "microsoft visual c++",
        "__security_cookie",
        "http://gcc.gnu.org",
        "https://gcc.gnu.org",
        "http://www.w3.org",
        "https://www.w3.org",
        "http://schemas.android.com",
        "http://schemas.microsoft.com",
    ];
    if NOISE.iter().any(|p| low.contains(p)) {
        return true;
    }
    if trimmed.starts_with("_Z") && !trimmed.contains(' ') && trimmed.len() >= 6 {
        return true;
    }
    false
}

fn has_printf_format(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'%' {
            if bytes[i + 1] == b'%' {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && matches!(bytes[j], b'+' | b'-' | b' ' | b'#' | b'0') {
                j += 1;
            }
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.' || bytes[j] == b'*') {
                j += 1;
            }
            if j + 1 < bytes.len()
                && ((bytes[j] == b'l' && bytes[j + 1] == b'l')
                    || (bytes[j] == b'h' && bytes[j + 1] == b'h'))
            {
                j += 2;
            } else if j < bytes.len() && matches!(bytes[j], b'l' | b'h' | b'z' | b't' | b'j') {
                j += 1;
            }
            if j < bytes.len()
                && matches!(
                    bytes[j],
                    b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'f' | b'F' | b'e' | b'E' | b'g'
                        | b'G' | b'a' | b'A' | b'c' | b's' | b'p' | b'n'
                )
            {
                let next_is_upper_word = j + 1 < bytes.len() && bytes[j + 1].is_ascii_uppercase();
                if !next_is_upper_word {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn looks_like_base64_candidate(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 16 || b.len() % 4 != 0 || b.contains(&b' ') {
        return false;
    }
    if !b
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    let mut uniq = [false; 128];
    let mut uniq_count = 0usize;
    for &c in b {
        if c < 128 && !uniq[c as usize] {
            uniq[c as usize] = true;
            uniq_count += 1;
        }
    }
    if uniq_count < 6 {
        return false;
    }
    let has_upper = b.iter().any(|c| c.is_ascii_uppercase());
    let has_lower = b.iter().any(|c| c.is_ascii_lowercase());
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let has_sym = b.iter().any(|c| matches!(c, b'+' | b'/' | b'-' | b'_'));
    let ends_pad = b.ends_with(b"=") && b.iter().any(|c| c.is_ascii_alphanumeric());
    ends_pad
        || (has_upper && has_lower && has_sym)
        || (has_upper && has_lower && (digits >= 2 || (digits >= 1 && b.len() >= 24)))
}

fn looks_like_hex_candidate(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 16
        && b.len() % 2 == 0
        && b.iter().all(|c| c.is_ascii_hexdigit())
        && b.iter().any(|c| c.is_ascii_alphabetic())
        && b.iter().any(|c| c.is_ascii_digit())
}

pub(crate) fn classify_string_tag(raw: &str) -> &'static str {
    let s = raw.trim();
    if is_boilerplate_string(s) {
        return "generic";
    }
    let low = s.to_ascii_lowercase();
    if [
        "flag{", "ctf{", "key{", "htb{", "picoctf{", "-----begin ",
    ]
    .iter()
    .any(|p| low.contains(p))
        || (s.starts_with("eyJ") && s.matches('.').count() == 2 && s.len() >= 24)
    {
        return "flag_pattern";
    }
    if ["https://", "http://", "ftp://", "wss://", "ws://"]
        .iter()
        .any(|p| low.contains(p))
    {
        return "url";
    }
    if has_printf_format(s) {
        return "format";
    }
    if looks_like_file_path(s) {
        return "user_path";
    }
    if looks_like_base64_candidate(s) {
        return "base64_candidate";
    }
    if looks_like_hex_candidate(s) {
        return "hex_candidate";
    }
    const MSG_WORDS: &[&str] = &[
        "enter", "input", "password", "pass", "secret", "key", "flag", "correct", "wrong",
        "success", "failed", "error", "usage", "welcome", "invalid", "win", "congrat", "check",
    ];
    if (s.contains(' ') && s.bytes().filter(|b| b.is_ascii_alphabetic()).count() >= 4)
        || (s.len() >= 4 && MSG_WORDS.iter().any(|w| low.contains(w)))
        || (s.len() >= 5 && (s.ends_with(':') || s.ends_with('!') || s.ends_with('?')))
    {
        return "user_msg";
    }
    "generic"
}

fn string_rank_score(s: &RichString) -> i32 {
    if is_boilerplate_string(&s.value) || s.section.eq_ignore_ascii_case(".idata") {
        return 0;
    }
    let base = match s.tag.as_str() {
        "flag_pattern" => 100,
        "format" => 72,
        "url" => 68,
        "base64_candidate" => 62,
        "user_path" => 56,
        "hex_candidate" => 52,
        "user_msg" => 46,
        _ => 12,
    };
    let xref_boost = if !s.xrefs.is_empty() { 30 } else { 0 };
    base + xref_boost
}

pub(crate) fn sort_ranked_strings(strings: &mut [RichString]) {
    strings.sort_by(|a, b| {
        Reverse(string_rank_score(a))
            .cmp(&Reverse(string_rank_score(b)))
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.value.cmp(&b.value))
    });
}

fn is_metadata_noise_section(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        ".pdata"
            | ".xdata"
            | ".reloc"
            | ".eh_frame"
            | ".eh_frame_hdr"
            | ".symtab"
            | ".strtab"
            | ".dynstr"
            | ".dynsym"
            | ".shstrtab"
            | ".arm.exidx"
            | ".arm.extab"
    ) || low.starts_with(".note")
}

fn next_printable_utf8_char(slice: &[u8], pos: usize) -> Option<(char, usize)> {
    let b0 = *slice.get(pos)?;
    if (0x20..=0x7e).contains(&b0) {
        return Some((b0 as char, 1));
    }
    let width = if (0xc2..=0xdf).contains(&b0) {
        2
    } else if (0xe0..=0xef).contains(&b0) {
        3
    } else if (0xf0..=0xf4).contains(&b0) {
        4
    } else {
        return None;
    };
    let s = std::str::from_utf8(slice.get(pos..pos + width)?).ok()?;
    let ch = s.chars().next()?;
    let ok = matches!(
        ch,
        '\u{00a0}'..='\u{00ff}'
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{205f}'
            | '\u{3000}'..='\u{30ff}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{ac00}'..='\u{d7af}'
            | '\u{ff00}'..='\u{ffef}'
    );
    ok.then_some((ch, width))
}

pub(crate) fn extract_strings_from_slice(
    slice: &[u8],
    base_off: u64,
    section: &str,
    native: Option<&NativeRichInfo>,
    min_len: usize,
    out: &mut Vec<RichString>,
    seen: &mut BTreeSet<(u64, String)>,
    max_total: usize,
) {
    let min_l = min_len.max(1);
    const MAX_ONE: usize = 512;

    // 1. Printable ASCII + common readable UTF-8 (CJK, Kana, Hangul, curly punctuation) pass
    let mut i = 0usize;
    while i < slice.len() && out.len() < max_total {
        if let Some((_, w0)) = next_printable_utf8_char(slice, i) {
            let start = i;
            let mut chars = 1usize;
            i += w0;
            while i < slice.len() && (i - start) < MAX_ONE {
                if let Some((_, w)) = next_printable_utf8_char(slice, i) {
                    i += w;
                    chars += 1;
                } else {
                    break;
                }
            }
            if chars >= min_l {
                if let Ok(s) = std::str::from_utf8(&slice[start..i]) {
                    let val = s.to_string();
                    let off = base_off.saturating_add(start as u64);
                    if seen.insert((off, val.clone())) {
                        let va = native.and_then(|n| offset_to_va(n, off));
                        let tag = classify_string_tag(&val).to_string();
                        out.push(RichString {
                            value: val,
                            offset: off,
                            va,
                            section: section.to_string(),
                            tag,
                            xrefs: Vec::new(),
                        });
                    }
                }
            }
            while i < slice.len() {
                if let Some((_, w)) = next_printable_utf8_char(slice, i) {
                    i += w;
                } else {
                    break;
                }
            }
        } else {
            i += 1;
        }
    }

    // 2. UTF-16LE pass
    let mut j = 0usize;
    let mut buf = String::with_capacity(64);
    while j + 1 < slice.len() && out.len() < max_total {
        if (0x20..=0x7e).contains(&slice[j]) && slice[j + 1] == 0x00 {
            let start = j;
            buf.clear();
            while j + 1 < slice.len()
                && (0x20..=0x7e).contains(&slice[j])
                && slice[j + 1] == 0x00
                && buf.len() < MAX_ONE
            {
                buf.push(slice[j] as char);
                j += 2;
            }
            if buf.len() >= min_l {
                let off = base_off.saturating_add(start as u64);
                if seen.insert((off, buf.clone())) {
                    let va = native.and_then(|n| offset_to_va(n, off));
                    let tag = classify_string_tag(&buf).to_string();
                    out.push(RichString {
                        value: buf.clone(),
                        offset: off,
                        va,
                        section: section.to_string(),
                        tag,
                        xrefs: Vec::new(),
                    });
                }
            }
        } else {
            j += 1;
        }
    }
}

fn scan_debug_source_paths(
    data: &[u8],
    native: &NativeRichInfo,
    compiler_paths: &mut usize,
    user_paths: &mut BTreeSet<String>,
) {
    if let Some(ref pdb) = native.pdb_path {
        if is_compiler_boilerplate_path(pdb) {
            *compiler_paths += 1;
        } else if !pdb.trim().is_empty() && user_paths.len() < 16 {
            user_paths.insert(pdb.clone());
        }
    }

    let mut seen_dbg = BTreeSet::new();
    for sec in &native.sections {
        if !sec.is_debug || sec.size == 0 || sec.offset == 0 {
            continue;
        }
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(data.len());
        if start >= end {
            continue;
        }
        let slice = &data[start..end];
        let mut i = 0usize;
        while i < slice.len() && seen_dbg.len() < 4096 {
            if (0x20..=0x7e).contains(&slice[i]) {
                let s_start = i;
                while i < slice.len() && (0x20..=0x7e).contains(&slice[i]) && (i - s_start) < 260 {
                    i += 1;
                }
                if i - s_start >= 4 {
                    let s = String::from_utf8_lossy(&slice[s_start..i]).into_owned();
                    if looks_like_file_path(&s) && seen_dbg.insert(s.clone()) {
                        if is_compiler_boilerplate_path(&s) {
                            *compiler_paths += 1;
                        } else if is_plausible_user_source_path(&s) && user_paths.len() < 16 {
                            user_paths.insert(s);
                        }
                    }
                }
                while i < slice.len() && (0x20..=0x7e).contains(&slice[i]) {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
    }
}

pub(crate) fn extract_native_strings(
    data: &[u8],
    native: &NativeRichInfo,
    min_len: usize,
    include_code_sections: bool,
    include_idata: bool,
    only_section: Option<&str>,
) -> (Vec<RichString>, usize, Vec<String>) {
    const MAX_NATIVE_STRINGS: usize = 4096;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut compiler_paths = 0usize;
    let mut user_paths = BTreeSet::new();

    if native.sections.is_empty() {
        extract_strings_from_slice(
            data,
            0,
            ".raw",
            Some(native),
            min_len,
            &mut out,
            &mut seen,
            MAX_NATIVE_STRINGS,
        );
    } else {
        for sec in &native.sections {
            if sec.size == 0 || sec.offset == 0 && sec.name != ".raw" {
                continue;
            }
            if let Some(filter_sec) = only_section {
                if !sec.name.eq_ignore_ascii_case(filter_sec) {
                    continue;
                }
            } else {
                if sec.is_debug || is_metadata_noise_section(&sec.name) {
                    continue;
                }
                if sec.is_code && !include_code_sections {
                    continue;
                }
                if sec.name.eq_ignore_ascii_case(".idata") && !include_idata {
                    continue;
                }
            }

            let start = sec.offset as usize;
            let end = start.saturating_add(sec.size as usize).min(data.len());
            if start < end {
                extract_strings_from_slice(
                    &data[start..end],
                    sec.offset,
                    &sec.name,
                    Some(native),
                    min_len,
                    &mut out,
                    &mut seen,
                    MAX_NATIVE_STRINGS,
                );
            }
        }
    }

    for s in &out {
        if looks_like_file_path(&s.value) {
            if is_compiler_boilerplate_path(&s.value) {
                compiler_paths += 1;
            } else if is_plausible_user_source_path(&s.value) && user_paths.len() < 16 {
                user_paths.insert(s.value.clone());
            }
        }
    }
    scan_debug_source_paths(data, native, &mut compiler_paths, &mut user_paths);

    (out, compiler_paths, user_paths.into_iter().collect())
}

pub(crate) fn build_native_maps(
    native: &NativeRichInfo,
    strings: &[RichString],
) -> (BTreeMap<u64, String>, BTreeMap<u64, String>) {
    let mut sym_map: BTreeMap<u64, String> = BTreeMap::new();
    // Insert symbols first (prioritizing user symbols over CRT/alias names)
    for sym in &native.symbols {
        if sym.va != 0 && !sym.name.is_empty() {
            if sym.is_user {
                sym_map.insert(sym.va, sym.name.clone());
            } else {
                sym_map.entry(sym.va).or_insert_with(|| sym.name.clone());
            }
        }
    }
    for exp in &native.exports {
        if exp.va != 0 && !exp.name.is_empty() {
            sym_map.entry(exp.va).or_insert_with(|| exp.name.clone());
        }
    }
    for (va, name) in &native.plt_stubs {
        if *va != 0 && !name.is_empty() {
            sym_map.entry(*va).or_insert_with(|| name.clone());
        }
    }

    let mut str_map: BTreeMap<u64, String> = BTreeMap::new();
    for s in strings {
        if let Some(va) = s.va {
            if va != 0 && !s.value.is_empty() {
                str_map.entry(va).or_insert_with(|| s.value.clone());
            }
        }
    }
    (sym_map, str_map)
}

pub(crate) fn attach_native_xrefs(
    strings: &mut [RichString],
    xref_idx: &XrefIndex,
) {
    let format_refs = |hits: &[crate::engine::model::XrefHit]| -> Vec<String> {
        let mut refs = Vec::new();
        for h in hits.iter().take(4) {
            let label = match &h.from_func {
                Some(fname) => format!("{}@0x{:x}", fname, h.from_va),
                None => format!("0x{:x}", h.from_va),
            };
            if !refs.contains(&label) {
                refs.push(label);
            }
        }
        refs
    };

    for s in strings.iter_mut() {
        let Some(va) = s.va else {
            continue;
        };
        if let Some(hits) = xref_idx.to_target.get(&va) {
            s.xrefs = format_refs(hits);
            continue;
        }
        // Trim accidental printable binary prefix bytes (e.g. `|MrUsage: ...` -> `Usage: ...`)
        // when code directly references a suffix inside this extracted string.
        for offset in 1..s.value.len() {
            if !s.value.is_char_boundary(offset) || s.value.len() - offset < 4 {
                continue;
            }
            let cand_va = va.saturating_add(offset as u64);
            if let Some(hits) = xref_idx.to_target.get(&cand_va) {
                s.value = s.value[offset..].to_string();
                s.va = Some(cand_va);
                s.offset = s.offset.saturating_add(offset as u64);
                s.tag = classify_string_tag(&s.value).to_string();
                s.xrefs = format_refs(hits);
                break;
            }
        }
    }
}

pub(crate) fn find_native_main_candidate(
    data: &[u8],
    native: &NativeRichInfo,
) -> Option<MainCandidate> {
    let find_sym = |va: u64| -> Option<String> {
        native
            .symbols
            .iter()
            .find(|s| s.va == va && s.is_user)
            .or_else(|| native.symbols.iter().find(|s| s.va == va))
            .map(|s| s.name.clone())
    };

    if matches!(native.arch.as_str(), "x86" | "x86_64") {
        if let Some((va, confidence, reason)) = detect_x86_main_candidate(
            data,
            &native.sections,
            native.entry_va,
            &native.symbols,
            u32::from(native.bitness),
        ) {
            return Some(MainCandidate {
                va,
                confidence,
                reason,
                symbol: find_sym(va),
            });
        }
    } else if native.arch == "aarch64" {
        const EXACT_NAMES: &[&str] = &[
            "main",
            "_main",
            "wmain",
            "WinMain",
            "wWinMain",
            "main.main",
        ];
        for name in EXACT_NAMES {
            if let Some(sym) = native
                .symbols
                .iter()
                .find(|s| s.va != 0 && s.name == *name)
            {
                return Some(MainCandidate {
                    va: sym.va,
                    confidence: "high".to_string(),
                    reason: "symtab".to_string(),
                    symbol: Some(sym.name.clone()),
                });
            }
        }
        if native.entry_va != 0 {
            return Some(MainCandidate {
                va: native.entry_va,
                confidence: "low".to_string(),
                reason: "entry_point".to_string(),
                symbol: find_sym(native.entry_va),
            });
        }
    } else if native.entry_va != 0 {
        return Some(MainCandidate {
            va: native.entry_va,
            confidence: "low".to_string(),
            reason: "entry_point".to_string(),
            symbol: find_sym(native.entry_va),
        });
    }
    None
}

pub(crate) fn disasm_native_at_va(
    data: &[u8],
    native: &NativeRichInfo,
    start_va: u64,
    sym_size_hint: u64,
    max_insns: usize,
    sym_map: &BTreeMap<u64, String>,
    str_map: &BTreeMap<u64, String>,
    stop_at_ret: bool,
) -> Result<DisasmResult, String> {
    if native.arch == "arm" {
        return Ok(DisasmResult {
            arch: "arm".to_string(),
            start_va: Some(start_va),
            symbol: sym_map.get(&start_va).cloned(),
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: false,
            note: Some(
                "ARM32/Thumb-2 disassembly is out of scope for v0.3.0; inspect lib/arm64-v8a/*.so or x86_64 slice if available".to_string(),
            ),
        });
    }
    if !matches!(native.arch.as_str(), "x86" | "x86_64" | "aarch64") {
        return Ok(DisasmResult {
            arch: native.arch.clone(),
            start_va: Some(start_va),
            symbol: sym_map.get(&start_va).cloned(),
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: false,
            note: Some(format!(
                "Disassembly for architecture '{}' is not supported in v0.3.0",
                native.arch
            )),
        });
    }

    let file_off = va_to_offset(native, start_va)
        .ok_or_else(|| format!("address 0x{:x} does not map to a file offset", start_va))?;
    let start_idx = usize::try_from(file_off)
        .map_err(|_| "file offset overflow".to_string())?;
    if start_idx >= data.len() {
        return Err(format!("mapped offset 0x{:x} is past EOF", file_off));
    }

    let sec_end = native
        .sections
        .iter()
        .find(|s| file_off >= s.offset && file_off < s.offset.saturating_add(s.size))
        .map(|s| usize::try_from(s.offset.saturating_add(s.size)).unwrap_or(data.len()))
        .unwrap_or(data.len())
        .min(data.len());

    let bounded_end = if sym_size_hint > 0 {
        start_idx
            .saturating_add(usize::try_from(sym_size_hint).unwrap_or(usize::MAX))
            .min(sec_end)
    } else {
        sec_end
    };
    let slice = &data[start_idx..bounded_end];

    let res = if native.arch == "aarch64" {
        disasm_arm64_window(slice, start_va, max_insns, sym_map, str_map, stop_at_ret)
    } else {
        disasm_x86_window(
            slice,
            start_va,
            u32::from(native.bitness),
            max_insns,
            sym_map,
            str_map,
            stop_at_ret,
        )
    };
    Ok(res)
}

// ============================================================================
// VM Target Helpers (Python / JVM / Dalvik)
// ============================================================================

pub(crate) fn collect_py_codes<'a>(
    root: &'a PyCodeObject,
    out: &mut Vec<&'a PyCodeObject>,
) {
    if out.len() >= MAX_PY_COLLECT_CODES {
        return;
    }
    out.push(root);
    for child in &root.children {
        collect_py_codes(child, out);
    }
}

pub(crate) fn select_py_entry_code<'a>(
    root: &'a PyCodeObject,
    python_minor: Option<u8>,
) -> &'a PyCodeObject {
    if root.children.is_empty() {
        return root;
    }
    let root_dis = disasm_python_code(root, python_minor, 32);
    let root_is_wrapper = root.name == "<module>"
        && (root.bytecode.len() <= 24
            || (root_dis.cfg.callees.is_empty()
                && root_dis.cfg.refs_strings.is_empty()
                && !root_dis.cfg.has_loop));
    if !root_is_wrapper {
        return root;
    }
    root.children
        .iter()
        .find(|c| c.name == "main" && !c.bytecode.is_empty())
        .or_else(|| {
            root.children
                .iter()
                .find(|c| !c.name.starts_with('<') && !c.bytecode.is_empty())
        })
        .or_else(|| root.children.iter().find(|c| !c.bytecode.is_empty()))
        .unwrap_or(root)
}

pub(crate) fn select_jvm_entry_method(cls: &ClassRichInfo) -> Option<&JavaMethodInfo> {
    cls.methods
        .iter()
        .find(|m| m.name == "main" && m.code.is_some())
        .or_else(|| {
            cls.methods
                .iter()
                .find(|m| m.name != "<init>" && m.name != "<clinit>" && m.code.is_some())
        })
        .or_else(|| cls.methods.iter().find(|m| m.code.is_some()))
}

pub(crate) fn resolve_apk_launcher_class(
    package: Option<&str>,
    launcher: Option<&str>,
) -> Option<String> {
    let raw = launcher?.trim();
    if raw.is_empty() {
        return None;
    }
    let norm = raw.replace('/', ".");
    if norm.starts_with('.') {
        package.map(|pkg| format!("{}{}", pkg.trim_end_matches('.'), norm))
    } else if !norm.contains('.') {
        package.map(|pkg| format!("{}.{}", pkg.trim_end_matches('.'), norm))
    } else {
        Some(norm)
    }
}

pub(crate) fn select_dex_entry_method<'a>(
    dexes: &'a [(String, Vec<u8>, DexRichInfo)],
    package: Option<&str>,
    launcher_activity: Option<&str>,
) -> Option<(&'a [u8], &'a DexRichInfo, &'a DexMethodRef)> {
    let launcher_fq = resolve_apk_launcher_class(package, launcher_activity);

    let pick_from_methods = |methods: &'a [DexMethodRef]| -> Option<&'a DexMethodRef> {
        methods
            .iter()
            .find(|m| {
                !m.is_native && m.code_off != 0 && m.name != "<init>" && m.name != "<clinit>"
            })
            .or_else(|| methods.iter().find(|m| !m.is_native && m.code_off != 0))
    };

    if let Some(ref target_cls) = launcher_fq {
        for (_, dex_bytes, rich) in dexes {
            if let Some(cls) = rich
                .classes
                .iter()
                .find(|c| !c.is_framework && c.name == *target_cls)
            {
                if let Some(m) = pick_from_methods(&cls.methods) {
                    return Some((dex_bytes.as_slice(), rich, m));
                }
            }
        }
    }

    for (_, dex_bytes, rich) in dexes {
        for cls in &rich.classes {
            if cls.is_framework {
                continue;
            }
            if let Some(m) = pick_from_methods(&cls.methods) {
                return Some((dex_bytes.as_slice(), rich, m));
            }
        }
    }
    None
}

// ============================================================================
// Decoded Instruction-Boundary Anti-Debug Helper & Toolchain / Capabilities
// ============================================================================

fn detect_decoded_rdtsc_in_user_or_unknown(
    data: &[u8],
    native: &NativeRichInfo,
) -> Option<u64> {
    if !matches!(native.arch.as_str(), "x86" | "x86_64") {
        return None;
    }
    let bits = if native.arch == "x86" { 32 } else { 64 };
    let mut user_ranges: Vec<(u64, u64)> = Vec::new();
    let mut crt_ranges: Vec<(u64, u64)> = Vec::new();
    for s in &native.symbols {
        if s.va != 0 && s.kind == "func" {
            let end = if s.size > 0 {
                s.va.saturating_add(s.size)
            } else {
                s.va.saturating_add(64)
            };
            if s.is_user {
                user_ranges.push((s.va, end));
            } else {
                crt_ranges.push((s.va, end));
            }
        }
    }

    let mut scanned = 0usize;
    for sec in &native.sections {
        if !sec.is_code || sec.size == 0 || sec.va == 0 {
            continue;
        }
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(data.len());
        if start >= end {
            continue;
        }
        let slice = &data[start..end];
        if !slice.windows(2).any(|w| w == [0x0f, 0x31])
            && !slice.windows(3).any(|w| w == [0x0f, 0x01, 0xf9])
        {
            continue;
        }

        let mut decoder = Decoder::with_ip(bits, slice, sec.va, DecoderOptions::NONE);
        while decoder.can_decode() && scanned < MAX_XREF_SCAN_INSNS {
            let instr = decoder.decode();
            scanned += 1;
            if matches!(instr.mnemonic(), Mnemonic::Rdtsc | Mnemonic::Rdtscp) {
                let va = instr.ip();
                let in_crt = !native.stripped
                    && crt_ranges.iter().any(|&(a, b)| va >= a && va < b)
                    && !user_ranges.iter().any(|&(a, b)| va >= a && va < b);
                if !in_crt {
                    return Some(va);
                }
            }
        }
        if scanned >= MAX_XREF_SCAN_INSNS {
            break;
        }
    }
    None
}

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

fn detect_native_toolchain(
    data: &[u8],
    native: &NativeRichInfo,
    compiler_paths_count: usize,
    user_source_paths: &[String],
) -> (JsonValue, Vec<String>) {
    let mut compilers = BTreeSet::new();
    let mut languages = BTreeSet::new();
    let mut packers = BTreeSet::new();

    for sec in &native.sections {
        let low = sec.name.to_ascii_lowercase();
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
        }
    }
    if contains_bytes(data, b"UPX!") || contains_bytes(data, b"UPX0") {
        packers.insert("UPX".to_string());
    }

    if native.go_version.is_some() {
        languages.insert("Go".to_string());
    }
    if native.dot_net.is_some() {
        languages.insert(".NET CLR".to_string());
    }
    if contains_bytes(data, b"rustc/") || contains_bytes(data, b"core::panicking") {
        languages.insert("Rust".to_string());
    }
    if contains_bytes(data, b"__mingw") || contains_bytes(data, b"Mingw-w64") {
        compilers.insert("MinGW-GCC".to_string());
    } else if contains_bytes(data, b"GCC: (") {
        compilers.insert("GCC".to_string());
    }
    if contains_bytes(data, b"clang version ") || contains_bytes(data, b"Apple clang") {
        compilers.insert("Clang".to_string());
    }
    if !native.rich_header.is_empty()
        || contains_bytes(data, b"VCRUNTIME140")
        || contains_bytes(data, b"Microsoft Visual C++")
    {
        compilers.insert("MSVC".to_string());
    }
    if languages.is_empty() {
        if contains_bytes(data, b"std::") || contains_bytes(data, b"__cxxabiv1") {
            languages.insert("C++".to_string());
        } else {
            languages.insert("C/C++".to_string());
        }
    }

    let packer_vec: Vec<String> = packers.into_iter().collect();
    let mut entries: Vec<(&str, JsonValue)> = Vec::new();
    if !compilers.is_empty() {
        entries.push((
            "compiler",
            JsonValue::str_val(compilers.into_iter().collect::<Vec<_>>().join(", ")),
        ));
    }
    if !languages.is_empty() {
        entries.push((
            "language",
            JsonValue::str_val(languages.into_iter().collect::<Vec<_>>().join(", ")),
        ));
    }
    entries.push((
        "packers",
        JsonValue::Array(packer_vec.iter().map(JsonValue::str_val).collect()),
    ));
    if !user_source_paths.is_empty() {
        entries.push((
            "userSourcePaths",
            JsonValue::Array(user_source_paths.iter().map(JsonValue::str_val).collect()),
        ));
    }
    entries.push((
        "compilerPathsCount",
        JsonValue::Uint(compiler_paths_count as u64),
    ));
    if let Some(ref gv) = native.go_version {
        entries.push(("goVersion", JsonValue::str_val(gv)));
    }
    if let Some(ref dn) = native.dot_net {
        let mut dn_entries = vec![
            ("runtimeVersion", JsonValue::str_val(&dn.runtime_version)),
            (
                "userStringCount",
                JsonValue::Uint(dn.user_strings.len() as u64),
            ),
        ];
        if let Some(ref asm) = dn.assembly_name {
            dn_entries.push(("assemblyName", JsonValue::str_val(asm)));
        }
        entries.push(("dotNet", JsonValue::obj(dn_entries)));
    }
    if let Some(ref pdb) = native.pdb_path {
        entries.push(("pdbPath", JsonValue::str_val(pdb)));
    }
    if let Some(ref interp) = native.interp {
        entries.push(("interp", JsonValue::str_val(interp)));
    }
    if let Some(ref so) = native.soname {
        entries.push(("soname", JsonValue::str_val(so)));
    }

    (JsonValue::obj(entries), packer_vec)
}

fn build_capabilities_json(imports: &[RichImport]) -> JsonValue {
    let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut crt_count = 0u64;
    let mut other_count = 0u64;
    let mut notable: Vec<&RichImport> = Vec::new();

    for imp in imports {
        if imp.category == "crt_runtime" {
            crt_count += 1;
            continue;
        }
        if imp.category == "other" {
            other_count += 1;
            continue;
        }
        let label = if imp.likely_crt {
            format!("{} (crt)", imp.symbol)
        } else {
            imp.symbol.clone()
        };
        groups
            .entry(imp.category.clone())
            .or_default()
            .insert(label);

        if !imp.likely_crt
            && matches!(
                imp.category.as_str(),
                "anti_debug" | "process_mem" | "network" | "crypto" | "dynamic_load"
            )
        {
            notable.push(imp);
        }
    }

    let mut obj_entries: Vec<(String, JsonValue)> = Vec::new();
    for (cat, syms) in groups {
        let list: Vec<JsonValue> = syms.into_iter().take(12).map(JsonValue::str_val).collect();
        obj_entries.push((cat, JsonValue::Array(list)));
    }
    if crt_count > 0 {
        obj_entries.push((
            "crt_runtime".to_string(),
            JsonValue::obj(vec![("count", JsonValue::Uint(crt_count))]),
        ));
    }
    if other_count > 0 {
        obj_entries.push((
            "other".to_string(),
            JsonValue::obj(vec![("count", JsonValue::Uint(other_count))]),
        ));
    }

    notable.sort_by(|a, b| {
        a.likely_crt
            .cmp(&b.likely_crt)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    notable.dedup_by(|a, b| a.library == b.library && a.symbol == b.symbol);

    let notable_json: Vec<JsonValue> = notable
        .into_iter()
        .take(16)
        .map(|imp| {
            JsonValue::obj(vec![
                ("library", JsonValue::str_val(&imp.library)),
                ("symbol", JsonValue::str_val(&imp.symbol)),
                ("category", JsonValue::str_val(&imp.category)),
                ("likelyCrt", JsonValue::Bool(imp.likely_crt)),
            ])
        })
        .collect();
    obj_entries.push(("notableApis".to_string(), JsonValue::Array(notable_json)));

    JsonValue::Object(obj_entries)
}

fn collapse_sections_json(sections: &[RichSection]) -> JsonValue {
    let mut out = Vec::new();
    let mut debug_count = 0usize;
    let mut debug_total = 0u64;

    for s in sections {
        if s.is_debug {
            debug_count += 1;
            debug_total = debug_total.saturating_add(s.size);
            continue;
        }
        out.push(JsonValue::obj(vec![
            ("name", JsonValue::str_val(&s.name)),
            ("va", JsonValue::str_val(hex_u64(s.va))),
            ("off", JsonValue::str_val(hex_u64(s.offset))),
            ("size", JsonValue::Uint(s.size)),
            ("perms", JsonValue::str_val(&s.permissions)),
            ("entropy", JsonValue::Float(s.entropy)),
        ]));
    }
    if debug_count > 0 {
        out.push(JsonValue::obj(vec![
            (
                "name",
                JsonValue::str_val(format!(".debug_* ({} sections)", debug_count)),
            ),
            ("totalSize", JsonValue::Uint(debug_total)),
        ]));
    }
    JsonValue::Array(out)
}

pub(crate) fn disasm_result_to_json(
    res: &DisasmResult,
    target_label: &str,
    include_va: bool,
    max_lines: Option<usize>,
) -> JsonValue {
    let (lines_slice, clipped) = match max_lines {
        Some(cap) if res.lines.len() > cap => (&res.lines[..cap], true),
        _ => (res.lines.as_slice(), res.truncated),
    };
    let mut entries = vec![
        ("arch", JsonValue::str_val(&res.arch)),
        ("target", JsonValue::str_val(target_label)),
    ];
    if include_va {
        if let Some(va) = res.start_va {
            entries.push(("va", JsonValue::str_val(hex_u64(va))));
        }
    }
    if let Some(ref sym) = res.symbol {
        entries.push(("symbol", JsonValue::str_val(sym)));
    }
    entries.push((
        "lines",
        JsonValue::Array(lines_slice.iter().map(JsonValue::str_val).collect()),
    ));
    entries.push((
        "cfg",
        JsonValue::obj(vec![
            ("blocks", JsonValue::Uint(res.cfg.blocks as u64)),
            (
                "callees",
                JsonValue::Array(res.cfg.callees.iter().map(JsonValue::str_val).collect()),
            ),
            (
                "refsStrings",
                JsonValue::Array(
                    res.cfg
                        .refs_strings
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
            ("hasLoop", JsonValue::Bool(res.cfg.has_loop)),
        ]),
    ));
    entries.push(("truncated", JsonValue::Bool(clipped)));
    if let Some(ref note) = res.note {
        entries.push(("note", JsonValue::str_val(note)));
    }
    JsonValue::obj(entries)
}

pub(crate) fn preview_string(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut p: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        p.push_str("...");
        p
    }
}

pub(crate) fn strings_to_json(strings: &[RichString], limit: usize, preview_cap: usize) -> JsonValue {
    JsonValue::Array(
        strings
            .iter()
            .take(limit)
            .map(|s| {
                let mut entries = Vec::new();
                if let Some(va) = s.va {
                    entries.push(("va", JsonValue::str_val(hex_u64(va))));
                }
                entries.push(("off", JsonValue::str_val(hex_u64(s.offset))));
                entries.push(("sec", JsonValue::str_val(&s.section)));
                entries.push(("tag", JsonValue::str_val(&s.tag)));
                entries.push(("val", JsonValue::str_val(preview_string(&s.value, preview_cap))));
                if !s.xrefs.is_empty() {
                    entries.push((
                        "xrefs",
                        JsonValue::Array(s.xrefs.iter().map(JsonValue::str_val).collect()),
                    ));
                }
                JsonValue::obj(entries)
            })
            .collect(),
    )
}

pub(crate) fn crypto_hits_to_json(hits: &[ExtendedCryptoHit], limit: usize) -> JsonValue {
    JsonValue::Array(
        hits.iter()
            .take(limit)
            .map(|h| {
                let mut entries = vec![
                    ("algorithm", JsonValue::str_val(&h.algorithm)),
                    ("off", JsonValue::str_val(hex_u64(h.offset))),
                ];
                if let Some(ref sec) = h.section {
                    entries.push(("sec", JsonValue::str_val(sec)));
                }
                if let Some(va) = h.va {
                    entries.push(("va", JsonValue::str_val(hex_u64(va))));
                }
                entries.push(("detail", JsonValue::str_val(&h.detail)));
                JsonValue::obj(entries)
            })
            .collect(),
    )
}

pub(crate) fn xor_hits_to_json(hits: &[DecodedHit], limit: usize) -> JsonValue {
    JsonValue::Array(
        hits.iter()
            .take(limit)
            .map(|h| {
                JsonValue::obj(vec![
                    ("encoding", JsonValue::str_val(&h.encoding)),
                    ("off", JsonValue::str_val(hex_u64(h.offset))),
                    ("key", JsonValue::opt_str(h.key.map(|k| format!("0x{:02x}", k)))),
                    ("decoded", JsonValue::str_val(&h.decoded)),
                ])
            })
            .collect(),
    )
}

fn hints_to_json(hints: &[SyntaxHint]) -> JsonValue {
    JsonValue::Array(
        hints
            .iter()
            .take(2)
            .map(|h| {
                let mut e = vec![("action", JsonValue::str_val(&h.action))];
                if let Some(ref m) = h.member {
                    e.push(("member", JsonValue::str_val(m)));
                }
                if let Some(ref t) = h.target {
                    e.push(("target", JsonValue::str_val(t)));
                }
                if let Some(ref k) = h.kind {
                    e.push(("kind", JsonValue::str_val(k)));
                }
                JsonValue::obj(e)
            })
            .collect(),
    )
}

fn compute_risk_json(score: u32, reasons: Vec<String>) -> JsonValue {
    let capped = score.min(100);
    let level = if capped >= 60 {
        "high"
    } else if capped >= 25 {
        "medium"
    } else {
        "low"
    };
    JsonValue::obj(vec![
        ("level", JsonValue::str_val(level)),
        ("score", JsonValue::Uint(capped as u64)),
        (
            "reasons",
            JsonValue::Array(reasons.into_iter().map(JsonValue::str_val).collect()),
        ),
    ])
}

fn scan_native_crypto(data: &[u8], native: &NativeRichInfo) -> Vec<ExtendedCryptoHit> {
    if native.sections.is_empty() {
        return scan_extended_crypto(data, None, 0, None);
    }
    let mut hits = Vec::new();
    for sec in &native.sections {
        if sec.is_debug || sec.size == 0 || sec.offset == 0 {
            continue;
        }
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(data.len());
        if start < end {
            let base_va = if sec.va != 0 { Some(sec.va) } else { None };
            hits.extend(scan_extended_crypto(
                &data[start..end],
                Some(&sec.name),
                sec.offset,
                base_va,
            ));
        }
    }
    hits.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.algorithm.cmp(&b.algorithm))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    hits.dedup_by(|a, b| a.offset == b.offset && a.algorithm == b.algorithm && a.detail == b.detail);
    hits
}

fn build_symbols_artifact_json(symbols: &[RichSymbol], exports: &[RichSymbol]) -> JsonValue {
    let to_arr = |list: &[RichSymbol]| {
        JsonValue::Array(
            list.iter()
                .map(|s| {
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val(&s.name)),
                        ("va", JsonValue::str_val(hex_u64(s.va))),
                        ("rva", JsonValue::str_val(hex_u64(s.rva))),
                        ("off", JsonValue::opt_str(s.offset.map(hex_u64))),
                        ("size", JsonValue::Uint(s.size)),
                        ("kind", JsonValue::str_val(&s.kind)),
                        ("section", JsonValue::opt_str(s.section.clone())),
                        ("isUser", JsonValue::Bool(s.is_user)),
                    ])
                })
                .collect(),
        )
    };
    JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("totalSymbols", JsonValue::Uint(symbols.len() as u64)),
        ("totalExports", JsonValue::Uint(exports.len() as u64)),
        ("symbols", to_arr(symbols)),
        ("exports", to_arr(exports)),
    ])
}

fn build_pyc_highlights(rich: &PycRichInfo, is_detail_full: bool) -> JsonValue {
    let mut code_objs = Vec::new();
    let mut flat = Vec::new();
    if let Some(ref root) = rich.root {
        collect_py_codes(root, &mut flat);
    }
    let cap = if is_detail_full { 256 } else { 16 };
    for co in flat.iter().take(cap) {
        code_objs.push(JsonValue::obj(vec![
            ("name", JsonValue::str_val(&co.name)),
            ("qualname", JsonValue::str_val(&co.qualname)),
            ("argcount", JsonValue::Uint(co.argcount as u64)),
            ("bytecodeLen", JsonValue::Uint(co.bytecode.len() as u64)),
        ]));
    }
    let filename = rich
        .root
        .as_ref()
        .map(|r| r.filename.clone())
        .unwrap_or_default();
    let const_cap = if is_detail_full { 256 } else { 20 };
    let consts: Vec<JsonValue> = rich
        .all_strings
        .iter()
        .take(const_cap)
        .map(JsonValue::str_val)
        .collect();

    JsonValue::obj(vec![
        ("version", JsonValue::str_val(&rich.version_label)),
        ("filename", JsonValue::str_val(filename)),
        ("codeObjects", JsonValue::Array(code_objs)),
        ("constStrings", JsonValue::Array(consts)),
    ])
}

pub(crate) fn run_triage(
    payload: &ResolvedPayload,
    req: &ActionRequest,
    progress: &mut ProgressReporter,
) -> Result<TriageOutput, String> {
    let (input_sha256, size_bytes) = compute_payload_sha256(payload)?;
    progress.emit("parse", 25, "Parsing target structure");

    let target = inspect_target(payload, req.max_input_bytes, true)?;
    let base_filename = payload
        .source_file_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or(&payload.display_name)
        .to_string();

    let mut warnings = payload.warnings.clone();
    let enable_xor = req.enable_xor_scan.unwrap_or(false);
    let mut symbols_artifact: Option<JsonValue> = None;
    let mut pyi_main_pyc: Option<Vec<u8>> = None;
    let mut hints: Vec<SyntaxHint> = Vec::new();

    let report = match target {
        InspectedTarget::Native {
            ref info,
            ref data,
            is_fat,
            ref fat_slices,
        } => {
            progress.emit("analyze", 55, "Extracting sections, strings, and cross-references");
            let (mut strings, compiler_paths_count, user_source_paths) =
                extract_native_strings(data, info, req.min_len, false, false, None);
            let (sym_map, mut str_map) = build_native_maps(info, &strings);

            if req.annotate_xrefs {
                let xref_idx = build_xref_index(
                    data,
                    &info.sections,
                    u32::from(info.bitness),
                    &info.arch,
                    &info.symbols,
                    &str_map,
                    &sym_map,
                    MAX_XREF_SCAN_INSNS,
                );
                attach_native_xrefs(&mut strings, &xref_idx);
                let (_, refreshed_str_map) = build_native_maps(info, &strings);
                str_map = refreshed_str_map;
            }
            sort_ranked_strings(&mut strings);

            let (toolchain_json, packers) =
                detect_native_toolchain(data, info, compiler_paths_count, &user_source_paths);
            let main_cand = find_native_main_candidate(data, info);

            let main_disasm = if req.include_main_disasm && info.dot_net.is_none() {
                if let Some(ref mc) = main_cand {
                    if (mc.confidence == "high" || mc.confidence == "medium")
                        && va_to_offset(info, mc.va).is_some()
                    {
                        let sz = info
                            .symbols
                            .iter()
                            .find(|s| s.va == mc.va && s.size > 0)
                            .map(|s| s.size)
                            .or_else(|| {
                                info.pdata_functions
                                    .iter()
                                    .find(|&&(va, s)| va == mc.va && s > 0)
                                    .map(|&(_, s)| s)
                            })
                            .unwrap_or(0);
                        match disasm_native_at_va(
                            data,
                            info,
                            mc.va,
                            sz,
                            DEFAULT_TRIAGE_INLINE_INSNS,
                            &sym_map,
                            &str_map,
                            true,
                        ) {
                            Ok(res) => {
                                let label = mc
                                    .symbol
                                    .clone()
                                    .unwrap_or_else(|| hex_u64(mc.va));
                                Some(disasm_result_to_json(
                                    &res,
                                    &label,
                                    true,
                                    Some(DEFAULT_TRIAGE_INLINE_INSNS),
                                ))
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let crypto_hits = scan_native_crypto(data, info);
            let (decoded_hits, xor_hits) = {
                let h = hunt_patterns(data, enable_xor);
                (h.decoded_hits, h.xor_hits)
            };

            // Risk computation (clean v0.3 rules — zero false positives)
            let mut risk_score: u32 = 0;
            let mut risk_reasons: Vec<String> = Vec::new();

            let rwx_count = info
                .sections
                .iter()
                .filter(|s| !s.is_debug && s.permissions == "rwx")
                .count();
            if rwx_count > 0 {
                risk_score += 25;
                risk_reasons.push(format!("{} RWX section(s) detected", rwx_count));
            }
            let high_ent = info
                .sections
                .iter()
                .filter(|s| {
                    !s.is_debug
                        && !s.name.eq_ignore_ascii_case(".rsrc")
                        && s.size >= 512
                        && s.entropy >= 7.2
                })
                .count();
            if high_ent > 0 {
                risk_score += 20;
                risk_reasons.push(format!("{} high-entropy section(s) (>= 7.2)", high_ent));
            }
            if !packers.is_empty() {
                risk_score += 20;
                risk_reasons.push(format!("Packer detected: {}", packers.join(", ")));
            }

            let anti_dbg_imps: Vec<&str> = info
                .imports
                .iter()
                .filter(|i| {
                    i.category == "anti_debug"
                        && !i.likely_crt
                        && !i.symbol.to_ascii_lowercase().starts_with("outputdebugstring")
                })
                .map(|i| i.symbol.as_str())
                .collect();
            if !anti_dbg_imps.is_empty() {
                risk_score += 15;
                risk_reasons.push(format!("Anti-debug API(s): {}", anti_dbg_imps.join(", ")));
            } else if let Some(rdtsc_va) = detect_decoded_rdtsc_in_user_or_unknown(data, info) {
                risk_score += 10;
                risk_reasons.push(format!(
                    "Decoded rdtsc instruction at 0x{:x}",
                    rdtsc_va
                ));
            }

            let inj_imps: Vec<&str> = info
                .imports
                .iter()
                .filter(|i| {
                    i.category == "process_mem"
                        && !i.likely_crt
                        && matches!(
                            i.symbol.to_ascii_lowercase().as_str(),
                            "virtualallocex"
                                | "writeprocessmemory"
                                | "createremotethread"
                                | "createremotethreadex"
                                | "ntunmapviewofsection"
                                | "ntwritevirtualmemory"
                                | "queueuserapc"
                                | "setthreadcontext"
                                | "virtualprotect"
                                | "virtualprotectex"
                                | "mprotect"
                                | "execve"
                        )
                })
                .map(|i| i.symbol.as_str())
                .collect();
            if !inj_imps.is_empty() {
                risk_score += 15;
                risk_reasons.push(format!("Process/memory API(s): {}", inj_imps.join(", ")));
            }

            if let Some((ov_off, ov_sz)) = info.overlay {
                risk_score += 10;
                risk_reasons.push(format!("Overlay data ({} bytes at 0x{:x})", ov_sz, ov_off));
            }

            let net_urls: Vec<&str> = strings
                .iter()
                .filter(|s| s.tag == "url" && !is_boilerplate_string(&s.value))
                .map(|s| s.value.as_str())
                .collect();
            if !net_urls.is_empty() {
                risk_score += 5;
                risk_reasons.push(format!("{} embedded URL(s)", net_urls.len()));
            }
            if !decoded_hits.is_empty() {
                risk_score += 10;
                risk_reasons.push(format!("{} auto-decoded string(s)", decoded_hits.len()));
            }
            if !xor_hits.is_empty() {
                risk_score += 15;
                risk_reasons.push(format!("{} 1-byte XOR decoded string(s)", xor_hits.len()));
            }
            let non_b64_crypto = crypto_hits
                .iter()
                .filter(|h| !h.algorithm.contains("Base64"))
                .count();
            if non_b64_crypto > 0 {
                risk_score += 5;
                risk_reasons.push(format!("{} crypto constant(s)", non_b64_crypto));
            }

            if is_fat && fat_slices.len() > 1 {
                let alt_arch = fat_slices
                    .iter()
                    .find(|s| s.arch != info.arch)
                    .map(|s| s.arch.as_str())
                    .unwrap_or("aarch64");
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some(format!("slice:{}", alt_arch)),
                    target: None,
                    kind: None,
                });
            }

            let total_syms = info.symbols.len() + info.exports.len();
            if total_syms > 50 {
                symbols_artifact = Some(build_symbols_artifact_json(&info.symbols, &info.exports));
            }

            warnings.extend(info.warnings.clone());

            let filtered_strings: Vec<RichString> = strings
                .iter()
                .filter(|s| !is_boilerplate_string(&s.value) && !s.section.eq_ignore_ascii_case(".idata"))
                .cloned()
                .collect();

            let mut hl_entries = vec![
                (
                    "strings",
                    strings_to_json(&filtered_strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW),
                ),
                (
                    "cryptoConstants",
                    crypto_hits_to_json(&crypto_hits, MAX_TRIAGE_CRYPTO),
                ),
                (
                    "overlay",
                    match info.overlay {
                        Some((off, sz)) => JsonValue::obj(vec![
                            ("offset", JsonValue::Uint(off)),
                            ("offsetHex", JsonValue::str_val(hex_u64(off))),
                            ("size", JsonValue::Uint(sz)),
                        ]),
                        None => JsonValue::Null,
                    },
                ),
            ];
            if !decoded_hits.is_empty() {
                hl_entries.push(("decodedStrings", xor_hits_to_json(&decoded_hits, 12)));
            }
            if !xor_hits.is_empty() {
                hl_entries.push(("xorDecoded", xor_hits_to_json(&xor_hits, 12)));
            }
            if is_fat {
                let slices_json: Vec<JsonValue> = fat_slices
                    .iter()
                    .map(|s| {
                        JsonValue::obj(vec![
                            ("arch", JsonValue::str_val(&s.arch)),
                            ("offset", JsonValue::Uint(s.offset)),
                            ("size", JsonValue::Uint(s.size)),
                        ])
                    })
                    .collect();
                hl_entries.push((
                    "fatMacho",
                    JsonValue::obj(vec![("slices", JsonValue::Array(slices_json))]),
                ));
            }

            let mut tgt_entries = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val(&info.format)),
                ("arch", JsonValue::str_val(&info.arch)),
                ("bitness", JsonValue::Uint(u64::from(info.bitness))),
            ];
            if !payload.member_chain.is_empty() {
                tgt_entries.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }
            if let Some(ref sub) = info.subsystem {
                tgt_entries.push(("subsystem", JsonValue::str_val(sub)));
            }
            if info.image_base != 0 {
                tgt_entries.push(("imageBase", JsonValue::str_val(hex_u64(info.image_base))));
            }
            if info.entry_va != 0 {
                tgt_entries.push(("entry", JsonValue::str_val(hex_u64(info.entry_va))));
            }
            if let Some(ref mc) = main_cand {
                let mut mc_entries = vec![
                    ("va", JsonValue::str_val(hex_u64(mc.va))),
                    ("confidence", JsonValue::str_val(&mc.confidence)),
                    ("reason", JsonValue::str_val(&mc.reason)),
                ];
                if let Some(ref sym) = mc.symbol {
                    mc_entries.push(("symbol", JsonValue::str_val(sym)));
                }
                tgt_entries.push(("mainCandidate", JsonValue::obj(mc_entries)));
            }
            tgt_entries.push(("stripped", JsonValue::Bool(info.stripped)));
            tgt_entries.push(("hasDebugInfo", JsonValue::Bool(info.has_dwarf)));
            tgt_entries.push((
                "mitigations",
                JsonValue::Object(
                    info.mitigations
                        .iter()
                        .map(|(k, v)| (k.clone(), JsonValue::Bool(*v)))
                        .collect(),
                ),
            ));

            let risk_json = compute_risk_json(risk_score, risk_reasons);
            let risk_lvl = risk_json
                .get("level")
                .and_then(|v| v.as_str())
                .unwrap_or("low");
            let main_desc = match &main_cand {
                Some(mc) => format!("main @ {}", hex_u64(mc.va)),
                None => "no entry".to_string(),
            };
            let summary = format!(
                "{} {} ({}), {}, {} string(s), {} crypto hit(s), {} risk",
                info.format,
                info.arch,
                info.subsystem.as_deref().unwrap_or("native"),
                main_desc,
                filtered_strings.len(),
                crypto_hits.len(),
                risk_lvl
            );

            let mut root = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt_entries)),
                ("toolchain", toolchain_json),
                ("sections", collapse_sections_json(&info.sections)),
                ("capabilities", build_capabilities_json(&info.imports)),
                ("highlights", JsonValue::obj(hl_entries)),
            ];
            if let Some(md) = main_disasm {
                root.push(("mainDisasm", md));
            }
            root.push(("risk", risk_json));
            root.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalStrings", JsonValue::Uint(strings.len() as u64)),
                    ("totalSymbols", JsonValue::Uint(total_syms as u64)),
                    ("totalImports", JsonValue::Uint(info.imports.len() as u64)),
                    ("totalSections", JsonValue::Uint(info.sections.len() as u64)),
                ]),
            ));
            if !hints.is_empty() {
                root.push(("hints", hints_to_json(&hints)));
            }
            if !warnings.is_empty() {
                root.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root)
        }

        InspectedTarget::Pyc { ref rich, ref data } => {
            warnings.extend(rich.warnings.clone());
            let mut codes = Vec::new();
            if let Some(ref root) = rich.root {
                collect_py_codes(root, &mut codes);
            }
            let main_disasm = if req.include_main_disasm {
                rich.root.as_ref().map(|root| {
                    let chosen = select_py_entry_code(root, rich.python_minor);
                    let res = disasm_python_code(
                        chosen,
                        rich.python_minor,
                        DEFAULT_TRIAGE_INLINE_INSNS,
                    );
                    let label = if !chosen.qualname.is_empty() {
                        chosen.qualname.clone()
                    } else {
                        chosen.name.clone()
                    };
                    disasm_result_to_json(&res, &label, false, Some(DEFAULT_TRIAGE_INLINE_INSNS))
                })
            } else {
                None
            };

            let crypto_hits = scan_extended_crypto(data, None, 0, None);
            let mut strings: Vec<RichString> = rich
                .all_strings
                .iter()
                .map(|s| RichString {
                    value: s.clone(),
                    offset: 0,
                    va: None,
                    section: ".pyc_marshal".to_string(),
                    tag: classify_string_tag(s).to_string(),
                    xrefs: Vec::new(),
                })
                .collect();
            sort_ranked_strings(&mut strings);

            let arch = match rich.python_minor {
                Some(m) => format!("cpython-3.{}", m),
                None => "cpython-vm".to_string(),
            };
            let summary = format!(
                "PYC ({}), {} code object(s), {} string(s)",
                rich.version_label,
                codes.len(),
                rich.all_strings.len()
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("PYC")),
                ("arch", JsonValue::str_val(arch)),
            ];
            if !payload.member_chain.is_empty() {
                tgt.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Python")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", crypto_hits_to_json(&crypto_hits, MAX_TRIAGE_CRYPTO)),
                        ("overlay", JsonValue::Null),
                        ("pyc", build_pyc_highlights(rich, req.detail_level == "standard")),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(0, Vec::new())));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalStrings", JsonValue::Uint(strings.len() as u64)),
                    ("totalCodeObjects", JsonValue::Uint(codes.len() as u64)),
                ]),
            ));
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::PyInstaller {
            ref info,
            ref main_pyc_name,
            ref main_pyc_bytes,
            ref main_pyc_rich,
            ref pyz_modules,
            ..
        } => {
            warnings.extend(info.warnings.clone());
            if let Some(bytes) = main_pyc_bytes {
                pyi_main_pyc = Some(bytes.clone());
            }

            let main_disasm = if req.include_main_disasm {
                main_pyc_rich.as_ref().and_then(|pyc| {
                    pyc.root.as_ref().map(|root| {
                        let chosen = select_py_entry_code(root, pyc.python_minor);
                        let res = disasm_python_code(
                            chosen,
                            pyc.python_minor,
                            DEFAULT_TRIAGE_INLINE_INSNS,
                        );
                        let label = if !chosen.qualname.is_empty() {
                            chosen.qualname.clone()
                        } else {
                            chosen.name.clone()
                        };
                        disasm_result_to_json(
                            &res,
                            &label,
                            false,
                            Some(DEFAULT_TRIAGE_INLINE_INSNS),
                        )
                    })
                })
            } else {
                None
            };

            if let Some(ref m) = main_pyc_name {
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some(format!("pyi:{}", m)),
                    target: None,
                    kind: None,
                });
            }
            if !info.encrypted_pyz && info.pyz_archive.is_some() {
                if let Some((_, ref mods)) = pyz_modules {
                    if let Some(first_mod) = mods.first() {
                        hints.push(SyntaxHint {
                            action: "triage".to_string(),
                            member: Some(format!("pyz:{}", first_mod)),
                            target: None,
                            kind: None,
                        });
                    }
                }
                if hints.len() < 2 {
                    hints.push(SyntaxHint {
                        action: "query".to_string(),
                        member: None,
                        target: None,
                        kind: Some("members".to_string()),
                    });
                }
            }

            let mut strings = Vec::new();
            if let Some(ref pyc) = main_pyc_rich {
                for s in &pyc.all_strings {
                    strings.push(RichString {
                        value: s.clone(),
                        offset: 0,
                        va: None,
                        section: "pyi_main".to_string(),
                        tag: classify_string_tag(s).to_string(),
                        xrefs: Vec::new(),
                    });
                }
            }
            sort_ranked_strings(&mut strings);

            let mut pyi_hl = vec![
                ("pythonVersion", JsonValue::Uint(u64::from(info.python_version))),
                (
                    "mainScripts",
                    JsonValue::Array(info.main_scripts.iter().map(JsonValue::str_val).collect()),
                ),
                ("pyzArchive", JsonValue::opt_str(info.pyz_archive.clone())),
                ("encryptedPyz", JsonValue::Bool(info.encrypted_pyz)),
            ];
            if let Some(ref m) = main_pyc_name {
                pyi_hl.push(("autoInspectedMain", JsonValue::str_val(m)));
            }

            let mut risk_score = 0u32;
            let mut risk_reasons = Vec::new();
            if info.encrypted_pyz {
                risk_score += 15;
                risk_reasons.push("Encrypted PyInstaller PYZ archive".to_string());
            }

            let summary = format!(
                "PyInstaller (py{}), {} entry script(s), encrypted_pyz={}",
                info.python_version,
                info.main_scripts.len(),
                info.encrypted_pyz
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("PyInstaller")),
                ("arch", JsonValue::str_val("cpython-vm")),
            ];
            push_member_chain(&mut tgt, payload);

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Python (PyInstaller)")),
                        (
                            "packers",
                            JsonValue::Array(vec![JsonValue::str_val("PyInstaller")]),
                        ),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        ("pyi", JsonValue::obj(pyi_hl)),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(risk_score, risk_reasons)));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalMembers", JsonValue::Uint(info.entries.len() as u64)),
                ]),
            ));
            if !hints.is_empty() {
                root_entries.push(("hints", hints_to_json(&hints)));
            }
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Pyz {
            encrypted,
            ref modules,
            ..
        } => {
            if !encrypted {
                if let Some(first) = modules.first() {
                    hints.push(SyntaxHint {
                        action: "triage".to_string(),
                        member: Some(format!("pyz:{}", first)),
                        target: None,
                        kind: None,
                    });
                }
            }
            hints.push(SyntaxHint {
                action: "query".to_string(),
                member: None,
                target: None,
                kind: Some("members".to_string()),
            });
            let summary = format!(
                "PYZ archive ({} module(s), encrypted={})",
                modules.len(),
                encrypted
            );
            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("PYZ")),
                ("arch", JsonValue::str_val("cpython-vm")),
            ];
            push_member_chain(&mut tgt, payload);

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Python")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", JsonValue::Array(Vec::new())),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        (
                            "pyz",
                            JsonValue::obj(vec![
                                ("encrypted", JsonValue::Bool(encrypted)),
                                ("moduleCount", JsonValue::Uint(modules.len() as u64)),
                                (
                                    "sampleModules",
                                    JsonValue::Array(
                                        modules.iter().take(24).map(JsonValue::str_val).collect(),
                                    ),
                                ),
                            ]),
                        ),
                    ]),
                ),
                ("risk", compute_risk_json(if encrypted { 15 } else { 0 }, Vec::new())),
                (
                    "budget",
                    JsonValue::obj(vec![
                        ("stdoutBytes", JsonValue::Uint(0)),
                        ("truncated", JsonValue::Bool(false)),
                        ("totalMembers", JsonValue::Uint(modules.len() as u64)),
                    ]),
                ),
            ];
            if !hints.is_empty() {
                root_entries.push(("hints", hints_to_json(&hints)));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Class { ref rich, ref data } => {
            warnings.extend(rich.warnings.clone());
            let main_disasm = if req.include_main_disasm {
                select_jvm_entry_method(rich).map(|m| {
                    let res = disasm_jvm_method(rich, m, DEFAULT_TRIAGE_INLINE_INSNS);
                    let label = format!("{}.{}", rich.this_class, m.name);
                    disasm_result_to_json(&res, &label, false, Some(DEFAULT_TRIAGE_INLINE_INSNS))
                })
            } else {
                None
            };
            let crypto_hits = scan_extended_crypto(data, None, 0, None);
            let mut strings: Vec<RichString> = rich
                .cp_strings
                .iter()
                .map(|s| RichString {
                    value: s.clone(),
                    offset: 0,
                    va: None,
                    section: "constant_pool".to_string(),
                    tag: classify_string_tag(s).to_string(),
                    xrefs: Vec::new(),
                })
                .collect();
            sort_ranked_strings(&mut strings);

            if rich.methods.len() > 50 {
                let sym_items: Vec<RichSymbol> = rich
                    .methods
                    .iter()
                    .map(|m| RichSymbol {
                        name: format!("{}.{}{}", rich.this_class, m.name, m.descriptor),
                        va: 0,
                        rva: 0,
                        offset: None,
                        size: m.code.as_ref().map(|c| c.len() as u64).unwrap_or(0),
                        kind: "jvm_method".to_string(),
                        section: None,
                        is_user: true,
                    })
                    .collect();
                symbols_artifact = Some(build_symbols_artifact_json(&sym_items, &[]));
            }

            let methods_json: Vec<JsonValue> = rich
                .methods
                .iter()
                .take(24)
                .map(|m| {
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val(&m.name)),
                        ("descriptor", JsonValue::str_val(&m.descriptor)),
                        ("hasCode", JsonValue::Bool(m.code.is_some())),
                    ])
                })
                .collect();

            let summary = format!(
                "Java .class {} ({}), {} method(s), {} CP string(s)",
                rich.this_class,
                rich.jdk_label,
                rich.methods.len(),
                rich.cp_strings.len()
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("Java Class")),
                ("arch", JsonValue::str_val("jvm")),
            ];
            if !payload.member_chain.is_empty() {
                tgt.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Java")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", crypto_hits_to_json(&crypto_hits, MAX_TRIAGE_CRYPTO)),
                        ("overlay", JsonValue::Null),
                        (
                            "javaClass",
                            JsonValue::obj(vec![
                                ("jdk", JsonValue::str_val(&rich.jdk_label)),
                                ("thisClass", JsonValue::str_val(&rich.this_class)),
                                ("superClass", JsonValue::opt_str(rich.super_class.clone())),
                                ("methods", JsonValue::Array(methods_json)),
                            ]),
                        ),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(0, Vec::new())));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalMethods", JsonValue::Uint(rich.methods.len() as u64)),
                    ("totalStrings", JsonValue::Uint(strings.len() as u64)),
                ]),
            ));
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Jar {
            ref entries,
            ref main_class,
            ref user_classes,
            total_class_count,
            ref inspected_class_entry,
            ref inspected_class,
            warnings: ref jar_warnings,
            ..
        } => {
            warnings.extend(jar_warnings.clone());
            let mut main_disasm = None;
            let mut strings = Vec::new();
            if let Some(ref cls) = inspected_class {
                if req.include_main_disasm {
                    if let Some(m) = select_jvm_entry_method(cls) {
                        let res = disasm_jvm_method(cls, m, DEFAULT_TRIAGE_INLINE_INSNS);
                        let label = format!("{}.{}", cls.this_class, m.name);
                        main_disasm = Some(disasm_result_to_json(
                            &res,
                            &label,
                            false,
                            Some(DEFAULT_TRIAGE_INLINE_INSNS),
                        ));
                    }
                }
                for s in &cls.cp_strings {
                    strings.push(RichString {
                        value: s.clone(),
                        offset: 0,
                        va: None,
                        section: inspected_class_entry
                            .clone()
                            .unwrap_or_else(|| "Main.class".to_string()),
                        tag: classify_string_tag(s).to_string(),
                        xrefs: Vec::new(),
                    });
                }
                sort_ranked_strings(&mut strings);
            }

            if let Some(ref cls_entry) = inspected_class_entry {
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some(cls_entry.clone()),
                    target: None,
                    kind: None,
                });
            }
            hints.push(SyntaxHint {
                action: "query".to_string(),
                member: None,
                target: None,
                kind: Some("members".to_string()),
            });

            let mut jar_hl = vec![
                ("mainClass", JsonValue::opt_str(main_class.clone())),
                ("userClassCount", JsonValue::Uint(user_classes.len() as u64)),
                (
                    "sampleClasses",
                    JsonValue::Array(user_classes.iter().take(16).map(JsonValue::str_val).collect()),
                ),
            ];
            if let Some(ref entry_name) = inspected_class_entry {
                jar_hl.push(("autoInspectedMain", JsonValue::str_val(entry_name)));
            }

            let summary = format!(
                "JAR ({} user class(es), {} total), Main-Class: {}",
                user_classes.len(),
                total_class_count,
                main_class.as_deref().unwrap_or("none")
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("JAR")),
                ("arch", JsonValue::str_val("jvm")),
            ];
            push_member_chain(&mut tgt, payload);

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Java")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        ("jar", JsonValue::obj(jar_hl)),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(0, Vec::new())));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalMembers", JsonValue::Uint(entries.len() as u64)),
                    ("totalClasses", JsonValue::Uint(total_class_count as u64)),
                ]),
            ));
            if !hints.is_empty() {
                root_entries.push(("hints", hints_to_json(&hints)));
            }
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Apk {
            ref entries,
            ref manifest,
            ref dexes,
            ref packers,
            ref native_libs,
            warnings: ref apk_warnings,
            ..
        } => {
            warnings.extend(apk_warnings.clone());
            let pkg = manifest.as_ref().and_then(|m| m.package.as_deref());
            let launcher = manifest.as_ref().and_then(|m| m.launcher_activity.as_deref());

            let chosen = select_dex_entry_method(dexes, pkg, launcher);
            let main_disasm = if req.include_main_disasm {
                chosen.and_then(|(dex_bytes, rich, method)| {
                    read_dex_method_insns(dex_bytes, method.code_off).map(|insns| {
                        let mut res = disasm_dalvik_code(
                            &insns,
                            &rich.strings,
                            &rich.types,
                            &rich.fields,
                            &rich.methods,
                            DEFAULT_TRIAGE_INLINE_INSNS,
                        );
                        let label = format!("{}.{}{}", method.class_name, method.name, method.proto);
                        res.symbol = Some(label.clone());
                        disasm_result_to_json(
                            &res,
                            &label,
                            false,
                            Some(DEFAULT_TRIAGE_INLINE_INSNS),
                        )
                    })
                })
            } else {
                None
            };

            let mut user_classes = BTreeSet::new();
            let mut jni_methods = Vec::new();
            let mut all_methods = Vec::new();
            let mut strings = Vec::new();
            let mut seen_str = BTreeSet::new();

            for (dex_name, _, rich) in dexes {
                for cls in &rich.classes {
                    if !cls.is_framework {
                        user_classes.insert(cls.name.clone());
                    }
                    for m in &cls.methods {
                        if !cls.is_framework || m.is_native {
                            all_methods.push(RichSymbol {
                                name: format!("{}.{}{}", m.class_name, m.name, m.proto),
                                va: 0,
                                rva: 0,
                                offset: Some(u64::from(m.code_off)),
                                size: 0,
                                kind: if m.is_native {
                                    "jni_native".to_string()
                                } else {
                                    "dalvik_method".to_string()
                                },
                                section: Some(dex_name.clone()),
                                is_user: !cls.is_framework,
                            });
                        }
                    }
                }
                for nm in &rich.native_methods {
                    jni_methods.push(format!("{}.{}{}", nm.class_name, nm.name, nm.proto));
                }
                for s in &rich.strings {
                    let tag = classify_string_tag(s);
                    if tag != "generic" && seen_str.insert(s.clone()) && strings.len() < 512 {
                        strings.push(RichString {
                            value: s.clone(),
                            offset: 0,
                            va: None,
                            section: dex_name.clone(),
                            tag: tag.to_string(),
                            xrefs: Vec::new(),
                        });
                    }
                }
            }
            sort_ranked_strings(&mut strings);

            if all_methods.len() > 50 {
                symbols_artifact = Some(build_symbols_artifact_json(&all_methods, &[]));
            }

            if let Some((_, _, m)) = chosen {
                hints.push(SyntaxHint {
                    action: "disasm".to_string(),
                    member: Some("classes.dex".to_string()),
                    target: Some(format!("{}.{}", m.class_name, m.name)),
                    kind: None,
                });
            } else if dexes.iter().any(|(n, _, _)| n == "classes.dex") {
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some("classes.dex".to_string()),
                    target: None,
                    kind: None,
                });
            }
            if let Some(preferred_so) = native_libs
                .iter()
                .find(|l| l.contains("arm64-v8a"))
                .or_else(|| native_libs.iter().find(|l| l.contains("x86_64")))
                .or_else(|| native_libs.first())
            {
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some(preferred_so.clone()),
                    target: None,
                    kind: None,
                });
            }

            let mut risk_score = 0u32;
            let mut risk_reasons = Vec::new();
            if !packers.is_empty() {
                risk_score += 20;
                risk_reasons.push(format!("APK packer detected: {}", packers.join(", ")));
            }
            if let Some(ref m) = manifest {
                if m.debuggable {
                    risk_score += 10;
                    risk_reasons.push("android:debuggable=true".to_string());
                }
            }

            let exported_json: Vec<JsonValue> = manifest
                .as_ref()
                .map(|m| {
                    m.exported_components
                        .iter()
                        .take(16)
                        .map(|(k, n)| {
                            JsonValue::obj(vec![
                                ("kind", JsonValue::str_val(k)),
                                ("name", JsonValue::str_val(n)),
                            ])
                        })
                        .collect()
                })
                .unwrap_or_default();

            let apk_hl = JsonValue::obj(vec![
                ("package", JsonValue::opt_str(pkg.map(ToString::to_string))),
                (
                    "versionName",
                    JsonValue::opt_str(manifest.as_ref().and_then(|m| m.version_name.clone())),
                ),
                (
                    "minSdk",
                    JsonValue::opt_str(manifest.as_ref().and_then(|m| m.min_sdk.clone())),
                ),
                (
                    "targetSdk",
                    JsonValue::opt_str(manifest.as_ref().and_then(|m| m.target_sdk.clone())),
                ),
                (
                    "debuggable",
                    JsonValue::Bool(manifest.as_ref().is_some_and(|m| m.debuggable)),
                ),
                (
                    "permissions",
                    JsonValue::Array(
                        manifest
                            .as_ref()
                            .map(|m| {
                                m.permissions
                                    .iter()
                                    .take(24)
                                    .map(JsonValue::str_val)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    ),
                ),
                (
                    "launcherActivity",
                    JsonValue::opt_str(launcher.map(ToString::to_string)),
                ),
                ("exportedComponents", JsonValue::Array(exported_json)),
                (
                    "packers",
                    JsonValue::Array(packers.iter().map(JsonValue::str_val).collect()),
                ),
                ("dexCount", JsonValue::Uint(dexes.len() as u64)),
                (
                    "userClasses",
                    JsonValue::Array(
                        user_classes
                            .iter()
                            .take(24)
                            .map(JsonValue::str_val)
                            .collect(),
                    ),
                ),
                (
                    "nativeJniMethods",
                    JsonValue::Array(
                        jni_methods
                            .iter()
                            .take(24)
                            .map(JsonValue::str_val)
                            .collect(),
                    ),
                ),
                (
                    "nativeLibs",
                    JsonValue::Array(
                        native_libs
                            .iter()
                            .take(16)
                            .map(JsonValue::str_val)
                            .collect(),
                    ),
                ),
            ]);

            let summary = format!(
                "APK ({}), {} DEX, {} user class(es), {} JNI method(s), {} native lib(s)",
                pkg.unwrap_or("unknown"),
                dexes.len(),
                user_classes.len(),
                jni_methods.len(),
                native_libs.len()
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("APK")),
                ("arch", JsonValue::str_val("dalvik")),
            ];
            push_member_chain(&mut tgt, payload);

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Android/Dalvik")),
                        (
                            "packers",
                            JsonValue::Array(packers.iter().map(JsonValue::str_val).collect()),
                        ),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        ("apk", apk_hl),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(risk_score, risk_reasons)));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalMembers", JsonValue::Uint(entries.len() as u64)),
                    ("totalUserClasses", JsonValue::Uint(user_classes.len() as u64)),
                    ("totalMethods", JsonValue::Uint(all_methods.len() as u64)),
                ]),
            ));
            if !hints.is_empty() {
                root_entries.push(("hints", hints_to_json(&hints)));
            }
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Dex { ref rich, ref data } => {
            warnings.extend(rich.warnings.clone());
            let dex_bundle = vec![("classes.dex".to_string(), data.clone(), rich.clone())];
            let main_disasm = if req.include_main_disasm {
                select_dex_entry_method(&dex_bundle, None, None).and_then(|(db, r, m)| {
                    read_dex_method_insns(db, m.code_off).map(|insns| {
                        let mut res = disasm_dalvik_code(
                            &insns,
                            &r.strings,
                            &r.types,
                            &r.fields,
                            &r.methods,
                            DEFAULT_TRIAGE_INLINE_INSNS,
                        );
                        let label = format!("{}.{}{}", m.class_name, m.name, m.proto);
                        res.symbol = Some(label.clone());
                        disasm_result_to_json(
                            &res,
                            &label,
                            false,
                            Some(DEFAULT_TRIAGE_INLINE_INSNS),
                        )
                    })
                })
            } else {
                None
            };

            let user_classes: Vec<String> = rich
                .classes
                .iter()
                .filter(|c| !c.is_framework)
                .map(|c| c.name.clone())
                .collect();
            let jni_methods: Vec<String> = rich
                .native_methods
                .iter()
                .map(|m| format!("{}.{}{}", m.class_name, m.name, m.proto))
                .collect();
            let mut dex_sym_items = Vec::new();
            for cls in &rich.classes {
                for m in &cls.methods {
                    if !cls.is_framework || m.is_native {
                        dex_sym_items.push(RichSymbol {
                            name: format!("{}.{}{}", m.class_name, m.name, m.proto),
                            va: 0,
                            rva: 0,
                            offset: Some(u64::from(m.code_off)),
                            size: 0,
                            kind: if m.is_native {
                                "jni_native".to_string()
                            } else {
                                "dalvik_method".to_string()
                            },
                            section: Some("classes.dex".to_string()),
                            is_user: !cls.is_framework,
                        });
                    }
                }
            }
            if dex_sym_items.len() > 50 {
                symbols_artifact = Some(build_symbols_artifact_json(&dex_sym_items, &[]));
            }
            let mut strings: Vec<RichString> = rich
                .strings
                .iter()
                .filter_map(|s| {
                    let tag = classify_string_tag(s);
                    if tag == "generic" {
                        None
                    } else {
                        Some(RichString {
                            value: s.clone(),
                            offset: 0,
                            va: None,
                            section: "dex_strings".to_string(),
                            tag: tag.to_string(),
                            xrefs: Vec::new(),
                        })
                    }
                })
                .collect();
            sort_ranked_strings(&mut strings);

            let summary = format!(
                "DEX v{}, {} user class(es), {} JNI method(s)",
                rich.version,
                user_classes.len(),
                jni_methods.len()
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("DEX")),
                ("arch", JsonValue::str_val("dalvik")),
            ];
            if !payload.member_chain.is_empty() {
                tgt.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("Android/Dalvik")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        (
                            "dex",
                            JsonValue::obj(vec![
                                ("version", JsonValue::str_val(&rich.version)),
                                (
                                    "userClasses",
                                    JsonValue::Array(
                                        user_classes.iter().take(24).map(JsonValue::str_val).collect(),
                                    ),
                                ),
                                (
                                    "nativeJniMethods",
                                    JsonValue::Array(
                                        jni_methods.iter().take(24).map(JsonValue::str_val).collect(),
                                    ),
                                ),
                            ]),
                        ),
                    ]),
                ),
            ];
            if let Some(md) = main_disasm {
                root_entries.push(("mainDisasm", md));
            }
            root_entries.push(("risk", compute_risk_json(0, Vec::new())));
            root_entries.push((
                "budget",
                JsonValue::obj(vec![
                    ("stdoutBytes", JsonValue::Uint(0)),
                    ("truncated", JsonValue::Bool(false)),
                    ("totalUserClasses", JsonValue::Uint(user_classes.len() as u64)),
                    ("totalMethods", JsonValue::Uint(rich.methods.len() as u64)),
                ]),
            ));
            if !warnings.is_empty() {
                root_entries.push((
                    "warnings",
                    JsonValue::Array(warnings.iter().map(JsonValue::str_val).collect()),
                ));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Wasm {
            ref rich,
            ref sections,
            ref data,
        } => {
            let crypto_hits = scan_extended_crypto(data, None, 0, None);
            let mut strings: Vec<RichString> = rich
                .data_strings
                .iter()
                .map(|(off, val)| RichString {
                    value: val.clone(),
                    offset: *off,
                    va: None,
                    section: "data".to_string(),
                    tag: classify_string_tag(val).to_string(),
                    xrefs: Vec::new(),
                })
                .collect();
            sort_ranked_strings(&mut strings);

            let exports_json: Vec<JsonValue> = rich
                .exports
                .iter()
                .take(24)
                .map(|(n, k, idx)| {
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val(n)),
                        ("kind", JsonValue::str_val(k)),
                        ("index", JsonValue::Uint(u64::from(*idx))),
                    ])
                })
                .collect();
            let data_strs_json: Vec<JsonValue> = rich
                .data_strings
                .iter()
                .take(24)
                .map(|(off, s)| {
                    JsonValue::obj(vec![
                        ("off", JsonValue::str_val(hex_u64(*off))),
                        ("val", JsonValue::str_val(s)),
                    ])
                })
                .collect();

            let summary = format!(
                "WASM (wasm32), {} func(s), {} export(s), {} import(s)",
                rich.func_count,
                rich.exports.len(),
                rich.imports.len()
            );

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("WASM")),
                ("arch", JsonValue::str_val("wasm32")),
                ("bitness", JsonValue::Uint(32)),
            ];
            push_member_chain(&mut tgt, payload);

            JsonValue::obj(vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![
                        ("language", JsonValue::str_val("WebAssembly")),
                        ("packers", JsonValue::Array(Vec::new())),
                    ]),
                ),
                ("sections", collapse_sections_json(sections)),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                        ("cryptoConstants", crypto_hits_to_json(&crypto_hits, MAX_TRIAGE_CRYPTO)),
                        ("overlay", JsonValue::Null),
                        (
                            "wasm",
                            JsonValue::obj(vec![
                                ("funcCount", JsonValue::Uint(u64::from(rich.func_count))),
                                ("exports", JsonValue::Array(exports_json)),
                                (
                                    "imports",
                                    JsonValue::Array(
                                        rich.imports.iter().take(24).map(JsonValue::str_val).collect(),
                                    ),
                                ),
                                ("dataStrings", JsonValue::Array(data_strs_json)),
                            ]),
                        ),
                    ]),
                ),
                ("risk", compute_risk_json(0, Vec::new())),
                (
                    "budget",
                    JsonValue::obj(vec![
                        ("stdoutBytes", JsonValue::Uint(0)),
                        ("truncated", JsonValue::Bool(false)),
                        ("totalFuncs", JsonValue::Uint(u64::from(rich.func_count))),
                    ]),
                ),
            ])
        }

        InspectedTarget::Zip { ref entries, .. } => {
            hints.push(SyntaxHint {
                action: "query".to_string(),
                member: None,
                target: None,
                kind: Some("members".to_string()),
            });
            if let Some(first) = entries.iter().find(|e| !e.unsafe_path && !e.name.ends_with('/')) {
                hints.push(SyntaxHint {
                    action: "triage".to_string(),
                    member: Some(first.name.clone()),
                    target: None,
                    kind: None,
                });
            }
            let summary = format!("ZIP container with {} member(s)", entries.len());
            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("ZIP")),
                ("arch", JsonValue::str_val("container")),
            ];
            push_member_chain(&mut tgt, payload);

            let mut root_entries = vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![("packers", JsonValue::Array(Vec::new()))]),
                ),
                ("sections", JsonValue::Array(Vec::new())),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "highlights",
                    JsonValue::obj(vec![
                        ("strings", JsonValue::Array(Vec::new())),
                        ("cryptoConstants", JsonValue::Array(Vec::new())),
                        ("overlay", JsonValue::Null),
                        (
                            "zip",
                            JsonValue::obj(vec![
                                ("memberCount", JsonValue::Uint(entries.len() as u64)),
                                (
                                    "sampleMembers",
                                    JsonValue::Array(
                                        entries
                                            .iter()
                                            .take(24)
                                            .map(|e| JsonValue::str_val(&e.name))
                                            .collect(),
                                    ),
                                ),
                            ]),
                        ),
                    ]),
                ),
                ("risk", compute_risk_json(0, Vec::new())),
                (
                    "budget",
                    JsonValue::obj(vec![
                        ("stdoutBytes", JsonValue::Uint(0)),
                        ("truncated", JsonValue::Bool(false)),
                        ("totalMembers", JsonValue::Uint(entries.len() as u64)),
                    ]),
                ),
            ];
            if !hints.is_empty() {
                root_entries.push(("hints", hints_to_json(&hints)));
            }
            JsonValue::obj(root_entries)
        }

        InspectedTarget::Raw { ref data } => {
            let mut strings = Vec::new();
            let mut seen = BTreeSet::new();
            extract_strings_from_slice(
                data,
                0,
                ".raw",
                None,
                req.min_len,
                &mut strings,
                &mut seen,
                2048,
            );
            sort_ranked_strings(&mut strings);
            let crypto_hits = scan_extended_crypto(data, None, 0, None);
            let (decoded_hits, xor_hits) = {
                let h = hunt_patterns(data, enable_xor);
                (h.decoded_hits, h.xor_hits)
            };
            let ent = shannon_entropy(data);
            let mut risk_score = 0u32;
            let mut risk_reasons = Vec::new();
            if !decoded_hits.is_empty() {
                risk_score += 10;
                risk_reasons.push(format!("{} auto-decoded string(s)", decoded_hits.len()));
            }
            if !xor_hits.is_empty() {
                risk_score += 15;
                risk_reasons.push(format!("{} XOR decoded string(s)", xor_hits.len()));
            }
            let summary = format!(
                "RAW binary ({} bytes, entropy {:.2}), {} string(s), {} crypto hit(s)",
                data.len(),
                ent,
                strings.len(),
                crypto_hits.len()
            );

            let mut hl = vec![
                ("strings", strings_to_json(&strings, MAX_TRIAGE_STRINGS, MAX_STRING_PREVIEW)),
                ("cryptoConstants", crypto_hits_to_json(&crypto_hits, MAX_TRIAGE_CRYPTO)),
                ("overlay", JsonValue::Null),
            ];
            if !decoded_hits.is_empty() {
                hl.push(("decodedStrings", xor_hits_to_json(&decoded_hits, 12)));
            }
            if !xor_hits.is_empty() {
                hl.push(("xorDecoded", xor_hits_to_json(&xor_hits, 12)));
            }

            let mut tgt = vec![
                ("filename", JsonValue::str_val(&base_filename)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(&input_sha256)),
                ("format", JsonValue::str_val("RAW")),
                ("arch", JsonValue::str_val("unknown")),
            ];
            if !payload.member_chain.is_empty() {
                tgt.push((
                    "memberChain",
                    JsonValue::Array(payload.member_chain.iter().map(JsonValue::str_val).collect()),
                ));
            }

            JsonValue::obj(vec![
                ("schemaVersion", JsonValue::str_val("3.0.0")),
                ("action", JsonValue::str_val("triage")),
                ("status", JsonValue::str_val("succeeded")),
                ("summary", JsonValue::str_val(summary)),
                ("target", JsonValue::obj(tgt)),
                (
                    "toolchain",
                    JsonValue::obj(vec![("packers", JsonValue::Array(Vec::new()))]),
                ),
                (
                    "sections",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("name", JsonValue::str_val(".raw")),
                        ("va", JsonValue::str_val("0x0")),
                        ("off", JsonValue::str_val("0x0")),
                        ("size", JsonValue::Uint(data.len() as u64)),
                        ("perms", JsonValue::str_val("r--")),
                        ("entropy", JsonValue::Float(ent)),
                    ])]),
                ),
                (
                    "capabilities",
                    JsonValue::obj(vec![("notableApis", JsonValue::Array(Vec::new()))]),
                ),
                ("highlights", JsonValue::obj(hl)),
                ("risk", compute_risk_json(risk_score, risk_reasons)),
                (
                    "budget",
                    JsonValue::obj(vec![
                        ("stdoutBytes", JsonValue::Uint(0)),
                        ("truncated", JsonValue::Bool(false)),
                        ("totalStrings", JsonValue::Uint(strings.len() as u64)),
                    ]),
                ),
            ])
        }
    };

            Ok(TriageOutput {
        report,
        symbols_artifact,
        pyi_main_pyc,
        input_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::model::XrefHit;

    #[test]
    fn trims_printable_binary_prefix_when_xref_points_inside_string() {
        let mut strings = vec![RichString {
            value: "|MrUsage: ./tape <flag>".to_string(),
            offset: 0x2035,
            va: Some(0x402035),
            section: ".rodata".to_string(),
            tag: "generic".to_string(),
            xrefs: Vec::new(),
        }];
        let mut to_target = BTreeMap::new();
        to_target.insert(
            0x402038,
            vec![XrefHit {
                from_va: 0x4014e7,
                from_func: None,
                kind: "data".to_string(),
                insn: "mov edi, 0x402038".to_string(),
                context: Vec::new(),
            }],
        );
        let idx = XrefIndex {
            to_target,
            scanned_insns: 1,
            capped: false,
        };
        attach_native_xrefs(&mut strings, &idx);
        assert_eq!(strings[0].value, "Usage: ./tape <flag>");
        assert_eq!(strings[0].va, Some(0x402038));
        assert_eq!(strings[0].offset, 0x2038);
        assert_eq!(strings[0].tag, "user_msg");
        assert_eq!(strings[0].xrefs, vec!["0x4014e7".to_string()]);
    }
}

//! Streaming multi-hop container resolution (`ZIP`/`APK`/`JAR`, `PyInstaller`/`PYZ`, `Mach-O Fat`).

use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::engine::request::{
    parse_member_hops, MAX_MEMBER_DECOMPRESS_BYTES, MAX_TOTAL_DECOMPRESS_BYTES,
};
use crate::formats::native::{is_fat_macho, list_fat_slices};
use crate::formats::pyinstaller::{
    detect_and_parse_pyinstaller, extract_pyi_entry, extract_pyz_module, list_pyz_modules,
};
use crate::formats::zip::{extract_zip_member_streaming, read_zip_directory_streaming};

#[derive(Debug, Clone)]
pub struct ResolvedPayload {
    pub display_name: String,
    pub member_chain: Vec<String>,
    pub data: Vec<u8>,
    pub source_file_path: Option<PathBuf>,
    pub container_kind: Option<String>,
    pub warnings: Vec<String>,
}

fn is_zip_magic(head: &[u8]) -> bool {
    head.len() >= 4
        && (&head[0..4] == b"PK\x03\x04"
            || &head[0..4] == b"PK\x05\x06"
            || &head[0..4] == b"PK\x07\x08")
}

fn detect_streaming_container<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<Option<String>, String> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed seeking file start: {}", e))?;
    let mut head = [0u8; 16];
    let peek_len = file_len.min(head.len() as u64) as usize;
    reader
        .read_exact(&mut head[..peek_len])
        .map_err(|e| format!("failed peeking file header: {}", e))?;

    if is_zip_magic(&head[..peek_len]) {
        return Ok(Some("ZIP".to_string()));
    }
    if peek_len >= 4 && &head[0..4] == b"PYZ\x00" {
        return Ok(Some("PYZ".to_string()));
    }
    if detect_and_parse_pyinstaller(reader, file_len).is_some() {
        return Ok(Some("PyInstaller".to_string()));
    }
    Ok(None)
}

/// Checks via `File + Seek` whether `file_path` is a top-level streaming container (`ZIP`, `PYZ`, or `PyInstaller`).
pub fn is_streaming_container_file(file_path: &Path) -> Result<Option<String>, String> {
    let meta = fs::metadata(file_path)
        .map_err(|e| format!("cannot stat '{}': {}", file_path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", file_path.display()));
    }
    let file_len = meta.len();
    if file_len == 0 {
        return Ok(None);
    }
    let mut file = File::open(file_path)
        .map_err(|e| format!("cannot open '{}': {}", file_path.display(), e))?;
    detect_streaming_container(&mut file, file_len)
}

fn format_sample_list<'a, I: Iterator<Item = &'a str>>(items: I, query: &str) -> String {
    let all: Vec<&str> = items.collect();
    if all.is_empty() {
        return "<empty>".to_string();
    }
    let mut matched: Vec<&str> = all
        .iter()
        .copied()
        .filter(|name| name.contains(query) || query.contains(name))
        .take(10)
        .collect();
    if matched.is_empty() {
        matched = all.into_iter().take(10).collect();
    }
    matched.join(", ")
}

fn normalize_slice_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => "aarch64".to_string(),
        "x64" | "amd64" | "x86_64" | "x86-64" => "x86_64".to_string(),
        "i386" | "i686" | "x86" => "x86".to_string(),
        "armv7" | "arm" => "arm".to_string(),
        other => other.to_string(),
    }
}

fn resolve_hop_streaming<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    hop: &str,
    remaining_budget: usize,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    let member_cap = remaining_budget.min(MAX_MEMBER_DECOMPRESS_BYTES);
    if member_cap == 0 {
        return Err("decompression budget exhausted before resolving container hop".to_string());
    }

    if let Some(name) = hop.strip_prefix("pyi:") {
        let info = detect_and_parse_pyinstaller(reader, len)
            .ok_or_else(|| "target container is not a PyInstaller archive".to_string())?;
        warnings.extend(info.warnings.clone());
        if !info.entries.iter().any(|e| e.name == name) {
            let sample = format_sample_list(info.entries.iter().map(|e| e.name.as_str()), name);
            return Err(format!(
                "PyInstaller entry '{}' not found (sample entries: {})",
                name, sample
            ));
        }
        return extract_pyi_entry(reader, &info, name, member_cap);
    }

    if let Some(mod_name) = hop.strip_prefix("pyz:") {
        if let Some(info) = detect_and_parse_pyinstaller(reader, len) {
            warnings.extend(info.warnings.clone());
            let pyz_name = info
                .pyz_archive
                .as_deref()
                .ok_or_else(|| "PyInstaller archive contains no embedded PYZ entry".to_string())?;
            let pyz_bytes = extract_pyi_entry(reader, &info, pyz_name, member_cap)?;
            return extract_pyz_with_samples(&pyz_bytes, mod_name, info.python_version, member_cap);
        }

        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("failed seeking PYZ header: {}", e))?;
        let mut magic = [0u8; 4];
        if len >= 12 && reader.read_exact(&mut magic).is_ok() && &magic == b"PYZ\x00" {
            if len > member_cap as u64 {
                return Err(format!(
                    "PYZ archive ({} bytes) exceeds remaining budget ({} bytes)",
                    len, member_cap
                ));
            }
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("failed rewinding PYZ archive: {}", e))?;
            let mut pyz_bytes = vec![0u8; len as usize];
            reader
                .read_exact(&mut pyz_bytes)
                .map_err(|e| format!("failed reading PYZ archive: {}", e))?;
            return extract_pyz_with_samples(&pyz_bytes, mod_name, 0, member_cap);
        }

        return Err("target container is neither a PyInstaller archive nor a PYZ archive".to_string());
    }

    if let Some(arch) = hop.strip_prefix("slice:") {
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("failed seeking Fat Mach-O header: {}", e))?;
        let hdr_len = len.min(4096) as usize;
        let mut hdr = vec![0u8; hdr_len];
        reader
            .read_exact(&mut hdr)
            .map_err(|e| format!("failed reading Fat Mach-O header: {}", e))?;
        if !is_fat_macho(&hdr) {
            return Err("target binary is not a Mach-O universal (Fat) binary".to_string());
        }
        let slices = list_fat_slices(&hdr);
        let target_norm = normalize_slice_arch(arch);
        let chosen = slices
            .iter()
            .find(|s| normalize_slice_arch(&s.arch) == target_norm)
            .ok_or_else(|| {
                let sample = format_sample_list(slices.iter().map(|s| s.arch.as_str()), arch);
                format!(
                    "Mach-O Fat slice '{}' not found (available slices: {})",
                    arch, sample
                )
            })?;

        if chosen.size > member_cap as u64 {
            return Err(format!(
                "Mach-O Fat slice '{}' ({} bytes) exceeds remaining budget ({} bytes)",
                chosen.arch, chosen.size, member_cap
            ));
        }
        let end = chosen
            .offset
            .checked_add(chosen.size)
            .ok_or_else(|| "Mach-O Fat slice offset overflow".to_string())?;
        if end > len {
            return Err(format!(
                "Mach-O Fat slice '{}' range {}..{} out of bounds ({})",
                chosen.arch, chosen.offset, end, len
            ));
        }
        reader
            .seek(SeekFrom::Start(chosen.offset))
            .map_err(|e| format!("failed seeking Mach-O Fat slice '{}': {}", chosen.arch, e))?;
        let mut out = vec![0u8; chosen.size as usize];
        reader
            .read_exact(&mut out)
            .map_err(|e| format!("failed reading Mach-O Fat slice '{}': {}", chosen.arch, e))?;
        return Ok(out);
    }

    let entries = read_zip_directory_streaming(reader, len)?;
    let norm_hop = hop.replace('\\', "/");
    let hop_low = norm_hop.to_ascii_lowercase();
    let entry = entries
        .iter()
        .find(|e| e.name == hop)
        .or_else(|| entries.iter().find(|e| e.name.replace('\\', "/") == norm_hop))
        .or_else(|| {
            entries
                .iter()
                .find(|e| e.name.replace('\\', "/").to_ascii_lowercase() == hop_low)
        })
        .or_else(|| {
            // Allow unique basename/suffix match for ZIPs with non-UTF-8 (e.g. GBK) directory prefixes.
            let suffix = format!("/{}", norm_hop.trim_start_matches('/'));
            let matches: Vec<_> = entries
                .iter()
                .filter(|e| {
                    let en = e.name.replace('\\', "/");
                    en.ends_with(&suffix)
                        || en
                            .rsplit('/')
                            .next()
                            .is_some_and(|base| base.eq_ignore_ascii_case(&norm_hop))
                })
                .collect();
            (matches.len() == 1).then(|| matches[0])
        })
        .ok_or_else(|| {
            let sample = format_sample_list(entries.iter().map(|e| e.name.as_str()), hop);
            format!(
                "archive member '{}' not found (sample entries: {})",
                hop, sample
            )
        })?;
    extract_zip_member_streaming(reader, entry, member_cap)
}

fn extract_pyz_with_samples(
    pyz_bytes: &[u8],
    mod_name: &str,
    python_ver: u32,
    member_cap: usize,
) -> Result<Vec<u8>, String> {
    match extract_pyz_module(pyz_bytes, mod_name, python_ver, member_cap) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            if err.contains("not found") {
                if let Ok((false, mods)) = list_pyz_modules(pyz_bytes) {
                    let sample = format_sample_list(mods.iter().map(String::as_str), mod_name);
                    return Err(format!(
                        "module '{}' not found in PYZ archive (sample modules: {})",
                        mod_name, sample
                    ));
                }
            }
            Err(err)
        }
    }
}

/// Resolves a target input file or up to 3 `::`-delimited container member hops within bounded RAM/decompression budgets.
pub fn resolve_target_payload(
    file_path: &Path,
    member: Option<&str>,
    max_input_bytes: u64,
) -> Result<ResolvedPayload, String> {
    if max_input_bytes == 0 {
        return Err("max_input_bytes must be greater than 0".to_string());
    }
    let meta = fs::metadata(file_path)
        .map_err(|e| format!("cannot stat input file '{}': {}", file_path.display(), e))?;
    if !meta.is_file() {
        return Err(format!(
            "input path '{}' is not a regular file",
            file_path.display()
        ));
    }
    let file_len = meta.len();
    if file_len == 0 {
        return Err(format!("input file '{}' is empty (0 bytes)", file_path.display()));
    }
    if file_len > max_input_bytes {
        return Err(format!(
            "input file '{}' size ({} bytes) exceeds max_input_bytes ({} bytes)",
            file_path.display(),
            file_len,
            max_input_bytes
        ));
    }

    let base_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| file_path.display().to_string());

    let mut file = File::open(file_path)
        .map_err(|e| format!("cannot open input file '{}': {}", file_path.display(), e))?;

    let Some(member_raw) = member else {
        if let Some(kind) = detect_streaming_container(&mut file, file_len)? {
            return Ok(ResolvedPayload {
                display_name: base_name,
                member_chain: Vec::new(),
                data: Vec::new(),
                source_file_path: Some(file_path.to_path_buf()),
                container_kind: Some(kind),
                warnings: Vec::new(),
            });
        }

        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("failed seeking input file '{}': {}", file_path.display(), e))?;
        let mut data = Vec::with_capacity(file_len.min(16 * 1024 * 1024) as usize);
        file.by_ref()
            .take(max_input_bytes.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| format!("failed reading input file '{}': {}", file_path.display(), e))?;
        if (data.len() as u64) > max_input_bytes {
            return Err(format!(
                "input file '{}' grew beyond max_input_bytes ({} bytes)",
                file_path.display(),
                max_input_bytes
            ));
        }

        return Ok(ResolvedPayload {
            display_name: base_name,
            member_chain: Vec::new(),
            data,
            source_file_path: Some(file_path.to_path_buf()),
            container_kind: None,
            warnings: Vec::new(),
        });
    };

    let hops = parse_member_hops(member_raw)?;
    let mut remaining_budget = MAX_TOTAL_DECOMPRESS_BYTES;
    let mut warnings = Vec::new();

    // Hop 0 runs directly against File + Seek without loading the outer container into memory.
    let mut current =
        resolve_hop_streaming(&mut file, file_len, &hops[0], remaining_budget, &mut warnings)?;
    remaining_budget = remaining_budget.saturating_sub(current.len());

    // Subsequent hops (1..3) operate in memory over Cursor<&[u8]>.
    for hop in &hops[1..] {
        if remaining_budget == 0 {
            return Err(format!(
                "cumulative decompression budget ({} bytes) exhausted before hop '{}'",
                MAX_TOTAL_DECOMPRESS_BYTES, hop
            ));
        }
        let cur_len = current.len() as u64;
        let mut cur = Cursor::new(current.as_slice());
        let next = resolve_hop_streaming(&mut cur, cur_len, hop, remaining_budget, &mut warnings)?;
        remaining_budget = remaining_budget.saturating_sub(next.len());
        current = next;
    }

    Ok(ResolvedPayload {
        display_name: format!("{}::{}", base_name, hops.join("::")),
        member_chain: hops,
        data: current,
        source_file_path: Some(file_path.to_path_buf()),
        container_kind: None,
        warnings,
    })
}

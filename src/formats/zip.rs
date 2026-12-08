//! Safe, non-extracting ZIP / APK / JAR container parser with zip-bomb & path-traversal checks.

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};

use miniz_oxide::inflate::decompress_to_vec_with_limit;

use crate::engine::request::{MAX_MEMBER_DECOMPRESS_BYTES, MAX_TOTAL_DECOMPRESS_BYTES};
use crate::formats::{ArchiveEntry, FormatInfo, ParsedBinary, SectionInfo};

const MAX_ARCHIVE_MEMBERS: usize = 512;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: u64 = 200;

#[inline]
fn u16_le(d: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = d.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

#[inline]
fn u32_le(d: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

pub fn parse_zip(data: &[u8]) -> ParsedBinary {
    let mut warnings = Vec::new();
    let mut entries = Vec::new();

    // Locate End of Central Directory (EOCD: PK\x05\x06) scanning backwards up to 65557 bytes
    let eocd_pos = find_eocd(data);
    if let Some(eocd) = eocd_pos {
        let total_entries = u16_le(data, eocd + 10).unwrap_or(0) as usize;
        let cd_offset = u32_le(data, eocd + 16).unwrap_or(0) as usize;
        let mut pos = cd_offset;
        let mut expanded_total: u64 = 0;

        if total_entries > MAX_ARCHIVE_MEMBERS {
            warnings.push(format!(
                "Archive member count ({}) exceeds safety cap ({})",
                total_entries, MAX_ARCHIVE_MEMBERS
            ));
        }

        for _ in 0..total_entries.min(MAX_ARCHIVE_MEMBERS) {
            if pos + 46 > data.len() || data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
                warnings.push("Central directory entry malformed or truncated".to_string());
                break;
            }
            let gp_flag = u16_le(data, pos + 8).unwrap_or(0);
            let method = u16_le(data, pos + 10).unwrap_or(0);
            let comp_size = u32_le(data, pos + 20).unwrap_or(0) as u64;
            let uncomp_size = u32_le(data, pos + 24).unwrap_or(0) as u64;
            let name_len = u16_le(data, pos + 28).unwrap_or(0) as usize;
            let extra_len = u16_le(data, pos + 30).unwrap_or(0) as usize;
            let comment_len = u16_le(data, pos + 32).unwrap_or(0) as usize;
            let local_off = u32_le(data, pos + 42).unwrap_or(0) as u64;

            let name_end = pos + 46 + name_len;
            if name_end > data.len() {
                break;
            }
            let name = String::from_utf8_lossy(&data[pos + 46..name_end]).into_owned();
            let encrypted = (gp_flag & 0x1) != 0;
            let mut flags = Vec::new();

            if is_unsafe_path(&name) {
                flags.push("unsafe_path_traversal".to_string());
                warnings.push(format!("Unsafe archive member path: {}", name));
            }
            if encrypted {
                flags.push("encrypted".to_string());
            }
            if comp_size > 0 && uncomp_size / comp_size > MAX_COMPRESSION_RATIO {
                flags.push("high_compression_ratio".to_string());
                warnings.push(format!("High compression ratio on member: {}", name));
            } else if uncomp_size > 0 && comp_size == 0 {
                flags.push("suspicious_zero_compressed_size".to_string());
            }

            expanded_total = expanded_total.saturating_add(uncomp_size);
            entries.push(ArchiveEntry {
                name,
                offset: local_off,
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                method: compression_name(method).to_string(),
                encrypted,
                flags,
            });

            pos = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        }

        if expanded_total > MAX_ARCHIVE_TOTAL_BYTES {
            warnings.push(format!(
                "Archive expanded size ({} bytes) exceeds safety budget ({} bytes)",
                expanded_total, MAX_ARCHIVE_TOTAL_BYTES
            ));
        }
    } else {
        warnings.push("ZIP EOCD record not found; archive may be truncated or streaming".to_string());
    }

    let has_android_manifest = entries.iter().any(|e| e.name == "AndroidManifest.xml");
    let has_classes_dex = entries
        .iter()
        .any(|e| e.name == "classes.dex" || e.name.ends_with(".dex"));
    let has_jar_manifest = entries
        .iter()
        .any(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"));

    let (kind, subtype) = if has_android_manifest && has_classes_dex {
        ("APK", "Android APK Archive")
    } else if has_jar_manifest {
        ("JAR", "Java JAR Archive")
    } else {
        ("ZIP", "ZIP Container")
    };

    let sections = vec![SectionInfo {
        name: ".archive".to_string(),
        offset: 0,
        size: data.len() as u64,
        virtual_address: 0,
        virtual_size: data.len() as u64,
        permissions: "r--".to_string(),
        entropy: 0.0,
        flags: Vec::new(),
    }];

    ParsedBinary {
        format: FormatInfo {
            kind: kind.to_string(),
            architecture: "container".to_string(),
            bitness: None,
            endianness: Some("little".to_string()),
            entry_point: None,
            subtype: subtype.to_string(),
            mitigations: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            archive_entries: entries,
            warnings,
        },
        sections,
    }
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            return Some(i);
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    None
}

fn is_unsafe_path(name: &str) -> bool {
    let norm = name.replace('\\', "/");
    if norm.starts_with('/') || norm.contains(':') {
        return true;
    }
    norm.split('/').any(|seg| seg == "..")
}

fn compression_name(m: u16) -> &'static str {
    match m {
        0 => "stored",
        8 => "deflate",
        9 => "deflate64",
        12 => "bzip2",
        14 => "lzma",
        93 => "zstd",
        _ => "other",
    }
}

// ============================================================================
// v0.3.0 Streaming ZIP / APK / JAR Helpers
// ============================================================================

const MAX_STREAMING_ZIP_ENTRIES: usize = 8192;
const MAX_STREAMING_CD_BYTES: u64 = 16 * 1024 * 1024;
const ZIP64_SENTINEL_U32: u64 = 0xFFFF_FFFF;
const ZIP64_SENTINEL_U16: u64 = 0xFFFF;

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub local_header_off: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: u16,
    pub encrypted: bool,
    pub unsafe_path: bool,
}

#[inline]
fn u64_le(d: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let b: [u8; 8] = d.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn find_eocd_streaming(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let mut fallback = None;
    let mut i = tail.len() - 22;
    loop {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16_le(tail, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len == tail.len() {
                return Some(i);
            }
            if fallback.is_none() {
                fallback = Some(i);
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    fallback
}

fn apply_zip64_extra(
    extra: &[u8],
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    local_off: &mut u64,
) {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16_le(extra, pos).unwrap_or(0);
        let data_len = u16_le(extra, pos + 2).unwrap_or(0) as usize;
        let data_start = pos + 4;
        let Some(data_end) = data_start.checked_add(data_len) else {
            break;
        };
        if data_end > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            let mut zpos = data_start;
            if *uncomp_size == ZIP64_SENTINEL_U32 && zpos + 8 <= data_end {
                if let Some(v) = u64_le(extra, zpos) {
                    *uncomp_size = v;
                    zpos += 8;
                }
            }
            if *comp_size == ZIP64_SENTINEL_U32 && zpos + 8 <= data_end {
                if let Some(v) = u64_le(extra, zpos) {
                    *comp_size = v;
                    zpos += 8;
                }
            }
            if *local_off == ZIP64_SENTINEL_U32 && zpos + 8 <= data_end {
                if let Some(v) = u64_le(extra, zpos) {
                    *local_off = v;
                }
            }
            break;
        }
        pos = data_end;
    }
}

/// Reads a ZIP Central Directory using streaming `Read + Seek` without loading the archive body into memory.
pub fn read_zip_directory_streaming<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<Vec<ZipEntryMeta>, String> {
    if file_len < 22 {
        return Err("file too small to be a ZIP archive".to_string());
    }

    let tail_window = file_len.min((22 + 65_535) as u64);
    let tail_start = file_len - tail_window;
    reader
        .seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("failed seeking ZIP EOCD tail: {}", e))?;
    let mut tail = vec![0u8; tail_window as usize];
    reader
        .read_exact(&mut tail)
        .map_err(|e| format!("failed reading ZIP EOCD tail: {}", e))?;

    let eocd_rel = find_eocd_streaming(&tail)
        .ok_or_else(|| "ZIP EOCD record not found; archive may be truncated or corrupt".to_string())?;
    let eocd_abs = tail_start + eocd_rel as u64;

    let mut total_entries = u64::from(u16_le(&tail, eocd_rel + 10).unwrap_or(0));
    let mut cd_size = u64::from(u32_le(&tail, eocd_rel + 12).unwrap_or(0));
    let mut cd_offset = u64::from(u32_le(&tail, eocd_rel + 16).unwrap_or(0));

    if (total_entries == ZIP64_SENTINEL_U16
        || cd_size == ZIP64_SENTINEL_U32
        || cd_offset == ZIP64_SENTINEL_U32)
        && eocd_abs >= 20
    {
        reader
            .seek(SeekFrom::Start(eocd_abs - 20))
            .map_err(|e| format!("failed seeking ZIP64 locator: {}", e))?;
        let mut loc = [0u8; 20];
        if reader.read_exact(&mut loc).is_ok() && &loc[0..4] == b"PK\x06\x07" {
            if let Some(z64_off) = u64_le(&loc, 8) {
                if z64_off.checked_add(56).is_some_and(|end| end <= file_len) {
                    reader
                        .seek(SeekFrom::Start(z64_off))
                        .map_err(|e| format!("failed seeking ZIP64 EOCD: {}", e))?;
                    let mut z64 = [0u8; 56];
                    if reader.read_exact(&mut z64).is_ok() && &z64[0..4] == b"PK\x06\x06" {
                        total_entries = u64_le(&z64, 32).unwrap_or(total_entries);
                        cd_size = u64_le(&z64, 40).unwrap_or(cd_size);
                        cd_offset = u64_le(&z64, 48).unwrap_or(cd_offset);
                    }
                }
            }
        }
    }

    if total_entries == 0 {
        return Ok(Vec::new());
    }
    if cd_offset >= file_len {
        return Err(format!(
            "ZIP central directory offset ({}) exceeds file length ({})",
            cd_offset, file_len
        ));
    }

    let available_after_cd = file_len - cd_offset;
    let cd_read_u64 = if cd_size == 0 {
        available_after_cd.min(MAX_STREAMING_CD_BYTES)
    } else {
        cd_size.min(available_after_cd).min(MAX_STREAMING_CD_BYTES)
    };
    reader
        .seek(SeekFrom::Start(cd_offset))
        .map_err(|e| format!("failed seeking ZIP central directory: {}", e))?;
    let mut cd_buf = vec![0u8; cd_read_u64 as usize];
    reader
        .read_exact(&mut cd_buf)
        .map_err(|e| format!("failed reading ZIP central directory: {}", e))?;

    let capped_entries = total_entries.min(MAX_STREAMING_ZIP_ENTRIES as u64) as usize;
    let mut out = Vec::with_capacity(capped_entries.min(512));
    let mut pos = 0usize;

    for _ in 0..capped_entries {
        if pos + 46 > cd_buf.len() || cd_buf.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            break;
        }
        let gp_flag = u16_le(&cd_buf, pos + 8).unwrap_or(0);
        let method = u16_le(&cd_buf, pos + 10).unwrap_or(0);
        let mut comp_size = u64::from(u32_le(&cd_buf, pos + 20).unwrap_or(0));
        let mut uncomp_size = u64::from(u32_le(&cd_buf, pos + 24).unwrap_or(0));
        let name_len = u16_le(&cd_buf, pos + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(&cd_buf, pos + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(&cd_buf, pos + 32).unwrap_or(0) as usize;
        let mut local_header_off = u64::from(u32_le(&cd_buf, pos + 42).unwrap_or(0));

        let Some(name_end) = pos.checked_add(46).and_then(|p| p.checked_add(name_len)) else {
            break;
        };
        let Some(extra_end) = name_end.checked_add(extra_len) else {
            break;
        };
        let Some(next_pos) = extra_end.checked_add(comment_len) else {
            break;
        };
        if name_end > cd_buf.len() {
            break;
        }

        let name = String::from_utf8_lossy(&cd_buf[pos + 46..name_end]).into_owned();
        if extra_len > 0 && extra_end <= cd_buf.len() {
            apply_zip64_extra(
                &cd_buf[name_end..extra_end],
                &mut uncomp_size,
                &mut comp_size,
                &mut local_header_off,
            );
        }

        let encrypted = (gp_flag & 0x1) != 0;
        let unsafe_path = is_unsafe_path(&name);
        out.push(ZipEntryMeta {
            name,
            local_header_off,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            method,
            encrypted,
            unsafe_path,
        });

        pos = next_pos;
    }

    Ok(out)
}

/// Extracts a single ZIP member with bounded streaming read and zip-bomb-safe inflate.
pub fn extract_zip_member_streaming<R: Read + Seek>(
    reader: &mut R,
    entry: &ZipEntryMeta,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if entry.unsafe_path {
        return Err(format!(
            "refusing unsafe archive member path '{}'",
            entry.name
        ));
    }
    if entry.encrypted {
        return Err(format!(
            "cannot extract encrypted archive member '{}'",
            entry.name
        ));
    }

    let effective_max = max_bytes.min(MAX_MEMBER_DECOMPRESS_BYTES);
    if entry.uncompressed_size > effective_max as u64 {
        return Err(format!(
            "archive member '{}' declared uncompressed size ({} bytes) exceeds limit ({} bytes)",
            entry.name, entry.uncompressed_size, effective_max
        ));
    }
    if entry.compressed_size == 0 && entry.uncompressed_size > 0 {
        return Err(format!(
            "archive member '{}' has zero compressed size for non-empty payload",
            entry.name
        ));
    }

    let max_comp_read = effective_max.saturating_add(64 * 1024);
    if entry.compressed_size > max_comp_read as u64 {
        return Err(format!(
            "archive member '{}' compressed size ({} bytes) exceeds read safety cap ({} bytes)",
            entry.name, entry.compressed_size, max_comp_read
        ));
    }
    if entry.method == 0 && entry.compressed_size > effective_max as u64 {
        return Err(format!(
            "stored archive member '{}' size ({} bytes) exceeds limit ({} bytes)",
            entry.name, entry.compressed_size, effective_max
        ));
    }

    reader
        .seek(SeekFrom::Start(entry.local_header_off))
        .map_err(|e| format!("failed seeking local header for '{}': {}", entry.name, e))?;
    let mut lfh = [0u8; 30];
    reader
        .read_exact(&mut lfh)
        .map_err(|e| format!("failed reading local header for '{}': {}", entry.name, e))?;
    if &lfh[0..4] != b"PK\x03\x04" {
        return Err(format!(
            "invalid ZIP local file header signature for '{}'",
            entry.name
        ));
    }
    let lfh_flag = u16_le(&lfh, 6).unwrap_or(0);
    if (lfh_flag & 0x1) != 0 {
        return Err(format!(
            "cannot extract encrypted archive member '{}'",
            entry.name
        ));
    }
    let lfh_name_len = u16_le(&lfh, 26).unwrap_or(0) as i64;
    let lfh_extra_len = u16_le(&lfh, 28).unwrap_or(0) as i64;
    reader
        .seek(SeekFrom::Current(lfh_name_len + lfh_extra_len))
        .map_err(|e| format!("failed skipping local header extras for '{}': {}", entry.name, e))?;

    let mut comp = Vec::with_capacity((entry.compressed_size as usize).min(1024 * 1024));
    reader
        .by_ref()
        .take(entry.compressed_size)
        .read_to_end(&mut comp)
        .map_err(|e| format!("failed reading member '{}' payload: {}", entry.name, e))?;
    if (comp.len() as u64) != entry.compressed_size {
        return Err(format!(
            "truncated member '{}' payload: expected {} bytes, got {}",
            entry.name,
            entry.compressed_size,
            comp.len()
        ));
    }

    match entry.method {
        0 => {
            if comp.len() > effective_max {
                return Err(format!(
                    "stored member '{}' ({} bytes) exceeds limit ({} bytes)",
                    entry.name,
                    comp.len(),
                    effective_max
                ));
            }
            Ok(comp)
        }
        8 => decompress_to_vec_with_limit(&comp, effective_max).map_err(|e| {
            format!(
                "deflate bounded decompression failed for '{}' (limit {} bytes): {:?}",
                entry.name, effective_max, e
            )
        }),
        other => Err(format!(
            "unsupported ZIP compression method {} for '{}'",
            other, entry.name
        )),
    }
}

fn apk_dex_order(name: &str) -> Option<u32> {
    if name == "classes.dex" {
        return Some(1);
    }
    let rest = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: u32 = rest.parse().ok()?;
    if idx >= 2 {
        Some(idx)
    } else {
        None
    }
}

/// Extracts `classes.dex`, `classes2.dex`, ... in numeric order within `total_budget`,
/// degrading gracefully with a warning if later DEX files would exceed the remaining budget.
pub fn extract_apk_dex_files_budgeted<R: Read + Seek>(
    reader: &mut R,
    entries: &[ZipEntryMeta],
    total_budget: usize,
) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let mut dex_entries: Vec<(u32, &ZipEntryMeta)> = entries
        .iter()
        .filter_map(|e| apk_dex_order(&e.name).map(|idx| (idx, e)))
        .collect();
    dex_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));

    let mut remaining = total_budget.min(MAX_TOTAL_DECOMPRESS_BYTES);
    let mut out = Vec::new();
    let mut warnings = Vec::new();

    for (_, entry) in dex_entries {
        if entry.uncompressed_size > MAX_MEMBER_DECOMPRESS_BYTES as u64 {
            warnings.push(format!(
                "Skipped '{}' because declared size ({} bytes) exceeds single-member cap ({} bytes)",
                entry.name, entry.uncompressed_size, MAX_MEMBER_DECOMPRESS_BYTES
            ));
            continue;
        }
        if entry.uncompressed_size > remaining as u64 {
            warnings.push(format!(
                "Multi-DEX budget limit reached ({} bytes remaining); skipping '{}' and remaining DEX files",
                remaining, entry.name
            ));
            break;
        }

        let member_cap = remaining.min(MAX_MEMBER_DECOMPRESS_BYTES);
        match extract_zip_member_streaming(reader, entry, member_cap) {
            Ok(bytes) => {
                remaining = remaining.saturating_sub(bytes.len());
                out.push((entry.name.clone(), bytes));
            }
            Err(err) => {
                warnings.push(format!(
                    "Multi-DEX extraction stopped at '{}': {}",
                    entry.name, err
                ));
                break;
            }
        }
    }

    (out, warnings)
}

/// Detects common commercial Android APK packers/protectors from native `.so` entry names.
pub fn detect_apk_packers(entries: &[ZipEntryMeta]) -> Vec<String> {
    let mut found: BTreeSet<&'static str> = BTreeSet::new();
    for entry in entries {
        let norm = entry.name.replace('\\', "/");
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        if base.starts_with("libjiagu") && base.ends_with(".so") {
            found.insert("360 Jiagu");
        }
        if (base.starts_with("libSecShell") || base.starts_with("libDexHelper"))
            && base.ends_with(".so")
        {
            found.insert("Bangcle/SecNeo");
        }
        if base == "libexec.so" || base == "libexecmain.so" {
            found.insert("Ijiami");
        }
        if (base.starts_with("libshella-") && base.ends_with(".so")) || base == "libtup.so" {
            found.insert("Tencent Legu");
        }
        if base == "libddog.so" || base == "libfdog.so" {
            found.insert("Naga");
        }
        if base == "libbaiduprotect.so" {
            found.insert("Baidu");
        }
        if base == "libmobisec.so" {
            found.insert("Ali");
        }
    }
    found.into_iter().map(ToString::to_string).collect()
}

/// Parses a Java JAR `META-INF/MANIFEST.MF`, handling 72-byte continuation lines starting with `' '`.
pub fn parse_jar_manifest(manifest_bytes: &[u8]) -> (Option<String>, Vec<(String, String)>) {
    let text = String::from_utf8_lossy(manifest_bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");

    let mut logical_lines: Vec<String> = Vec::new();
    for raw_line in normalized.split('\n') {
        if let Some(cont) = raw_line.strip_prefix(' ') {
            if let Some(last) = logical_lines.last_mut() {
                last.push_str(cont);
                continue;
            }
        }
        if raw_line.is_empty() {
            if !logical_lines.is_empty() {
                // End of main attributes section.
                break;
            }
            continue;
        }
        logical_lines.push(raw_line.to_string());
    }

    let mut main_class = None;
    let mut attributes = Vec::with_capacity(logical_lines.len());
    for line in logical_lines {
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim().to_string();
            let v = val.trim().to_string();
            if k.eq_ignore_ascii_case("Main-Class") && main_class.is_none() && !v.is_empty() {
                main_class = Some(v.clone());
            }
            if !k.is_empty() {
                attributes.push((k, v));
            }
        }
    }

    (main_class, attributes)
}

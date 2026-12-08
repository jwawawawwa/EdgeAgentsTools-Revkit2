//! Safe, non-extracting ZIP / APK / JAR container parser with zip-bomb & path-traversal checks.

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

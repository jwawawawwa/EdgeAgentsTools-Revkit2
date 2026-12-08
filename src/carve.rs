//! Overlay detection and embedded magic-header artifact scanning (carving hints).

use crate::entropy::shannon_entropy;
use crate::formats::{FormatInfo, SectionInfo};

const MAX_EMBEDDED_ARTIFACTS: usize = 64;

#[derive(Debug, Clone)]
pub struct OverlayInfo {
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub magic_hint: String,
}

#[derive(Debug, Clone)]
pub struct EmbeddedArtifact {
    pub kind: String,
    pub offset: u64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CarveReport {
    pub overlay: Option<OverlayInfo>,
    pub embedded_artifacts: Vec<EmbeddedArtifact>,
}

struct MagicSig {
    kind: &'static str,
    detail: &'static str,
    bytes: &'static [u8],
}

const MAGIC_SIGS: &[MagicSig] = &[
    MagicSig { kind: "ZIP", detail: "ZIP local file header (PK\\x03\\x04)", bytes: b"PK\x03\x04" },
    MagicSig { kind: "ELF", detail: "ELF binary header (\\x7fELF)", bytes: b"\x7fELF" },
    MagicSig { kind: "PNG", detail: "PNG image header", bytes: b"\x89PNG\r\n\x1a\n" },
    MagicSig { kind: "PDF", detail: "PDF document header", bytes: b"%PDF-1." },
    MagicSig { kind: "GZIP", detail: "GZIP compressed stream", bytes: b"\x1f\x8b\x08\x00" },
    MagicSig { kind: "ZSTD", detail: "Zstandard frame header", bytes: b"\x28\xb5\x2f\xfd" },
    MagicSig { kind: "SQLite", detail: "SQLite 3 database header", bytes: b"SQLite format 3\0" },
];

pub fn detect_overlay_and_artifacts(
    data: &[u8],
    format: &FormatInfo,
    sections: &[SectionInfo],
) -> CarveReport {
    let overlay = detect_overlay(data, format, sections);
    let embedded_artifacts = scan_embedded_magic(data);
    CarveReport {
        overlay,
        embedded_artifacts,
    }
}

fn detect_overlay(
    data: &[u8],
    format: &FormatInfo,
    sections: &[SectionInfo],
) -> Option<OverlayInfo> {
    let file_len = data.len() as u64;
    let expected_end: u64 = match format.kind.as_str() {
        "PE" => sections
            .iter()
            .map(|s| s.offset.saturating_add(s.size))
            .max()
            .unwrap_or(0),
        "ELF" => {
            let sec_end = sections
                .iter()
                .map(|s| s.offset.saturating_add(s.size))
                .max()
                .unwrap_or(0);
            // Also include section header table end if present
            let sh_end = elf_sh_table_end(data).unwrap_or(0);
            sec_end.max(sh_end)
        }
        "ZIP" | "APK" | "JAR" => zip_eocd_end(data).unwrap_or(file_len),
        _ => return None,
    };

    if expected_end > 0 && file_len > expected_end.saturating_add(64) {
        let start = expected_end as usize;
        let slice = &data[start..];
        let ent = shannon_entropy(slice);
        let hint = identify_magic_hint(slice);
        Some(OverlayInfo {
            offset: expected_end,
            size: file_len - expected_end,
            entropy: ent,
            magic_hint: hint.to_string(),
        })
    } else {
        None
    }
}

fn elf_sh_table_end(data: &[u8]) -> Option<u64> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let is_64 = data[4] == 2;
    let le = data[5] != 2;
    if is_64 {
        let shoff = if le {
            u64::from_le_bytes(data[40..48].try_into().ok()?)
        } else {
            u64::from_be_bytes(data[40..48].try_into().ok()?)
        };
        let shentsize = if le {
            u16::from_le_bytes(data[58..60].try_into().ok()?) as u64
        } else {
            u16::from_be_bytes(data[58..60].try_into().ok()?) as u64
        };
        let shnum = if le {
            u16::from_le_bytes(data[60..62].try_into().ok()?) as u64
        } else {
            u16::from_be_bytes(data[60..62].try_into().ok()?) as u64
        };
        Some(shoff.saturating_add(shentsize.saturating_mul(shnum)))
    } else {
        let shoff = if le {
            u32::from_le_bytes(data[32..36].try_into().ok()?) as u64
        } else {
            u32::from_be_bytes(data[32..36].try_into().ok()?) as u64
        };
        let shentsize = if le {
            u16::from_le_bytes(data[46..48].try_into().ok()?) as u64
        } else {
            u16::from_be_bytes(data[46..48].try_into().ok()?) as u64
        };
        let shnum = if le {
            u16::from_le_bytes(data[48..50].try_into().ok()?) as u64
        } else {
            u16::from_be_bytes(data[48..50].try_into().ok()?) as u64
        };
        Some(shoff.saturating_add(shentsize.saturating_mul(shnum)))
    }
}

fn zip_eocd_end(data: &[u8]) -> Option<u64> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let clen = u16::from_le_bytes([data[i + 20], data[i + 21]]) as u64;
            return Some((i as u64) + 22 + clen);
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    None
}

fn identify_magic_hint(slice: &[u8]) -> &'static str {
    if slice.starts_with(b"PK\x03\x04") {
        "ZIP archive"
    } else if slice.starts_with(b"\x7fELF") {
        "ELF binary"
    } else if slice.starts_with(b"MZ") {
        "PE/DOS binary"
    } else if slice.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG image"
    } else if slice.starts_with(b"%PDF-") {
        "PDF document"
    } else if slice.starts_with(b"\x1f\x8b") {
        "GZIP stream"
    } else if slice.starts_with(b"MEI\x0c") || slice.windows(8).take(64).any(|w| w == b"MEI\x0c\x0b\x0a\x0b\x0e") {
        "PyInstaller CArchive"
    } else {
        "opaque/custom data"
    }
}

fn scan_embedded_magic(data: &[u8]) -> Vec<EmbeddedArtifact> {
    let mut found = Vec::new();
    if data.len() <= 16 {
        return found;
    }

    for sig in MAGIC_SIGS {
        if found.len() >= MAX_EMBEDDED_ARTIFACTS {
            break;
        }
        let pat = sig.bytes;
        let first = pat[0];
        let mut pos = 1usize; // Skip offset 0 (outer file header)
        let limit = data.len().saturating_sub(pat.len());
        let mut per_sig = 0usize;
        while pos <= limit && found.len() < MAX_EMBEDDED_ARTIFACTS && per_sig < 12 {
            let Some(rel) = data[pos..=limit].iter().position(|&b| b == first) else {
                break;
            };
            let idx = pos + rel;
            if &data[idx..idx + pat.len()] == pat {
                // Extra validation for ELF to reduce false positives
                let valid = if sig.kind == "ELF" {
                    data.get(idx + 4)
                        .map(|&c| c == 1 || c == 2)
                        .unwrap_or(false)
                        && data
                            .get(idx + 5)
                            .map(|&d| d == 1 || d == 2)
                            .unwrap_or(false)
                } else {
                    true
                };
                if valid {
                    found.push(EmbeddedArtifact {
                        kind: sig.kind.to_string(),
                        offset: idx as u64,
                        detail: sig.detail.to_string(),
                    });
                    per_sig += 1;
                    pos = idx + pat.len();
                    continue;
                }
            }
            pos = idx + 1;
        }
    }

    // Embedded PE check: MZ followed by valid PE\0\0 at e_lfanew
    let mut pos = 64usize;
    let mut pe_hits = 0usize;
    while pos + 128 < data.len() && found.len() < MAX_EMBEDDED_ARTIFACTS && pe_hits < 8 {
        let Some(rel) = data[pos..data.len() - 64].iter().position(|&b| b == b'M') else {
            break;
        };
        let idx = pos + rel;
        if data[idx + 1] == b'Z' {
            if let Ok(arr) = data[idx + 0x3c..idx + 0x40].try_into() {
                let lfanew = u32::from_le_bytes(arr) as usize;
                if (0x40..=0x400).contains(&lfanew)
                    && idx + lfanew + 4 <= data.len()
                    && &data[idx + lfanew..idx + lfanew + 4] == b"PE\0\0"
                {
                    found.push(EmbeddedArtifact {
                        kind: "PE".to_string(),
                        offset: idx as u64,
                        detail: "Embedded PE executable (MZ + PE\\0\\0)".to_string(),
                    });
                    pe_hits += 1;
                    pos = idx + lfanew + 4;
                    continue;
                }
            }
        }
        pos = idx + 1;
    }

    found.sort_by_key(|a| a.offset);
    found
}

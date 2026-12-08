//! Known cryptographic constant scanner with exact file offsets.

const MAX_CRYPTO_FINDINGS: usize = 128;

#[derive(Debug, Clone)]
pub struct CryptoFinding {
    pub algorithm: String,
    pub variant: String,
    pub offset: u64,
    pub length: usize,
    pub confidence: String,
}

struct Signature {
    algorithm: &'static str,
    variant: &'static str,
    confidence: &'static str,
    bytes: &'static [u8],
}

const SIGNATURES: &[Signature] = &[
    Signature {
        algorithm: "AES",
        variant: "Forward S-box (Rijndael)",
        confidence: "high",
        bytes: &[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
            0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        ],
    },
    Signature {
        algorithm: "AES",
        variant: "Inverse S-box (Rijndael)",
        confidence: "high",
        bytes: &[
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
            0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "K-constants table (LE)",
        confidence: "high",
        bytes: &[
            0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71,
            0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "K-constants table (BE)",
        confidence: "high",
        bytes: &[
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91,
            0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "Initial hash H0 (LE)",
        confidence: "medium",
        bytes: &[
            0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb,
            0x72, 0xf3, 0x6e, 0x3c, 0x3a, 0xf5, 0x4f, 0xa5,
        ],
    },
    Signature {
        algorithm: "ChaCha20/Salsa20",
        variant: "Sigma 32-byte key constant",
        confidence: "high",
        bytes: b"expand 32-byte k",
    },
    Signature {
        algorithm: "ChaCha20/Salsa20",
        variant: "Tau 16-byte key constant",
        confidence: "high",
        bytes: b"expand 16-byte k",
    },
    Signature {
        algorithm: "MD5",
        variant: "T-table constants (LE)",
        confidence: "high",
        bytes: &[
            0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8,
            0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1,
        ],
    },
    Signature {
        algorithm: "MD5",
        variant: "T-table constants (BE)",
        confidence: "high",
        bytes: &[
            0xd7, 0x6a, 0xa4, 0x78, 0xe8, 0xc7, 0xb7, 0x56,
            0x24, 0x20, 0x70, 0xdb, 0xc1, 0xbd, 0xce, 0xee,
        ],
    },
    Signature {
        algorithm: "CRC32",
        variant: "IEEE 802.3 lookup table (LE)",
        confidence: "high",
        bytes: &[
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
            0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99,
        ],
    },
    Signature {
        algorithm: "Base64",
        variant: "Standard RFC 4648 alphabet",
        confidence: "medium",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    },
    Signature {
        algorithm: "Base64",
        variant: "URL-safe RFC 4648 alphabet",
        confidence: "medium",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    },
];

pub fn scan_crypto_constants(data: &[u8]) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    for sig in SIGNATURES {
        if findings.len() >= MAX_CRYPTO_FINDINGS {
            break;
        }
        let pat = sig.bytes;
        if pat.is_empty() || data.len() < pat.len() {
            continue;
        }
        let first = pat[0];
        let mut pos = 0usize;
        let limit = data.len() - pat.len();
        while pos <= limit && findings.len() < MAX_CRYPTO_FINDINGS {
            let Some(rel) = data[pos..=limit].iter().position(|&b| b == first) else {
                break;
            };
            let idx = pos + rel;
            if &data[idx..idx + pat.len()] == pat {
                findings.push(CryptoFinding {
                    algorithm: sig.algorithm.to_string(),
                    variant: sig.variant.to_string(),
                    offset: idx as u64,
                    length: pat.len(),
                    confidence: sig.confidence.to_string(),
                });
                pos = idx + pat.len();
            } else {
                pos = idx + 1;
            }
        }
    }
    findings.sort_by_key(|f| (f.offset, f.algorithm.clone(), f.variant.clone()));
    findings
}

const MAX_EXTENDED_CRYPTO_HITS: usize = 256;
const MAX_NOTABLE_BYTE_ARRAYS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedCryptoHit {
    pub algorithm: String,
    pub offset: u64,
    pub section: Option<String>,
    pub va: Option<u64>,
    pub detail: String,
}

fn find_pattern_all(data: &[u8], pattern: &[u8], max_hits: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if pattern.is_empty() || data.len() < pattern.len() || max_hits == 0 {
        return out;
    }
    let first = pattern[0];
    let limit = data.len() - pattern.len();
    let mut pos = 0usize;
    while pos <= limit && out.len() < max_hits {
        let Some(rel) = data[pos..=limit].iter().position(|&b| b == first) else {
            break;
        };
        let idx = pos + rel;
        if &data[idx..idx + pattern.len()] == pattern {
            out.push(idx);
            pos = idx + pattern.len();
        } else {
            pos = idx + 1;
        }
    }
    out
}

fn is_standard_or_urlsafe_b64(win: &[u8]) -> bool {
    win == b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        || win == b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
}

#[inline]
fn is_custom_b64_candidate_byte(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b'<' | b'>')
}

fn is_custom_b64_window(win: &[u8]) -> bool {
    if win.len() != 64 || is_standard_or_urlsafe_b64(win) {
        return false;
    }
    let mut seen = [false; 128];
    let mut alnum = 0usize;
    let mut symbols = 0usize;
    for &b in win {
        if !is_custom_b64_candidate_byte(b) {
            return false;
        }
        let idx = b as usize;
        if seen[idx] {
            return false;
        }
        seen[idx] = true;
        if b.is_ascii_alphanumeric() {
            alnum += 1;
        } else {
            symbols += 1;
        }
    }
    alnum == 62 && symbols == 2
}

fn is_code_like_section(section_name: Option<&str>) -> bool {
    let Some(name) = section_name else {
        return true;
    };
    let low = name.to_ascii_lowercase();
    low.contains("text") || low.contains("code") || low.is_empty()
}

fn detect_rc4_ksa_offsets(data: &[u8], section_name: Option<&str>) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();

    // 1. Static 256-byte identity permutation S-box [0x00, 0x01, ..., 0xff]
    if data.len() >= 256 {
        let mut i = 0usize;
        while i + 256 <= data.len() && hits.len() < 16 {
            if data[i] == 0x00 && data[i + 1] == 0x01 && data[i + 255] == 0xff {
                if data[i..i + 256]
                    .iter()
                    .enumerate()
                    .all(|(k, &b)| b == k as u8)
                {
                    hits.push((i, "Static 256-byte identity S-box [0x00..0xff]"));
                    i += 256;
                    continue;
                }
            }
            i += 1;
        }
    }

    // 2. Static 1024-byte u32 LE identity permutation [0, 1, ..., 255]
    if data.len() >= 1024 {
        let mut i = 0usize;
        while i + 1024 <= data.len() && hits.len() < 16 {
            if data[i..i + 8] == [0, 0, 0, 0, 1, 0, 0, 0]
                && data[i + 1020..i + 1024] == [0xff, 0, 0, 0]
            {
                let matches = (0..256).all(|k| {
                    let off = i + k * 4;
                    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                        == k as u32
                });
                if matches {
                    hits.push((i, "Static u32 identity S-box [0..255]"));
                    i += 1024;
                    continue;
                }
            }
            i += 4;
        }
    }

    // 3. Tight x86/x64 RC4 KSA code heuristic (avoid noisy false positives on small files)
    if data.len() >= 128 && is_code_like_section(section_name) {
        let cmp_256_pats: &[&[u8]] = &[
            &[0x3d, 0x00, 0x01, 0x00, 0x00], // cmp eax, 0x100
            &[0x81, 0xf9, 0x00, 0x01, 0x00, 0x00], // cmp ecx, 0x100
            &[0x81, 0xfa, 0x00, 0x01, 0x00, 0x00], // cmp edx, 0x100
            &[0x81, 0xfb, 0x00, 0x01, 0x00, 0x00], // cmp ebx, 0x100
            &[0x81, 0xfe, 0x00, 0x01, 0x00, 0x00], // cmp esi, 0x100
            &[0x81, 0xff, 0x00, 0x01, 0x00, 0x00], // cmp edi, 0x100
        ];
        for pat in cmp_256_pats {
            for idx in find_pattern_all(data, pat, 8) {
                let back_start = idx.saturating_sub(24);
                let has_byte_store = data[back_start..idx].windows(2).any(|w| {
                    w[0] == 0x88
                        && matches!(w[1], 0x04 | 0x0c | 0x14 | 0x1c | 0x02 | 0x01 | 0x44 | 0x4c)
                });
                let fwd_end = (idx + 128).min(data.len());
                let has_movzx_and_mask = has_byte_store
                    && data[idx..fwd_end].windows(2).any(|w| w == [0x0f, 0xb6])
                    && data[idx..fwd_end]
                        .windows(5)
                        .any(|w| w == [0x25, 0xff, 0x00, 0x00, 0x00] || w[1..5] == [0xff, 0x00, 0x00, 0x00]);
                if has_movzx_and_mask {
                    hits.push((back_start, "x86/x64 RC4 KSA 0..256 init + byte-swap loop heuristic"));
                    break;
                }
            }
        }
    }

    hits
}

/// Extended cryptographic constant & pattern scanner covering AES/SHA/MD5/CRC32/ChaCha20,
/// TEA/XTEA/XXTEA (`0x9e3779b9` & `0x61c88647` LE/BE), SM4 S-box, custom Base64 alphabets, and RC4 KSA heuristics.
pub fn scan_extended_crypto(
    data: &[u8],
    section_name: Option<&str>,
    base_offset: u64,
    base_va: Option<u64>,
) -> Vec<ExtendedCryptoHit> {
    let mut hits = Vec::new();
    let sec_owned = section_name.map(ToString::to_string);
    let make_hit = |algorithm: &str, rel_off: usize, detail: String| ExtendedCryptoHit {
        algorithm: algorithm.to_string(),
        offset: base_offset.saturating_add(rel_off as u64),
        section: sec_owned.clone(),
        va: base_va.map(|va| va.wrapping_add(rel_off as u64)),
        detail,
    };

    // 1. Existing standard signatures (AES, SHA-256, ChaCha20, MD5, CRC32, Standard/URL-safe Base64)
    for f in scan_crypto_constants(data) {
        if hits.len() >= MAX_EXTENDED_CRYPTO_HITS {
            break;
        }
        hits.push(make_hit(&f.algorithm, f.offset as usize, f.variant));
    }

    // 2. TEA / XTEA / XXTEA delta constants (0x9e3779b9 and 0x61c88647 in LE and BE)
    const TEA_DELTAS: &[(&[u8], &str)] = &[
        (&[0xb9, 0x79, 0x37, 0x9e], "delta 0x9e3779b9 (LE)"),
        (&[0x9e, 0x37, 0x79, 0xb9], "delta 0x9e3779b9 (BE)"),
        (&[0x47, 0x86, 0xc8, 0x61], "delta 0x61c88647 / -0x9e3779b9 (LE)"),
        (&[0x61, 0xc8, 0x86, 0x47], "delta 0x61c88647 / -0x9e3779b9 (BE)"),
    ];
    for &(pat, detail) in TEA_DELTAS {
        for idx in find_pattern_all(data, pat, 16) {
            if hits.len() >= MAX_EXTENDED_CRYPTO_HITS {
                break;
            }
            hits.push(make_hit("TEA/XTEA/XXTEA", idx, detail.to_string()));
        }
    }

    // 3. SM4 S-Box 16-byte prefix
    const SM4_SBOX_PREFIX: &[u8; 16] = &[
        0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
        0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    ];
    for idx in find_pattern_all(data, SM4_SBOX_PREFIX, 16) {
        if hits.len() >= MAX_EXTENDED_CRYPTO_HITS {
            break;
        }
        hits.push(make_hit("SM4", idx, "SM4 S-box prefix (16 bytes)".to_string()));
    }

    // 4. Custom 64-char Base64 alphabet (62 alphanumeric + 2 symbols, != RFC 4648 standard / URL-safe)
    if data.len() >= 64 {
        let mut i = 0usize;
        while i + 64 <= data.len() && hits.len() < MAX_EXTENDED_CRYPTO_HITS {
            let win = &data[i..i + 64];
            if is_standard_or_urlsafe_b64(win) {
                i += 64;
                continue;
            }
            if is_custom_b64_window(win) {
                let alpha = String::from_utf8_lossy(win).into_owned();
                hits.push(make_hit(
                    "Custom Base64",
                    i,
                    format!("64-char custom alphabet: {}", alpha),
                ));
                i += 64;
                continue;
            }
            i += 1;
        }
    }

    // 5. RC4 KSA heuristic
    for (idx, detail) in detect_rc4_ksa_offsets(data, section_name) {
        if hits.len() >= MAX_EXTENDED_CRYPTO_HITS {
            break;
        }
        hits.push(make_hit("RC4", idx, detail.to_string()));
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

fn is_skippable_array_section(section: &str) -> bool {
    let low = section.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    low == ".text"
        || low == "__text"
        || low == ".plt"
        || low == ".plt.sec"
        || low == ".pdata"
        || low == ".xdata"
        || low == ".idata"
        || low == ".reloc"
        || low == ".eh_frame"
        || low == ".symtab"
        || low == ".strtab"
        || low == ".dynstr"
        || low == ".dynsym"
        || low == ".shstrtab"
        || low.starts_with(".debug")
        || low.starts_with(".zdebug")
        || low.starts_with("__debug")
        || low.starts_with("__zdebug")
}

fn is_utf16le_printable_block(blk: &[u8]) -> bool {
    if blk.len() < 6 {
        return false;
    }
    let pairs = blk.len() / 2;
    let ascii_u16 = blk
        .chunks_exact(2)
        .filter(|c| (0x20..=0x7e).contains(&c[0]) && c[1] == 0)
        .count();
    ascii_u16 * 4 >= pairs * 3
}

fn evaluate_notable_block(
    blk: &[u8],
    rel_start: usize,
    min_len: usize,
    base_offset: u64,
    base_va: Option<u64>,
) -> Option<(u64, Option<u64>, usize, f64, String)> {
    // Trim leading & trailing zero padding
    let mut s = 0usize;
    let mut e = blk.len();
    while s < e && blk[s] == 0 {
        s += 1;
    }
    while e > s && blk[e - 1] == 0 {
        e -= 1;
    }
    let trimmed = &blk[s..e];
    if trimmed.len() < min_len {
        return None;
    }

    let zero_count = trimmed.iter().filter(|&&b| b == 0).count();
    if zero_count * 2 > trimmed.len() {
        return None;
    }
    if is_utf16le_printable_block(trimmed) {
        return None;
    }

    let non_printable = trimmed
        .iter()
        .filter(|&&b| !(0x20..=0x7e).contains(&b) && !matches!(b, b'\t' | b'\n' | b'\r'))
        .count();
    if non_printable < 2 || non_printable * 100 < trimmed.len() * 15 {
        return None;
    }

    let mut seen = [false; 256];
    let mut unique = 0usize;
    for &b in trimmed {
        if !seen[b as usize] {
            seen[b as usize] = true;
            unique += 1;
        }
    }
    if unique < 4 {
        return None;
    }

    let entropy = crate::entropy::shannon_entropy(trimmed);
    if entropy < 2.5 {
        return None;
    }

    let abs_rel = rel_start + s;
    let preview_len = trimmed.len().min(16);
    let mut hex_preview = String::with_capacity(preview_len * 2);
    for &b in &trimmed[..preview_len] {
        hex_preview.push_str(&format!("{:02x}", b));
    }

    Some((
        base_offset.saturating_add(abs_rel as u64),
        base_va.map(|va| va.wrapping_add(abs_rel as u64)),
        trimmed.len(),
        entropy,
        hex_preview,
    ))
}

/// Detects high-entropy / non-ASCII / non-zero static data blocks (e.g. keys, S-boxes, ciphertexts)
/// inside static data sections (`.rdata`/`.rodata`/`.data`).
pub fn scan_notable_byte_arrays(
    data: &[u8],
    section: &str,
    base_offset: u64,
    base_va: Option<u64>,
    min_len: usize,
) -> Vec<(u64, Option<u64>, usize, f64, String)> {
    let eff_min = min_len.max(4);
    if data.len() < eff_min || is_skippable_array_section(section) {
        return Vec::new();
    }

    let mut results = Vec::new();
    let mut i = 0usize;
    let mut blk_start: Option<usize> = None;

    let flush_block = |start_opt: &mut Option<usize>,
                       end: usize,
                       out: &mut Vec<(u64, Option<u64>, usize, f64, String)>| {
        if let Some(s) = start_opt.take() {
            if end > s {
                if let Some(hit) =
                    evaluate_notable_block(&data[s..end], s, eff_min, base_offset, base_va)
                {
                    out.push(hit);
                }
            }
        }
    };

    while i < data.len() && results.len() < MAX_NOTABLE_BYTE_ARRAYS {
        let b = data[i];
        // Break on >= 4 consecutive identical padding bytes (0x00, 0xff, 0xcc, 0x90)
        if matches!(b, 0x00 | 0xff | 0xcc | 0x90) && i + 4 <= data.len() {
            if data[i + 1] == b && data[i + 2] == b && data[i + 3] == b {
                flush_block(&mut blk_start, i, &mut results);
                while i < data.len() && data[i] == b {
                    i += 1;
                }
                continue;
            }
        }

        // Skip NUL-terminated printable ASCII C-strings (>= 4 printable bytes followed by 0x00)
        if (0x20..=0x7e).contains(&b) {
            let mut j = i;
            while j < data.len() && (0x20..=0x7e).contains(&data[j]) && (j - i) < 512 {
                j += 1;
            }
            if j - i >= 4 && j < data.len() && data[j] == 0x00 {
                flush_block(&mut blk_start, i, &mut results);
                i = j + 1;
                continue;
            }
        }

        if blk_start.is_none() {
            blk_start = Some(i);
        }
        i += 1;
    }

    flush_block(&mut blk_start, data.len(), &mut results);
    results
}

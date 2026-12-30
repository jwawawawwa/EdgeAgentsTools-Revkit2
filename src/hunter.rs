//! CTF-friendly flag/secret hunter, Base64/Hex/ROT13 auto-decoder, and fast single-byte XOR scanner.

use std::collections::BTreeSet;

const MAX_SECRETS: usize = 64;
const MAX_DECODED: usize = 48;
const MAX_XOR_HITS: usize = 32;

#[derive(Debug, Clone)]
pub struct SecretMatch {
    pub kind: String,
    pub offset: u64,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DecodedHit {
    pub encoding: String,
    pub offset: u64,
    pub key: Option<u8>,
    pub raw_preview: String,
    pub decoded: String,
}

#[derive(Debug, Clone)]
pub struct HunterReport {
    pub secrets: Vec<SecretMatch>,
    pub decoded_hits: Vec<DecodedHit>,
    pub xor_hits: Vec<DecodedHit>,
}

const FLAG_PREFIXES: &[&[u8]] = &[
    b"flag{",
    b"FLAG{",
    b"CTF{",
    b"ctf{",
    b"KEY{",
    b"key{",
    b"HTB{",
    b"picoCTF{",
];

const XOR_CRIBS: &[&[u8]] = &[
    b"flag{",
    b"FLAG{",
    b"CTF{",
    b"KEY{",
    b"http://",
    b"https://",
    b"/bin/sh",
    b"cmd.exe",
    b"powershell",
];

pub fn hunt_patterns(data: &[u8], enable_xor_scan: bool) -> HunterReport {
    let secrets = hunt_secrets(data);
    let decoded_hits = hunt_encoded_strings(data);
    let xor_hits = if enable_xor_scan {
        hunt_single_byte_xor(data)
    } else {
        Vec::new()
    };

    HunterReport {
        secrets,
        decoded_hits,
        xor_hits,
    }
}

fn hunt_secrets(data: &[u8]) -> Vec<SecretMatch> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    // 1. Flag patterns
    for &prefix in FLAG_PREFIXES {
        if out.len() >= MAX_SECRETS {
            break;
        }
        let mut pos = 0usize;
        while pos + prefix.len() + 2 <= data.len() && out.len() < MAX_SECRETS {
            let Some(rel) = find_bytes(&data[pos..], prefix) else {
                break;
            };
            let start = pos + rel;
            let search_end = (start + 128).min(data.len());
            if let Some(close_rel) = data[start + prefix.len()..search_end]
                .iter()
                .position(|&b| b == b'}')
            {
                let end = start + prefix.len() + close_rel + 1;
                let slice = &data[start..end];
                if slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    let s = String::from_utf8_lossy(slice).into_owned();
                    if seen.insert(s.clone()) {
                        out.push(SecretMatch {
                            kind: "flag_pattern".to_string(),
                            offset: start as u64,
                            value: s,
                        });
                    }
                }
            }
            pos = start + prefix.len();
        }
    }

    // 2. JWT tokens (eyJ... . eyJ... . ...)
    let mut pos = 0usize;
    while pos + 20 < data.len() && out.len() < MAX_SECRETS {
        let Some(rel) = find_bytes(&data[pos..], b"eyJ") else {
            break;
        };
        let start = pos + rel;
        let mut end = start;
        let limit = (start + 512).min(data.len());
        while end < limit && is_jwt_char(data[end]) {
            end += 1;
        }
        let cand = &data[start..end];
        let dot_count = cand.iter().filter(|&&b| b == b'.').count();
        if dot_count == 2 && cand.len() >= 24 {
            let parts: Vec<&[u8]> = cand.split(|&b| b == b'.').collect();
            if parts.len() == 3 && parts[0].len() >= 8 && parts[1].len() >= 8 && parts[2].len() >= 8
            {
                let s = String::from_utf8_lossy(cand).into_owned();
                if seen.insert(s.clone()) {
                    out.push(SecretMatch {
                        kind: "jwt_token".to_string(),
                        offset: start as u64,
                        value: s,
                    });
                }
            }
        }
        pos = end.max(start + 3);
    }

    // 3. PEM headers
    let mut pos = 0usize;
    while pos + 20 < data.len() && out.len() < MAX_SECRETS {
        let Some(rel) = find_bytes(&data[pos..], b"-----BEGIN ") else {
            break;
        };
        let start = pos + rel;
        let limit = (start + 64).min(data.len());
        if let Some(end_rel) = find_bytes(&data[start + 11..limit], b"-----") {
            let end = start + 11 + end_rel + 5;
            let s = String::from_utf8_lossy(&data[start..end]).into_owned();
            if seen.insert(s.clone()) {
                out.push(SecretMatch {
                    kind: "pem_header".to_string(),
                    offset: start as u64,
                    value: s,
                });
            }
        }
        pos = start + 11;
    }

    out.sort_by_key(|m| m.offset);
    out
}

fn hunt_encoded_strings(data: &[u8]) -> Vec<DecodedHit> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    let len = data.len();
    let mut i = 0usize;

    while i < len && hits.len() < MAX_DECODED {
        if (0x21..=0x7e).contains(&data[i]) {
            let start = i;
            while i < len && (0x21..=0x7e).contains(&data[i]) && (i - start) < 256 {
                i += 1;
            }
            let slice = &data[start..i];
            if slice.len() >= 12 {
                // Hex candidate (even length, >= 16 hex chars, all hex)
                if slice.len() >= 16
                    && slice.len() % 2 == 0
                    && slice.iter().all(|b| b.is_ascii_hexdigit())
                    && slice.iter().any(|b| b.is_ascii_alphabetic())
                    && slice.iter().any(|b| b.is_ascii_digit())
                {
                    if let Some(decoded) = decode_hex_printable(slice) {
                        if is_high_confidence_text(&decoded) && seen.insert(decoded.clone()) {
                            hits.push(DecodedHit {
                                encoding: "hex".to_string(),
                                offset: start as u64,
                                key: None,
                                raw_preview: preview_slice(slice, 48),
                                decoded,
                            });
                            continue;
                        }
                    }
                }

                // Base64 / URL-safe Base64 candidate (len >= 16, optional missing '=' padding)
                if slice.len() >= 16
                    && slice.len() % 4 != 1
                    && slice.iter().all(|&b| is_b64_char(b))
                    && (slice.ends_with(b"=")
                        || (slice.iter().any(|b| b.is_ascii_uppercase())
                            && slice.iter().any(|b| b.is_ascii_lowercase())
                            && slice.iter().any(|b| b.is_ascii_digit())))
                {
                    if let Some(raw_bytes) = decode_base64_raw(slice) {
                        if raw_bytes.len() >= 6 {
                            let direct_ok = bytes_to_printable_text(&raw_bytes)
                                .filter(|d| is_high_confidence_text(d));
                            if let Some(decoded) = direct_ok {
                                if seen.insert(decoded.clone()) {
                                    hits.push(DecodedHit {
                                        encoding: "base64".to_string(),
                                        offset: start as u64,
                                        key: None,
                                        raw_preview: preview_slice(slice, 48),
                                        decoded,
                                    });
                                    continue;
                                }
                            } else if raw_bytes.len() >= 8 {
                                // Secondary decode: Base64 -> 1-byte XOR flag crib (e.g. challenge1.exe)
                                for xh in hunt_single_byte_xor(&raw_bytes) {
                                    if seen.insert(xh.decoded.clone()) {
                                        hits.push(DecodedHit {
                                            encoding: "base64+xor_1byte".to_string(),
                                            offset: start as u64,
                                            key: xh.key,
                                            raw_preview: preview_slice(slice, 48),
                                            decoded: xh.decoded,
                                        });
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // ROT13 flag candidate (only trigger when ROT13 reveals flag{/CTF{/http://)
                if slice.len() <= 128 && (slice.contains(&b'{') || slice.contains(&b':')) {
                    let rot = rot13_bytes(slice);
                    if (rot.contains("flag{")
                        || rot.contains("FLAG{")
                        || rot.contains("CTF{")
                        || rot.contains("KEY{")
                        || rot.contains("http://")
                        || rot.contains("https://"))
                        && !String::from_utf8_lossy(slice).contains("flag{")
                        && seen.insert(rot.clone())
                    {
                        hits.push(DecodedHit {
                            encoding: "rot13".to_string(),
                            offset: start as u64,
                            key: None,
                            raw_preview: preview_slice(slice, 48),
                            decoded: rot,
                        });
                    }
                }
            }
            while i < len && (0x21..=0x7e).contains(&data[i]) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    hits
}

/// Ultra-fast O(N * num_cribs) single-byte XOR hunter using differential key derivation.
fn hunt_single_byte_xor(data: &[u8]) -> Vec<DecodedHit> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    for &crib in XOR_CRIBS {
        if hits.len() >= MAX_XOR_HITS || data.len() < crib.len() {
            break;
        }
        let clen = crib.len();
        let d0 = crib[0] ^ crib[1];
        let d1 = crib[1] ^ crib[2];
        let limit = data.len() - clen;
        let mut i = 0usize;

        while i <= limit && hits.len() < MAX_XOR_HITS {
            // Fast differential pre-filter: (data[i]^k)^(data[i+1]^k) == data[i]^data[i+1] == crib[0]^crib[1]
            if (data[i] ^ data[i + 1]) == d0 && (data[i + 1] ^ data[i + 2]) == d1 {
                let key = data[i] ^ crib[0];
                if key != 0 {
                    let mut matched = true;
                    for k in 3..clen {
                        if (data[i + k] ^ key) != crib[k] {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        let is_flag_crib = crib.ends_with(b"{");
                        // Anchor flag cribs at i; allow expanding backward up to 8 prefix chars (e.g. PDSCTF{)
                        let mut s_start = i;
                        if is_flag_crib {
                            while s_start > 0 && (i - s_start) < 8 {
                                let raw = data[s_start - 1];
                                let c = raw ^ key;
                                if raw != 0 && (c.is_ascii_alphanumeric() || c == b'_') {
                                    s_start -= 1;
                                } else {
                                    break;
                                }
                            }
                        } else {
                            while s_start > 0 && (i - s_start) < 64 {
                                let raw = data[s_start - 1];
                                let c = raw ^ key;
                                if raw != 0 && (0x20..=0x7e).contains(&c) {
                                    s_start -= 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        let mut s_end = i + clen;
                        while s_end < data.len() && (s_end - s_start) < 160 {
                            let raw = data[s_end];
                            let c = raw ^ key;
                            if raw != 0 && (0x20..=0x7e).contains(&c) {
                                s_end += 1;
                                if is_flag_crib && c == b'}' {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        let decoded: String = data[s_start..s_end]
                            .iter()
                            .map(|&b| (b ^ key) as char)
                            .collect();
                        if decoded.len() >= clen + 2 && seen.insert((key, decoded.clone())) {
                            hits.push(DecodedHit {
                                encoding: "xor_1byte".to_string(),
                                offset: s_start as u64,
                                key: Some(key),
                                raw_preview: hex_preview(&data[s_start..s_end.min(s_start + 16)]),
                                decoded,
                            });
                            i = s_end;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    hits.sort_by_key(|h| h.offset);
    hits
}

pub fn apply_single_byte_xor(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|&b| b ^ key).collect()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut pos = 0;
    while pos <= limit {
        let rel = haystack[pos..=limit].iter().position(|&b| b == first)?;
        let idx = pos + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

#[inline]
fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

#[inline]
fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64_raw(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 8 || input.len() % 4 == 1 {
        return None;
    }
    let rem = input.len() % 4;
    let owned;
    let buf: &[u8] = if rem == 0 {
        input
    } else {
        let mut tmp = input.to_vec();
        tmp.resize(input.len() + (4 - rem), b'=');
        owned = tmp;
        &owned
    };
    let mut out = Vec::with_capacity((buf.len() * 3) / 4);
    for (ci, chunk) in buf.chunks_exact(4).enumerate() {
        let is_last = ci + 1 == buf.len() / 4;
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return None;
        }
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            } else if !is_last {
                return None;
            }
        } else if chunk[3] != b'=' || !is_last {
            return None;
        }
    }
    Some(out)
}

fn bytes_to_printable_text(out: &[u8]) -> Option<String> {
    if out.len() < 6 {
        return None;
    }
    if out
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        Some(String::from_utf8_lossy(out).trim().to_string())
    } else {
        None
    }
}

#[allow(dead_code)]
fn decode_base64_printable(input: &[u8]) -> Option<String> {
    let out = decode_base64_raw(input)?;
    bytes_to_printable_text(&out)
}

fn decode_hex_printable(input: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        let byte = (hi << 4) | lo;
        if !(0x20..=0x7e).contains(&byte) && !matches!(byte, b'\n' | b'\r' | b'\t') {
            return None;
        }
        out.push(byte);
    }
    if out.len() < 6 {
        return None;
    }
    Some(String::from_utf8_lossy(&out).trim().to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn rot13_bytes(input: &[u8]) -> String {
    input
        .iter()
        .map(|&b| match b {
            b'a'..=b'z' => (b'a' + (b - b'a' + 13) % 26) as char,
            b'A'..=b'Z' => (b'A' + (b - b'A' + 13) % 26) as char,
            other => other as char,
        })
        .collect()
}

fn is_high_confidence_text(s: &str) -> bool {
    if s.len() < 6 {
        return false;
    }
    let alnum = s
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'/' | b':' | b'.' | b'{' | b'}'))
        .count();
    (alnum * 100) / s.len() >= 88
}

fn preview_slice(slice: &[u8], max_len: usize) -> String {
    let s = String::from_utf8_lossy(&slice[..slice.len().min(max_len)]);
    if slice.len() > max_len {
        format!("{}...", s)
    } else {
        s.into_owned()
    }
}

fn hex_preview(slice: &[u8]) -> String {
    let mut s = String::with_capacity(slice.len() * 2);
    for &b in slice {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_hunter_expands_custom_flag_prefix() {
        let plain = b"PDSCTF{Wow_You_Are_ASM_Master}";
        let mut buf = b"\x00\x00\x00".to_vec();
        for &b in plain {
            buf.push(b ^ 0x55);
        }
        buf.push(0x00);
        let hits = hunt_single_byte_xor(&buf);
        assert!(
            hits.iter()
                .any(|h| h.key == Some(0x55) && h.decoded == "PDSCTF{Wow_You_Are_ASM_Master}"),
            "hits: {:?}",
            hits
        );
    }

    #[test]
    fn decodes_base64_then_xor_and_unpadded_urlsafe_base64() {
        // challenge1.exe: base64(xor("flag{xor_base64_easy}", 0x12))
        let buf = b"\x00dH5zdWlqfWBNcHNhdyQmTXdzYWtv\x00".to_vec();
        let hits = hunt_encoded_strings(&buf);
        assert!(
            hits.iter().any(|h| h.encoding == "base64+xor_1byte"
                && h.key == Some(0x12)
                && h.decoded == "flag{xor_base64_easy}"),
            "hits: {:?}",
            hits
        );
        // Unpadded URL-safe Base64 of "flag{urlsafe_b64_ok}" -> "ZmxhZ3t1cmxzYWZlX2I2NF9va30"
        let buf2 = b"\x00ZmxhZ3t1cmxzYWZlX2I2NF9va30\x00".to_vec();
        let hits2 = hunt_encoded_strings(&buf2);
        assert!(
            hits2
                .iter()
                .any(|h| h.encoding == "base64" && h.decoded == "flag{urlsafe_b64_ok}"),
            "hits2: {:?}",
            hits2
        );
    }
}

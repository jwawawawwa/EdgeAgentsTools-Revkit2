//! High-speed ASCII & UTF-16LE string extraction and indicator classification.

use std::collections::BTreeSet;

const MIN_STRING_LEN: usize = 4;
const MAX_STRING_LEN: usize = 512;
const MAX_PER_CATEGORY: usize = 64;
const MAX_SAMPLE_STRINGS: usize = 32;

const SUSPICIOUS_CMDS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "pwsh",
    "/bin/sh",
    "/bin/bash",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "rundll32",
    "mshta",
    "chmod +x",
    "curl ",
    "wget ",
    "invoke-expression",
    "base64 -d",
    "nc -e",
    "schtasks",
    "vssadmin",
    "wscript",
    "cscript",
];

const REGISTRY_PREFIXES: &[&str] = &[
    "hkey_local_machine",
    "hkey_current_user",
    "hkey_classes_root",
    "hkey_users",
    "hklm\\",
    "hkcu\\",
    "software\\microsoft\\windows\\currentversion\\run",
    "system\\currentcontrolset\\services",
];

#[derive(Debug, Clone)]
pub struct IndicatorSummary {
    pub total_strings_scanned: u64,
    pub ascii_count: u64,
    pub utf16le_count: u64,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub file_paths: Vec<String>,
    pub registry_keys: Vec<String>,
    pub suspicious_commands: Vec<String>,
    pub sample_strings: Vec<String>,
}

pub fn extract_and_classify(data: &[u8]) -> IndicatorSummary {
    let mut urls = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut file_paths = BTreeSet::new();
    let mut registry_keys = BTreeSet::new();
    let mut suspicious_commands = BTreeSet::new();
    let mut samples = BTreeSet::new();

    let mut ascii_count = 0u64;
    let mut utf16le_count = 0u64;

    // 1. Single-pass ASCII scan
    let mut i = 0usize;
    let len = data.len();
    while i < len {
        if is_printable_ascii(data[i]) {
            let start = i;
            i += 1;
            while i < len && is_printable_ascii(data[i]) && (i - start) < MAX_STRING_LEN {
                i += 1;
            }
            let slen = i - start;
            if slen >= MIN_STRING_LEN {
                ascii_count += 1;
                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                    classify_string(
                        s,
                        &mut urls,
                        &mut ips,
                        &mut file_paths,
                        &mut registry_keys,
                        &mut suspicious_commands,
                        &mut samples,
                    );
                }
            }
            // Skip remaining bytes if string exceeded MAX_STRING_LEN
            while i < len && is_printable_ascii(data[i]) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    // 2. Single-pass UTF-16LE scan (printable ASCII byte followed by 0x00)
    let mut buf = String::with_capacity(64);
    let mut j = 0usize;
    while j + 1 < len {
        if is_printable_ascii(data[j]) && data[j + 1] == 0x00 {
            buf.clear();
            while j + 1 < len
                && is_printable_ascii(data[j])
                && data[j + 1] == 0x00
                && buf.len() < MAX_STRING_LEN
            {
                buf.push(data[j] as char);
                j += 2;
            }
            if buf.len() >= MIN_STRING_LEN {
                utf16le_count += 1;
                classify_string(
                    &buf,
                    &mut urls,
                    &mut ips,
                    &mut file_paths,
                    &mut registry_keys,
                    &mut suspicious_commands,
                    &mut samples,
                );
            }
        } else {
            j += 1;
        }
    }

    IndicatorSummary {
        total_strings_scanned: ascii_count + utf16le_count,
        ascii_count,
        utf16le_count,
        urls: urls.into_iter().collect(),
        ips: ips.into_iter().collect(),
        file_paths: file_paths.into_iter().collect(),
        registry_keys: registry_keys.into_iter().collect(),
        suspicious_commands: suspicious_commands.into_iter().collect(),
        sample_strings: samples.into_iter().collect(),
    }
}

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn classify_string(
    raw: &str,
    urls: &mut BTreeSet<String>,
    ips: &mut BTreeSet<String>,
    file_paths: &mut BTreeSet<String>,
    registry_keys: &mut BTreeSet<String>,
    suspicious_commands: &mut BTreeSet<String>,
    samples: &mut BTreeSet<String>,
) {
    let s = raw.trim();
    if s.len() < MIN_STRING_LEN {
        return;
    }

    // Collect compact interesting sample strings
    if samples.len() < MAX_SAMPLE_STRINGS
        && s.len() >= 6
        && s.len() <= 96
        && s.bytes().filter(|b| b.is_ascii_alphanumeric()).count() >= 5
    {
        samples.insert(s.to_string());
    }

    let lower = s.to_ascii_lowercase();

    // URLs
    if urls.len() < MAX_PER_CATEGORY {
        for scheme in ["https://", "http://", "ftp://", "wss://", "ws://"] {
            if let Some(pos) = lower.find(scheme) {
                let tail = &s[pos..];
                let end = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')'))
                    .unwrap_or(tail.len());
                let url = &tail[..end];
                if url.len() > scheme.len() + 2 {
                    urls.insert(url.to_string());
                }
            }
        }
    }

    // IPv4 addresses
    if ips.len() < MAX_PER_CATEGORY {
        extract_ipv4s(s, ips);
    }

    // Registry keys
    if registry_keys.len() < MAX_PER_CATEGORY
        && REGISTRY_PREFIXES.iter().any(|p| lower.contains(p))
    {
        registry_keys.insert(s.to_string());
    }

    // File paths (Windows & Unix) - inspect tokens so paths embedded in command lines are captured
    if file_paths.len() < MAX_PER_CATEGORY {
        extract_file_paths(s, file_paths);
    }

    // Suspicious commands
    if suspicious_commands.len() < MAX_PER_CATEGORY
        && SUSPICIOUS_CMDS.iter().any(|cmd| lower.contains(cmd))
    {
        suspicious_commands.insert(s.to_string());
    }
}

fn extract_file_paths(s: &str, file_paths: &mut BTreeSet<String>) {
    for raw_tok in s.split_whitespace() {
        if file_paths.len() >= MAX_PER_CATEGORY {
            break;
        }
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
        if tok.len() < 4 {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if is_file_path_token(tok, &lower) {
            file_paths.insert(tok.to_string());
        }
    }
}

fn is_file_path_token(s: &str, lower: &str) -> bool {
    let b = s.as_bytes();
    // Windows drive path: C:\...
    if b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        return true;
    }
    // Windows env var path
    if lower.contains("%appdata%")
        || lower.contains("%temp%")
        || lower.contains("%systemroot%")
        || lower.contains("%userprofile%")
    {
        return true;
    }
    // Unix common sensitive paths
    for prefix in [
        "/etc/", "/bin/", "/sbin/", "/usr/bin/", "/tmp/", "/var/", "/proc/", "/dev/",
    ] {
        if s.starts_with(prefix) && s.len() > prefix.len() + 1 {
            return true;
        }
    }
    false
}

fn extract_ipv4s(s: &str, ips: &mut BTreeSet<String>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && ips.len() < MAX_PER_CATEGORY {
        if bytes[i].is_ascii_digit() {
            // Ensure not preceded by digit or dot
            if i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.') {
                i += 1;
                continue;
            }
            if let Some((ip, end)) = parse_ipv4_at(s, i) {
                if !ip.starts_with("0.") {
                    ips.insert(ip);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_ipv4_at(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut pos = start;
    let mut octets = [0u16; 4];
    for (idx, slot) in octets.iter_mut().enumerate() {
        let d_start = pos;
        let mut val: u16 = 0;
        let mut digits = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && digits < 3 {
            val = val * 10 + (bytes[pos] - b'0') as u16;
            pos += 1;
            digits += 1;
        }
        if digits == 0 || val > 255 {
            return None;
        }
        if digits > 1 && bytes[d_start] == b'0' {
            return None;
        }
        *slot = val;
        if idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    // Reject if immediately followed by digit or dot (e.g. version 1.2.3.4.5)
    if pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
        return None;
    }
    Some((s[start..pos].to_string(), pos))
}

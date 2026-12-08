//! Python .pyc (3.8 - 3.14) header parser and readable constant/name extractor.

use std::collections::BTreeSet;

use crate::formats::{FormatInfo, ParsedBinary, SectionInfo, MAX_SYMBOLS};

pub fn is_pyc_magic(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    if data[2] != 0x0d || data[3] != 0x0a {
        return false;
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    (3400..=3700).contains(&magic)
}

pub fn pyc_version_label(magic: u16) -> &'static str {
    match magic {
        3400..=3419 => "Python 3.8",
        3420..=3429 => "Python 3.9",
        3430..=3449 => "Python 3.10",
        3450..=3499 => "Python 3.11",
        3500..=3549 => "Python 3.12",
        3550..=3599 => "Python 3.13",
        3600..=3699 => "Python 3.14",
        _ => "Python 3.x",
    }
}

pub fn parse_pyc(data: &[u8]) -> ParsedBinary {
    let magic = u16::from_le_bytes([data[0], data[1]]);
    let flags = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let ver = pyc_version_label(magic);
    let mode = if (flags & 1) != 0 {
        "hash-based"
    } else {
        "timestamp-based"
    };

    // Extract readable marshal string/identifier constants from payload (offset 16..)
    let mut symbols = BTreeSet::new();
    let payload = &data[16..];
    let mut i = 0usize;
    while i < payload.len() && symbols.len() < MAX_SYMBOLS {
        let tag = payload[i] & 0x7f;
        // Marshal short ASCII tags: 'z' (0x7a) = SHORT_ASCII, 'Z' (0x5a) = SHORT_ASCII_INTERNED
        if (tag == b'z' || tag == b'Z') && i + 2 <= payload.len() {
            let slen = payload[i + 1] as usize;
            if slen >= 2 && slen <= 128 && i + 2 + slen <= payload.len() {
                let slice = &payload[i + 2..i + 2 + slen];
                if slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    symbols.insert(String::from_utf8_lossy(slice).into_owned());
                    i += 2 + slen;
                    continue;
                }
            }
        }
        // Marshal 4-byte length ASCII/UTF-8 tags: 'a' (0x61), 'A' (0x41), 'u' (0x75), 't' (0x74)
        if matches!(tag, b'a' | b'A' | b'u' | b't') && i + 5 <= payload.len() {
            let slen = u32::from_le_bytes([
                payload[i + 1],
                payload[i + 2],
                payload[i + 3],
                payload[i + 4],
            ]) as usize;
            if slen >= 2 && slen <= 128 && i + 5 + slen <= payload.len() {
                let slice = &payload[i + 5..i + 5 + slen];
                if slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    symbols.insert(String::from_utf8_lossy(slice).into_owned());
                    i += 5 + slen;
                    continue;
                }
            }
        }
        i += 1;
    }

    let sections = vec![
        SectionInfo {
            name: ".pyc_header".to_string(),
            offset: 0,
            size: 16,
            virtual_address: 0,
            virtual_size: 16,
            permissions: "r--".to_string(),
            entropy: 0.0,
            flags: Vec::new(),
        },
        SectionInfo {
            name: ".pyc_marshal".to_string(),
            offset: 16,
            size: data.len().saturating_sub(16) as u64,
            virtual_address: 0,
            virtual_size: data.len().saturating_sub(16) as u64,
            permissions: "r-x".to_string(),
            entropy: 0.0,
            flags: Vec::new(),
        },
    ];

    ParsedBinary {
        format: FormatInfo {
            kind: "PYC".to_string(),
            architecture: "cpython-vm".to_string(),
            bitness: None,
            endianness: Some("little".to_string()),
            entry_point: Some(16),
            subtype: format!("{} Bytecode (magic={}, {})", ver, magic, mode),
            mitigations: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: symbols.into_iter().collect(),
            archive_entries: Vec::new(),
            warnings: Vec::new(),
        },
        sections,
    }
}

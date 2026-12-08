//! Binary format dispatcher and shared metadata models.

pub mod axml;
pub mod classfile;
pub mod dex;
pub mod elf;
pub mod native;
pub mod pe;
pub mod pyc;
pub mod pyinstaller;
pub mod wasm;
pub mod zip;

pub const MAX_IMPORTS: usize = 512;
pub const MAX_EXPORTS: usize = 512;
pub const MAX_SYMBOLS: usize = 256;

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub library: String,
    pub symbol: String,
}

#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub name: String,
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: String,
    pub encrypted: bool,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub permissions: String,
    pub entropy: f64,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FormatInfo {
    pub kind: String,
    pub architecture: String,
    pub bitness: Option<u8>,
    pub endianness: Option<String>,
    pub entry_point: Option<u64>,
    pub subtype: String,
    pub mitigations: Vec<(String, bool)>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<String>,
    pub symbols: Vec<String>,
    pub archive_entries: Vec<ArchiveEntry>,
    pub warnings: Vec<String>,
}

pub struct ParsedBinary {
    pub format: FormatInfo,
    pub sections: Vec<SectionInfo>,
}

pub fn parse_binary(data: &[u8]) -> ParsedBinary {
    if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
        return elf::parse_elf(data);
    }
    if data.len() >= 64 && &data[0..2] == b"MZ" {
        if let Some(parsed) = pe::parse_pe(data) {
            return parsed;
        }
    }
    if data.len() >= 8 && &data[0..4] == b"\x00asm" {
        return wasm::parse_wasm(data);
    }
    if data.len() >= 4
        && (&data[0..4] == b"PK\x03\x04"
            || &data[0..4] == b"PK\x05\x06"
            || &data[0..4] == b"PK\x07\x08")
    {
        return zip::parse_zip(data);
    }
    if pyc::is_pyc_magic(data) {
        return pyc::parse_pyc(data);
    }

    parse_raw(data)
}

fn parse_raw(data: &[u8]) -> ParsedBinary {
    let subtype = if data.starts_with(b"\xcf\xfa\xed\xfe")
        || data.starts_with(b"\xfe\xed\xfa\xcf")
        || data.starts_with(b"\xce\xfa\xed\xfe")
        || data.starts_with(b"\xfe\xed\xfa\xce")
        || data.starts_with(b"\xca\xfe\xba\xbe")
    {
        "Mach-O"
    } else if data.starts_with(b"%PDF-") {
        "PDF"
    } else if data.starts_with(b"\x1f\x8b") {
        "GZIP"
    } else if data.starts_with(b"dex\n") {
        "Android DEX"
    } else if data.starts_with(b"#!") {
        "Script"
    } else {
        "Generic Binary"
    };

    let sections = vec![SectionInfo {
        name: ".raw".to_string(),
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
            kind: "RAW".to_string(),
            architecture: "unknown".to_string(),
            bitness: None,
            endianness: None,
            entry_point: None,
            subtype: subtype.to_string(),
            mitigations: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            symbols: Vec::new(),
            archive_entries: Vec::new(),
            warnings: Vec::new(),
        },
        sections,
    }
}

pub(crate) fn read_cstr(data: &[u8], offset: usize, max_len: usize) -> String {
    if offset >= data.len() {
        return String::new();
    }
    let slice = &data[offset..data.len().min(offset.saturating_add(max_len))];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

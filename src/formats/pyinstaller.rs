//! Streaming PyInstaller CArchive (`MEI`) and embedded `PYZ` parser & bounded extractor.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};

use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;

use crate::engine::request::MAX_MEMBER_DECOMPRESS_BYTES;
use crate::formats::pyc::{
    default_magic_for_minor, is_pyc_magic, parse_marshal_value, pyc_minor_version, MarshalValue,
};

const MEI_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const PYZ_MAGIC: &[u8; 4] = b"PYZ\x00";
const TAIL_SCAN_WINDOW: u64 = 65_536;
const MAX_PYI_TOC_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PYI_ENTRIES: usize = 4096;
const MAX_PYZ_TOC_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyiEntry {
    pub name: String,
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub compressed: bool,
    pub typecode: char,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyiRichInfo {
    pub cookie_version: u8,
    pub python_version: u32,
    pub pkg_start: u64,
    pub entries: Vec<PyiEntry>,
    pub main_scripts: Vec<String>,
    pub pyz_archive: Option<String>,
    pub encrypted_pyz: bool,
    pub crypto_key_entry: Option<String>,
    pub warnings: Vec<String>,
}

#[inline]
fn u32_be(d: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

fn pyi_version_to_minor(python_version: u32) -> Option<u8> {
    if (308..=399).contains(&python_version) {
        Some((python_version - 300) as u8)
    } else if (38..=39).contains(&python_version) {
        Some((python_version - 30) as u8)
    } else {
        None
    }
}

fn build_pyc_header_from_pyvers(python_version: u32, fallback_magic: Option<&[u8]>) -> Option<[u8; 16]> {
    let magic_u16 = pyi_version_to_minor(python_version)
        .map(default_magic_for_minor)
        .filter(|&m| m != 0)
        .or_else(|| {
            let bytes = fallback_magic?;
            if bytes.len() >= 4 && bytes[2] == 0x0d && bytes[3] == 0x0a {
                let m = u16::from_le_bytes([bytes[0], bytes[1]]);
                if pyc_minor_version(m).is_some() || (3400..=3700).contains(&m) {
                    return Some(m);
                }
            }
            None
        })?;

    let mut hdr = [0u8; 16];
    let mb = magic_u16.to_le_bytes();
    hdr[0] = mb[0];
    hdr[1] = mb[1];
    hdr[2] = 0x0d;
    hdr[3] = 0x0a;
    Some(hdr)
}

fn prepend_pyc_header_if_missing(
    mut payload: Vec<u8>,
    python_version: u32,
    fallback_magic: Option<&[u8]>,
) -> Vec<u8> {
    if is_pyc_magic(&payload) {
        return payload;
    }
    if let Some(hdr) = build_pyc_header_from_pyvers(python_version, fallback_magic) {
        let mut with_hdr = Vec::with_capacity(16 + payload.len());
        with_hdr.extend_from_slice(&hdr);
        with_hdr.append(&mut payload);
        with_hdr
    } else {
        payload
    }
}

fn is_valid_pylib_field(pylib: &[u8]) -> bool {
    if pylib.len() != 64 {
        return false;
    }
    let nul_pos = pylib.iter().position(|&b| b == 0).unwrap_or(64);
    pylib[..nul_pos]
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b))
}

fn verify_toc_header<R: Read + Seek>(reader: &mut R, toc_file_off: u64, toc_len: u64) -> bool {
    if toc_len < 18 {
        return false;
    }
    if reader.seek(SeekFrom::Start(toc_file_off)).is_err() {
        return false;
    }
    let mut head = [0u8; 4];
    if reader.read_exact(&mut head).is_err() {
        return false;
    }
    let struct_len = u64::from(u32::from_be_bytes(head));
    struct_len >= 18 && struct_len <= toc_len
}

struct CookieMeta {
    cookie_version: u8,
    python_version: u32,
    pkg_start: u64,
    toc_pos: u64,
    toc_len: u64,
}

fn try_parse_cookie<R: Read + Seek>(
    reader: &mut R,
    tail: &[u8],
    rel_off: usize,
    window_start: u64,
) -> Option<CookieMeta> {
    // Try v21+ (88 bytes: 24-byte header + 64-byte pylibname) first.
    if rel_off + 88 <= tail.len() {
        let pkg_len = u64::from(u32_be(tail, rel_off + 8)?);
        let toc_pos = u64::from(u32_be(tail, rel_off + 12)?);
        let toc_len = u64::from(u32_be(tail, rel_off + 16)?);
        let pyvers = u32_be(tail, rel_off + 20)?;
        let pylib = &tail[rel_off + 24..rel_off + 88];
        let cookie_end = window_start.checked_add(rel_off as u64 + 88)?;
        if is_valid_pylib_field(pylib)
            && pkg_len >= 88
            && pkg_len <= cookie_end
            && toc_pos < pkg_len - 88
            && toc_pos.checked_add(toc_len)? <= pkg_len - 88
        {
            let pkg_start = cookie_end - pkg_len;
            if verify_toc_header(reader, pkg_start + toc_pos, toc_len) {
                return Some(CookieMeta {
                    cookie_version: 21,
                    python_version: pyvers,
                    pkg_start,
                    toc_pos,
                    toc_len,
                });
            }
        }
    }

    // Fallback to v20 (24 bytes).
    if rel_off + 24 <= tail.len() {
        let pkg_len = u64::from(u32_be(tail, rel_off + 8)?);
        let toc_pos = u64::from(u32_be(tail, rel_off + 12)?);
        let toc_len = u64::from(u32_be(tail, rel_off + 16)?);
        let pyvers = u32_be(tail, rel_off + 20)?;
        let cookie_end = window_start.checked_add(rel_off as u64 + 24)?;
        if pkg_len >= 24
            && pkg_len <= cookie_end
            && toc_pos < pkg_len - 24
            && toc_pos.checked_add(toc_len)? <= pkg_len - 24
        {
            let pkg_start = cookie_end - pkg_len;
            if verify_toc_header(reader, pkg_start + toc_pos, toc_len) {
                return Some(CookieMeta {
                    cookie_version: 20,
                    python_version: pyvers,
                    pkg_start,
                    toc_pos,
                    toc_len,
                });
            }
        }
    }

    None
}

fn is_pyi_bootstrap_script(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    let stem = base
        .strip_suffix(".pyc")
        .or_else(|| base.strip_suffix(".py"))
        .unwrap_or(base);
    stem == "pyiboot01_bootstrap"
        || stem == "struct"
        || stem.starts_with("pyi_rth_")
        || stem.starts_with("pyimod0")
}

fn check_pyz_encrypted_streaming<R: Read + Seek>(
    reader: &mut R,
    pkg_start: u64,
    entry: &PyiEntry,
    warnings: &mut Vec<String>,
) -> bool {
    if entry.compressed || entry.uncompressed_size < 12 {
        return false;
    }
    let Some(entry_start) = pkg_start.checked_add(entry.offset) else {
        return false;
    };
    if reader.seek(SeekFrom::Start(entry_start)).is_err() {
        return false;
    }
    let mut hdr = [0u8; 12];
    if reader.read_exact(&mut hdr).is_err() {
        return false;
    }
    if &hdr[0..4] != PYZ_MAGIC {
        warnings.push(format!("PYZ entry '{}' missing PYZ\\0 magic", entry.name));
        return false;
    }
    let Some(toc_pos) = u32_be(&hdr, 8).map(u64::from) else {
        return false;
    };
    if toc_pos < 12 || toc_pos >= entry.uncompressed_size {
        warnings.push(format!("PYZ entry '{}' has invalid TOC offset {}", entry.name, toc_pos));
        return true;
    }
    let toc_bytes_len = (entry.uncompressed_size - toc_pos).min(MAX_PYZ_TOC_BYTES as u64) as usize;
    if reader.seek(SeekFrom::Start(entry_start + toc_pos)).is_err() {
        return false;
    }
    let mut toc_buf = vec![0u8; toc_bytes_len];
    if reader.read_exact(&mut toc_buf).is_err() {
        return false;
    }
    parse_pyz_toc_marshal(&toc_buf).is_err()
}

pub fn detect_and_parse_pyinstaller<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Option<PyiRichInfo> {
    if file_len < 24 {
        return None;
    }

    let window_len = file_len.min(TAIL_SCAN_WINDOW) as usize;
    let window_start = file_len - window_len as u64;
    reader.seek(SeekFrom::Start(window_start)).ok()?;
    let mut tail = vec![0u8; window_len];
    reader.read_exact(&mut tail).ok()?;

    let mut cookie: Option<CookieMeta> = None;
    let mut search_end = tail.len();
    while search_end >= MEI_MAGIC.len() {
        let haystack = &tail[..search_end];
        let Some(pos) = haystack
            .windows(MEI_MAGIC.len())
            .rposition(|w| w == MEI_MAGIC)
        else {
            break;
        };
        if let Some(meta) = try_parse_cookie(reader, &tail, pos, window_start) {
            cookie = Some(meta);
            break;
        }
        search_end = pos + MEI_MAGIC.len() - 1;
    }

    let cookie = cookie?;
    let mut warnings = Vec::new();

    if cookie.toc_len > MAX_PYI_TOC_BYTES {
        warnings.push(format!(
            "PyInstaller TOC size ({} bytes) exceeds cap ({} bytes); truncating",
            cookie.toc_len, MAX_PYI_TOC_BYTES
        ));
    }

    let toc_read_len = cookie.toc_len.min(MAX_PYI_TOC_BYTES) as usize;
    reader
        .seek(SeekFrom::Start(cookie.pkg_start + cookie.toc_pos))
        .ok()?;
    let mut toc_buf = vec![0u8; toc_read_len];
    reader.read_exact(&mut toc_buf).ok()?;

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 18 <= toc_buf.len() {
        if entries.len() >= MAX_PYI_ENTRIES {
            warnings.push(format!(
                "PyInstaller entry count exceeds MAX_PYI_ENTRIES ({})",
                MAX_PYI_ENTRIES
            ));
            break;
        }
        let struct_len = u32_be(&toc_buf, pos).unwrap_or(0) as usize;
        let Some(entry_end) = pos.checked_add(struct_len) else {
            warnings.push("PyInstaller TOC entry length overflow".to_string());
            break;
        };
        if struct_len < 18 || entry_end > toc_buf.len() {
            warnings.push("Malformed or truncated PyInstaller TOC entry".to_string());
            break;
        }
        let dpos = u64::from(u32_be(&toc_buf, pos + 4).unwrap_or(0));
        let dlen = u64::from(u32_be(&toc_buf, pos + 8).unwrap_or(0));
        let ulen = u64::from(u32_be(&toc_buf, pos + 12).unwrap_or(0));
        let cflag = toc_buf[pos + 16];
        let typecode = toc_buf[pos + 17] as char;

        let raw_name = &toc_buf[pos + 18..entry_end];
        let name_end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();

        entries.push(PyiEntry {
            name,
            offset: dpos,
            compressed_size: dlen,
            uncompressed_size: ulen,
            compressed: cflag != 0,
            typecode,
        });
        pos = entry_end;
    }

    let main_scripts: Vec<String> = entries
        .iter()
        .filter(|e| e.typecode == 's' && !is_pyi_bootstrap_script(&e.name))
        .map(|e| e.name.clone())
        .collect();

    let pyz_entry = entries
        .iter()
        .find(|e| e.typecode == 'z' || e.typecode == 'Z')
        .cloned();
    let pyz_archive = pyz_entry.as_ref().map(|e| e.name.clone());

    let crypto_key_entry = entries
        .iter()
        .find(|e| {
            let base = e.name.rsplit('/').next().unwrap_or(&e.name);
            base == "pyimod00_crypto_key"
                || base == "pyimod00_crypto_key.pyc"
                || base == "pyimod00_crypto_key.py"
        })
        .map(|e| e.name.clone());

    let mut encrypted_pyz = crypto_key_entry.is_some();
    if !encrypted_pyz {
        if let Some(ref pyz) = pyz_entry {
            if check_pyz_encrypted_streaming(reader, cookie.pkg_start, pyz, &mut warnings) {
                encrypted_pyz = true;
            }
        }
    }

    Some(PyiRichInfo {
        cookie_version: cookie.cookie_version,
        python_version: cookie.python_version,
        pkg_start: cookie.pkg_start,
        entries,
        main_scripts,
        pyz_archive,
        encrypted_pyz,
        crypto_key_entry,
        warnings,
    })
}

pub fn extract_pyi_entry<R: Read + Seek>(
    reader: &mut R,
    info: &PyiRichInfo,
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let entry = info
        .entries
        .iter()
        .find(|e| e.name == name)
        .ok_or_else(|| format!("PyInstaller entry '{}' not found", name))?;

    let limit = max_bytes.min(MAX_MEMBER_DECOMPRESS_BYTES);
    if limit == 0 {
        return Err("extraction size limit is 0".to_string());
    }

    if entry.uncompressed_size > limit as u64 {
        return Err(format!(
            "PyInstaller entry '{}' declared uncompressed size ({} bytes) exceeds limit ({} bytes)",
            name, entry.uncompressed_size, limit
        ));
    }

    let read_size = if entry.compressed {
        entry.compressed_size
    } else {
        entry.uncompressed_size
    };
    if read_size > MAX_MEMBER_DECOMPRESS_BYTES as u64 {
        return Err(format!(
            "PyInstaller entry '{}' raw size ({} bytes) exceeds safety cap ({} bytes)",
            name, read_size, MAX_MEMBER_DECOMPRESS_BYTES
        ));
    }

    let file_off = info
        .pkg_start
        .checked_add(entry.offset)
        .ok_or_else(|| "PyInstaller entry offset overflow".to_string())?;
    reader
        .seek(SeekFrom::Start(file_off))
        .map_err(|e| format!("failed seeking to PyInstaller entry '{}': {}", name, e))?;

    let mut raw = vec![0u8; read_size as usize];
    reader
        .read_exact(&mut raw)
        .map_err(|e| format!("failed reading PyInstaller entry '{}': {}", name, e))?;

    let payload = if entry.compressed {
        decompress_to_vec_zlib_with_limit(&raw, limit)
            .map_err(|e| format!("zlib decompression failed for '{}': {:?}", name, e))?
    } else {
        raw
    };

    if matches!(entry.typecode, 's' | 'm' | 'M') {
        Ok(prepend_pyc_header_if_missing(
            payload,
            info.python_version,
            None,
        ))
    } else {
        Ok(payload)
    }
}

#[derive(Debug, Clone, Copy)]
struct PyzEntryMeta {
    pos: usize,
    len: usize,
}

fn extract_pyz_toc_tuple(val: &MarshalValue) -> Option<PyzEntryMeta> {
    let items = match val {
        MarshalValue::Tuple(items) | MarshalValue::List(items) => items,
        _ => return None,
    };
    if items.len() < 3 {
        return None;
    }
    let pos = match items[1].as_ref() {
        MarshalValue::Int(v) if *v >= 0 => usize::try_from(*v).ok()?,
        _ => return None,
    };
    let len = match items[2].as_ref() {
        MarshalValue::Int(v) if *v >= 0 => usize::try_from(*v).ok()?,
        _ => return None,
    };
    Some(PyzEntryMeta { pos, len })
}

fn parse_pyz_toc_marshal(toc_bytes: &[u8]) -> Result<BTreeMap<String, PyzEntryMeta>, String> {
    let (val_opt, warnings) = parse_marshal_value(toc_bytes, None);
    let val = val_opt.ok_or_else(|| {
        if warnings.is_empty() {
            "unreadable PYZ Marshal TOC".to_string()
        } else {
            warnings.join("; ")
        }
    })?;

    let mut map = BTreeMap::new();
    match val.as_ref() {
        MarshalValue::Dict(pairs) => {
            for (k, v) in pairs {
                let name = match k.as_ref() {
                    MarshalValue::Str(s) => s.clone(),
                    MarshalValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                    _ => return Err("non-string key in PYZ TOC dict".to_string()),
                };
                let meta = extract_pyz_toc_tuple(v)
                    .ok_or_else(|| format!("malformed PYZ TOC tuple for '{}'", name))?;
                map.insert(name, meta);
            }
            Ok(map)
        }
        MarshalValue::List(items) | MarshalValue::Tuple(items) => {
            for item in items {
                let pair = match item.as_ref() {
                    MarshalValue::Tuple(p) | MarshalValue::List(p) if p.len() >= 2 => p,
                    _ => return Err("malformed PYZ TOC list item".to_string()),
                };
                let name = match pair[0].as_ref() {
                    MarshalValue::Str(s) => s.clone(),
                    MarshalValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                    _ => return Err("non-string module name in PYZ TOC list".to_string()),
                };
                let meta = extract_pyz_toc_tuple(&pair[1])
                    .ok_or_else(|| format!("malformed PYZ TOC tuple for '{}'", name))?;
                map.insert(name, meta);
            }
            Ok(map)
        }
        _ => Err("PYZ TOC root is neither Marshal dict nor list".to_string()),
    }
}

pub fn list_pyz_modules(pyz_bytes: &[u8]) -> Result<(bool, Vec<String>), String> {
    if pyz_bytes.len() < 12 || &pyz_bytes[0..4] != PYZ_MAGIC {
        return Err("invalid PYZ header (missing PYZ\\0 magic)".to_string());
    }
    let toc_pos = u32_be(pyz_bytes, 8).unwrap_or(0) as usize;
    if toc_pos < 12 || toc_pos >= pyz_bytes.len() {
        return Err(format!("invalid PYZ TOC offset {}", toc_pos));
    }

    let toc_slice = &pyz_bytes[toc_pos..pyz_bytes.len().min(toc_pos + MAX_PYZ_TOC_BYTES)];
    match parse_pyz_toc_marshal(toc_slice) {
        Ok(map) => {
            let names: BTreeSet<String> = map.into_keys().collect();
            Ok((false, names.into_iter().collect()))
        }
        Err(_) => Ok((true, Vec::new())),
    }
}

pub fn extract_pyz_module(
    pyz_bytes: &[u8],
    mod_name: &str,
    python_ver: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if pyz_bytes.len() < 12 || &pyz_bytes[0..4] != PYZ_MAGIC {
        return Err("invalid PYZ header (missing PYZ\\0 magic)".to_string());
    }
    let toc_pos = u32_be(pyz_bytes, 8).unwrap_or(0) as usize;
    if toc_pos < 12 || toc_pos >= pyz_bytes.len() {
        return Err(format!("invalid PYZ TOC offset {}", toc_pos));
    }

    let toc_slice = &pyz_bytes[toc_pos..pyz_bytes.len().min(toc_pos + MAX_PYZ_TOC_BYTES)];
    let map = parse_pyz_toc_marshal(toc_slice)
        .map_err(|e| format!("PYZ TOC appears encrypted or corrupt: {}", e))?;
    let meta = map
        .get(mod_name)
        .ok_or_else(|| format!("module '{}' not found in PYZ archive", mod_name))?;

    let end = meta
        .pos
        .checked_add(meta.len)
        .ok_or_else(|| "PYZ module offset overflow".to_string())?;
    let comp = pyz_bytes.get(meta.pos..end).ok_or_else(|| {
        format!(
            "PYZ module '{}' range {}..{} out of bounds",
            mod_name, meta.pos, end
        )
    })?;

    let limit = max_bytes.min(MAX_MEMBER_DECOMPRESS_BYTES);
    let payload = decompress_to_vec_zlib_with_limit(comp, limit)
        .map_err(|e| format!("zlib decompression failed for PYZ module '{}': {:?}", mod_name, e))?;

    Ok(prepend_pyc_header_if_missing(
        payload,
        python_ver,
        Some(&pyz_bytes[4..8]),
    ))
}

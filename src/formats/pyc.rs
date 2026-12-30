//! Python .pyc (3.7 - 3.14) header parser and readable constant/name extractor.

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::formats::{FormatInfo, ParsedBinary, SectionInfo, MAX_SYMBOLS};

pub fn is_pyc_magic(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    if data[2] != 0x0d || data[3] != 0x0a {
        return false;
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    (3390..=3700).contains(&magic)
}

pub fn pyc_version_label(magic: u16) -> &'static str {
    match magic {
        3390..=3399 => "Python 3.7",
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

pub const MAX_MARSHAL_DEPTH: usize = 32;
pub const MAX_MARSHAL_NODES: usize = 16_384;
const MAX_MARSHAL_SEQ_LEN: usize = 16_384;
const MAX_MARSHAL_BYTES_LEN: usize = 16 * 1024 * 1024;
const MAX_PYC_STRINGS: usize = 4096;

pub fn pyc_minor_version(magic: u16) -> Option<u8> {
    match magic {
        3390..=3399 => Some(7),
        3400..=3419 => Some(8),
        3420..=3429 => Some(9),
        3430..=3449 => Some(10),
        3450..=3499 => Some(11),
        3500..=3549 => Some(12),
        3550..=3599 => Some(13),
        3600..=3699 => Some(14),
        _ => None,
    }
}

pub fn default_magic_for_minor(minor: u8) -> u16 {
    match minor {
        7 => 3394,
        8 => 3413,
        9 => 3425,
        10 => 3439,
        11 => 3495,
        12 => 3531,
        13 => 3571,
        14 => 3627,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PyConstSummary {
    NoneVal,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Code(String),
    Tuple(Vec<String>),
    Other(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct PyCodeObject {
    pub name: String,
    pub qualname: String,
    pub filename: String,
    pub argcount: u32,
    pub varnames: Vec<String>,
    pub names: Vec<String>,
    pub freevars: Vec<String>,
    pub cellvars: Vec<String>,
    pub consts: Vec<PyConstSummary>,
    pub bytecode: Vec<u8>,
    pub children: Vec<PyCodeObject>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PycRichInfo {
    pub magic: u16,
    pub python_minor: Option<u8>,
    pub version_label: String,
    pub root: Option<PyCodeObject>,
    pub all_strings: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum MarshalValue {
    Null,
    NoneVal,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Tuple(Vec<Rc<MarshalValue>>),
    List(Vec<Rc<MarshalValue>>),
    Set(Vec<Rc<MarshalValue>>),
    Dict(Vec<(Rc<MarshalValue>, Rc<MarshalValue>)>),
    Code(Box<MarshalCodeRaw>),
    Other(String),
}

#[derive(Debug, Clone)]
pub(crate) struct MarshalCodeRaw {
    pub argcount: u32,
    pub varnames: Vec<String>,
    pub names: Vec<String>,
    pub freevars: Vec<String>,
    pub cellvars: Vec<String>,
    pub consts: Vec<Rc<MarshalValue>>,
    pub bytecode: Vec<u8>,
    pub filename: String,
    pub name: String,
    pub qualname: String,
}

#[derive(Debug, Clone)]
enum RefSlot {
    Reserving,
    Ready(Rc<MarshalValue>),
}

struct MarshalReader<'a> {
    data: &'a [u8],
    pos: usize,
    python_minor: Option<u8>,
    refs: Vec<RefSlot>,
    interns: Vec<String>,
    nodes: usize,
    warnings: Vec<String>,
}

impl<'a> MarshalReader<'a> {
    fn new(data: &'a [u8], python_minor: Option<u8>) -> Self {
        Self {
            data,
            pos: 0,
            python_minor,
            refs: Vec::new(),
            interns: Vec::new(),
            nodes: 0,
            warnings: Vec::new(),
        }
    }

    fn push_warning(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.warnings.len() < 32 && !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let slice: [u8; 2] = self.data.get(self.pos..self.pos + 2)?.try_into().ok()?;
        self.pos += 2;
        Some(u16::from_le_bytes(slice))
    }

    fn read_u32_le(&mut self) -> Option<u32> {
        let slice: [u8; 4] = self.data.get(self.pos..self.pos + 4)?.try_into().ok()?;
        self.pos += 4;
        Some(u32::from_le_bytes(slice))
    }

    fn read_i32_le(&mut self) -> Option<i32> {
        self.read_u32_le().map(|v| v as i32)
    }

    fn read_i64_le(&mut self) -> Option<i64> {
        let slice: [u8; 8] = self.data.get(self.pos..self.pos + 8)?.try_into().ok()?;
        self.pos += 8;
        Some(i64::from_le_bytes(slice))
    }

    fn read_f64_le(&mut self) -> Option<f64> {
        let slice: [u8; 8] = self.data.get(self.pos..self.pos + 8)?.try_into().ok()?;
        self.pos += 8;
        Some(f64::from_le_bytes(slice))
    }

    fn read_bytes(&mut self, len: usize, cap: usize) -> Option<&'a [u8]> {
        if len > cap {
            self.push_warning(format!("Marshal byte length {} exceeds safety cap {}", len, cap));
            return None;
        }
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn reserve_ref(&mut self, flag: bool) -> Option<usize> {
        if !flag {
            return None;
        }
        if self.refs.len() >= MAX_MARSHAL_NODES {
            self.push_warning("Marshal FLAG_REF table exceeds node cap");
            return None;
        }
        let idx = self.refs.len();
        self.refs.push(RefSlot::Reserving);
        Some(idx)
    }

    fn commit_ref(&mut self, slot: Option<usize>, val: Rc<MarshalValue>) -> Rc<MarshalValue> {
        if let Some(idx) = slot {
            if let Some(entry) = self.refs.get_mut(idx) {
                *entry = RefSlot::Ready(Rc::clone(&val));
            }
        }
        val
    }

    fn read_object(&mut self, depth: usize) -> Option<Rc<MarshalValue>> {
        if depth > MAX_MARSHAL_DEPTH {
            self.push_warning(format!(
                "Marshal nesting depth exceeds MAX_MARSHAL_DEPTH ({})",
                MAX_MARSHAL_DEPTH
            ));
            return None;
        }
        if self.nodes >= MAX_MARSHAL_NODES {
            self.push_warning(format!(
                "Marshal node count exceeds MAX_MARSHAL_NODES ({})",
                MAX_MARSHAL_NODES
            ));
            return None;
        }
        self.nodes += 1;

        let raw = self.read_u8()?;
        let flag = (raw & 0x80) != 0;
        let tag = raw & 0x7f;

        match tag {
            b'0' => return Some(Rc::new(MarshalValue::Null)),
            b'N' => return Some(Rc::new(MarshalValue::NoneVal)),
            b'F' => return Some(Rc::new(MarshalValue::Bool(false))),
            b'T' => return Some(Rc::new(MarshalValue::Bool(true))),
            b'S' => return Some(Rc::new(MarshalValue::Other("StopIteration".to_string()))),
            b'.' => return Some(Rc::new(MarshalValue::Other("Ellipsis".to_string()))),
            b'r' => {
                let idx = self.read_u32_le()? as usize;
                return match self.refs.get(idx) {
                    Some(RefSlot::Ready(v)) => Some(Rc::clone(v)),
                    Some(RefSlot::Reserving) => {
                        self.push_warning(format!("cyclic Marshal TYPE_REF({}) detected", idx));
                        Some(Rc::new(MarshalValue::Other(format!("<cyclic-ref:{}>", idx))))
                    }
                    None => {
                        self.push_warning(format!("out-of-bounds Marshal TYPE_REF({})", idx));
                        Some(Rc::new(MarshalValue::Other(format!("<bad-ref:{}>", idx))))
                    }
                };
            }
            _ => {}
        }

        let slot = self.reserve_ref(flag);
        let val = match tag {
            b'i' => {
                let v = self.read_i32_le()?;
                Rc::new(MarshalValue::Int(i64::from(v)))
            }
            b'I' => {
                let v = self.read_i64_le()?;
                Rc::new(MarshalValue::Int(v))
            }
            b'f' => {
                let len = self.read_u8()? as usize;
                let bytes = self.read_bytes(len, 255)?;
                let s = String::from_utf8_lossy(bytes);
                match s.trim().parse::<f64>() {
                    Ok(f) => Rc::new(MarshalValue::Float(f)),
                    Err(_) => Rc::new(MarshalValue::Other(format!("float({})", s))),
                }
            }
            b'g' => {
                let f = self.read_f64_le()?;
                Rc::new(MarshalValue::Float(f))
            }
            b'x' => {
                let l1 = self.read_u8()? as usize;
                let b1 = self.read_bytes(l1, 255)?;
                let s1 = String::from_utf8_lossy(b1).into_owned();
                let l2 = self.read_u8()? as usize;
                let b2 = self.read_bytes(l2, 255)?;
                let s2 = String::from_utf8_lossy(b2).into_owned();
                Rc::new(MarshalValue::Other(format!("({}+{}j)", s1, s2)))
            }
            b'y' => {
                let re = self.read_f64_le()?;
                let im = self.read_f64_le()?;
                Rc::new(MarshalValue::Other(format!("({}+{}j)", re, im)))
            }
            b'l' => {
                let ndigits = self.read_i32_le()?;
                let neg = ndigits < 0;
                let size = ndigits.unsigned_abs() as usize;
                if size > MAX_MARSHAL_SEQ_LEN {
                    self.push_warning(format!("Marshal TYPE_LONG limb count {} exceeds cap", size));
                    return None;
                }
                let mut limbs = Vec::with_capacity(size);
                for _ in 0..size {
                    limbs.push(self.read_u16_le()?);
                }
                if size == 0 {
                    Rc::new(MarshalValue::Int(0))
                } else if size <= 4 {
                    let mut acc: u64 = 0;
                    for &limb in limbs.iter().rev() {
                        acc = (acc << 15) | u64::from(limb & 0x7fff);
                    }
                    if neg {
                        if acc <= (i64::MAX as u64) + 1 {
                            let signed = if acc == (i64::MAX as u64) + 1 {
                                i64::MIN
                            } else {
                                -(acc as i64)
                            };
                            Rc::new(MarshalValue::Int(signed))
                        } else {
                            Rc::new(MarshalValue::Other(format!("-0x{:x}", acc)))
                        }
                    } else if acc <= i64::MAX as u64 {
                        Rc::new(MarshalValue::Int(acc as i64))
                    } else {
                        Rc::new(MarshalValue::Other(format!("0x{:x}", acc)))
                    }
                } else {
                    Rc::new(MarshalValue::Other(format!(
                        "{}int({} limbs)",
                        if neg { "-" } else { "" },
                        size
                    )))
                }
            }
            b's' => {
                let len = self.read_u32_le()? as usize;
                let bytes = self.read_bytes(len, MAX_MARSHAL_BYTES_LEN)?;
                Rc::new(MarshalValue::Bytes(bytes.to_vec()))
            }
            b't' => {
                let len = self.read_u32_le()? as usize;
                let bytes = self.read_bytes(len, MAX_MARSHAL_BYTES_LEN)?;
                let s = String::from_utf8_lossy(bytes).into_owned();
                if self.interns.len() < MAX_MARSHAL_NODES {
                    self.interns.push(s.clone());
                }
                Rc::new(MarshalValue::Str(s))
            }
            b'R' => {
                let idx = self.read_u32_le()? as usize;
                if let Some(s) = self.interns.get(idx) {
                    Rc::new(MarshalValue::Str(s.clone()))
                } else {
                    self.push_warning(format!("out-of-bounds Marshal TYPE_STRINGREF({})", idx));
                    Rc::new(MarshalValue::Other(format!("<bad-strref:{}>", idx)))
                }
            }
            b'u' | b'a' | b'A' => {
                let len = self.read_u32_le()? as usize;
                let bytes = self.read_bytes(len, MAX_MARSHAL_BYTES_LEN)?;
                Rc::new(MarshalValue::Str(String::from_utf8_lossy(bytes).into_owned()))
            }
            b'z' | b'Z' => {
                let len = self.read_u8()? as usize;
                let bytes = self.read_bytes(len, 255)?;
                Rc::new(MarshalValue::Str(String::from_utf8_lossy(bytes).into_owned()))
            }
            b'(' => {
                let count = self.read_u32_le()? as usize;
                let items = self.read_seq(count, depth + 1)?;
                Rc::new(MarshalValue::Tuple(items))
            }
            b')' => {
                let count = self.read_u8()? as usize;
                let items = self.read_seq(count, depth + 1)?;
                Rc::new(MarshalValue::Tuple(items))
            }
            b'[' => {
                let count = self.read_u32_le()? as usize;
                let items = self.read_seq(count, depth + 1)?;
                Rc::new(MarshalValue::List(items))
            }
            b'<' | b'>' => {
                let count = self.read_u32_le()? as usize;
                let items = self.read_seq(count, depth + 1)?;
                Rc::new(MarshalValue::Set(items))
            }
            b'{' => {
                let mut pairs = Vec::new();
                loop {
                    if self.nodes >= MAX_MARSHAL_NODES {
                        self.push_warning("Marshal dict exceeds node cap");
                        break;
                    }
                    let key = self.read_object(depth + 1)?;
                    if matches!(*key, MarshalValue::Null) {
                        break;
                    }
                    let val = self.read_object(depth + 1)?;
                    pairs.push((key, val));
                }
                Rc::new(MarshalValue::Dict(pairs))
            }
            b':' => {
                let start = self.read_object(depth + 1)?;
                let stop = self.read_object(depth + 1)?;
                let step = self.read_object(depth + 1)?;
                Rc::new(MarshalValue::Other(format!(
                    "slice({:?}, {:?}, {:?})",
                    summarize_scalar(&start),
                    summarize_scalar(&stop),
                    summarize_scalar(&step)
                )))
            }
            b'c' => self.read_code_object(depth + 1)?,
            other => {
                self.push_warning(format!("unsupported Marshal tag 0x{:02x}", other));
                return None;
            }
        };

        Some(self.commit_ref(slot, val))
    }

    fn read_seq(&mut self, count: usize, depth: usize) -> Option<Vec<Rc<MarshalValue>>> {
        if count > MAX_MARSHAL_SEQ_LEN {
            self.push_warning(format!("Marshal sequence length {} exceeds cap", count));
            return None;
        }
        let mut items = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            items.push(self.read_object(depth)?);
        }
        Some(items)
    }

    fn looks_like_string_or_ref_at(&self, offset: usize) -> bool {
        let Some(&raw) = self.data.get(offset) else {
            return false;
        };
        let (Some(hdr_start), Some(hdr_end)) = (offset.checked_add(1), offset.checked_add(5)) else {
            return false;
        };
        let tag = raw & 0x7f;
        match tag {
            b's' => {
                let Some(len_bytes) = self.data.get(hdr_start..hdr_end) else {
                    return false;
                };
                let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
                hdr_end
                    .checked_add(len)
                    .is_some_and(|total| total <= self.data.len())
            }
            b'r' => {
                let Some(idx_bytes) = self.data.get(hdr_start..hdr_end) else {
                    return false;
                };
                let idx = u32::from_le_bytes(idx_bytes.try_into().unwrap()) as usize;
                idx < self.refs.len()
            }
            _ => false,
        }
    }

    fn detect_311_code_layout(&self) -> bool {
        if let Some(minor) = self.python_minor {
            return minor >= 11;
        }
        // Without magic header, probe after (argcount, posonly, kwonly) + 2 u32s (3.11+) vs 3 u32s (3.8-3.10)
        let at_20 = self.looks_like_string_or_ref_at(self.pos + 8);
        let at_24 = self.looks_like_string_or_ref_at(self.pos + 12);
        match (at_20, at_24) {
            (true, false) => true,
            (false, true) => false,
            _ => true,
        }
    }

    fn read_code_object(&mut self, depth: usize) -> Option<Rc<MarshalValue>> {
        let argcount = self.read_u32_le()?;
        // Python 3.7 has no `posonlyargcount` field before `kwonlyargcount`.
        if self.python_minor != Some(7) {
            let _posonlyargcount = self.read_u32_le()?;
        }
        let _kwonlyargcount = self.read_u32_le()?;

        let is_311_plus = self.detect_311_code_layout();

        if is_311_plus {
            let _stacksize = self.read_u32_le()?;
            let _flags = self.read_u32_le()?;

            let code_val = self.read_object(depth)?;
            let consts_val = self.read_object(depth)?;
            let names_val = self.read_object(depth)?;
            let localsplusnames_val = self.read_object(depth)?;
            let localspluskinds_val = self.read_object(depth)?;
            let filename_val = self.read_object(depth)?;
            let name_val = self.read_object(depth)?;
            let qualname_val = self.read_object(depth)?;
            let _firstlineno = self.read_u32_le()?;
            let _linetable = self.read_object(depth)?;
            let _exceptiontable = self.read_object(depth)?;

            let bytecode = extract_bytes(&code_val);
            let consts = extract_tuple_items(&consts_val);
            let names = extract_string_tuple(&names_val);
            let localsplusnames = extract_string_tuple(&localsplusnames_val);
            let localspluskinds = extract_bytes(&localspluskinds_val);

            let mut varnames = Vec::new();
            let mut cellvars = Vec::new();
            let mut freevars = Vec::new();

            if localspluskinds.len() == localsplusnames.len() && !localspluskinds.is_empty() {
                for (local_name, &kind) in localsplusnames.iter().zip(localspluskinds.iter()) {
                    if (kind & 0x20) != 0 || ((kind & 0xc0) == 0 && (kind & 0x10) == 0) {
                        varnames.push(local_name.clone());
                    }
                    if (kind & 0x40) != 0 {
                        cellvars.push(local_name.clone());
                    }
                    if (kind & 0x80) != 0 {
                        freevars.push(local_name.clone());
                    }
                }
            } else {
                varnames = localsplusnames;
            }

            let filename = extract_string(&filename_val);
            let name = extract_string(&name_val);
            let qualname = {
                let q = extract_string(&qualname_val);
                if q.is_empty() {
                    name.clone()
                } else {
                    q
                }
            };

            Some(Rc::new(MarshalValue::Code(Box::new(MarshalCodeRaw {
                argcount,
                varnames,
                names,
                freevars,
                cellvars,
                consts,
                bytecode,
                filename,
                name,
                qualname,
            }))))
        } else {
            let _nlocals = self.read_u32_le()?;
            let _stacksize = self.read_u32_le()?;
            let _flags = self.read_u32_le()?;

            let code_val = self.read_object(depth)?;
            let consts_val = self.read_object(depth)?;
            let names_val = self.read_object(depth)?;
            let varnames_val = self.read_object(depth)?;
            let freevars_val = self.read_object(depth)?;
            let cellvars_val = self.read_object(depth)?;
            let filename_val = self.read_object(depth)?;
            let name_val = self.read_object(depth)?;
            let _firstlineno = self.read_u32_le()?;
            let _lnotab = self.read_object(depth)?;

            let bytecode = extract_bytes(&code_val);
            let consts = extract_tuple_items(&consts_val);
            let names = extract_string_tuple(&names_val);
            let varnames = extract_string_tuple(&varnames_val);
            let freevars = extract_string_tuple(&freevars_val);
            let cellvars = extract_string_tuple(&cellvars_val);
            let filename = extract_string(&filename_val);
            let name = extract_string(&name_val);

            Some(Rc::new(MarshalValue::Code(Box::new(MarshalCodeRaw {
                argcount,
                varnames,
                names,
                freevars,
                cellvars,
                consts,
                bytecode,
                filename,
                qualname: name.clone(),
                name,
            }))))
        }
    }
}

fn summarize_scalar(val: &MarshalValue) -> String {
    match val {
        MarshalValue::NoneVal => "None".to_string(),
        MarshalValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        MarshalValue::Int(i) => i.to_string(),
        MarshalValue::Float(f) => f.to_string(),
        MarshalValue::Str(s) => s.clone(),
        MarshalValue::Bytes(b) => format!("b\"...\"({}B)", b.len()),
        MarshalValue::Code(c) => format!("<code {}>", c.name),
        MarshalValue::Other(s) => s.clone(),
        _ => "...".to_string(),
    }
}

fn extract_bytes(val: &MarshalValue) -> Vec<u8> {
    match val {
        MarshalValue::Bytes(b) => b.clone(),
        _ => Vec::new(),
    }
}

fn extract_string(val: &MarshalValue) -> String {
    match val {
        MarshalValue::Str(s) => s.clone(),
        MarshalValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn extract_tuple_items(val: &MarshalValue) -> Vec<Rc<MarshalValue>> {
    match val {
        MarshalValue::Tuple(items) | MarshalValue::List(items) => items.clone(),
        _ => Vec::new(),
    }
}

fn extract_string_tuple(val: &MarshalValue) -> Vec<String> {
    match val {
        MarshalValue::Tuple(items) | MarshalValue::List(items) => {
            items.iter().map(|it| extract_string(it)).collect()
        }
        _ => Vec::new(),
    }
}

fn convert_const_summary(
    val: &MarshalValue,
    depth: usize,
    budget: &mut usize,
) -> PyConstSummary {
    if *budget == 0 || depth > MAX_MARSHAL_DEPTH {
        return PyConstSummary::Other("<truncated>".to_string());
    }
    *budget -= 1;

    match val {
        MarshalValue::NoneVal => PyConstSummary::NoneVal,
        MarshalValue::Bool(b) => PyConstSummary::Bool(*b),
        MarshalValue::Int(i) => PyConstSummary::Int(*i),
        MarshalValue::Float(f) => PyConstSummary::Float(*f),
        MarshalValue::Str(s) => PyConstSummary::Str(s.clone()),
        MarshalValue::Bytes(b) => PyConstSummary::Bytes(b.clone()),
        MarshalValue::Code(c) => PyConstSummary::Code(c.name.clone()),
        MarshalValue::Tuple(items) => {
            let mut preview = Vec::with_capacity(items.len().min(64));
            for item in items.iter().take(64) {
                match item.as_ref() {
                    MarshalValue::Str(s) => preview.push(s.clone()),
                    other => preview.push(summarize_scalar(other)),
                }
            }
            PyConstSummary::Tuple(preview)
        }
        MarshalValue::List(items) => PyConstSummary::Other(format!("list[{}]", items.len())),
        MarshalValue::Set(items) => PyConstSummary::Other(format!("set[{}]", items.len())),
        MarshalValue::Dict(pairs) => PyConstSummary::Other(format!("dict[{}]", pairs.len())),
        MarshalValue::Other(s) => PyConstSummary::Other(s.clone()),
        MarshalValue::Null => PyConstSummary::Other("NULL".to_string()),
    }
}

fn convert_code_raw(
    raw: &MarshalCodeRaw,
    depth: usize,
    budget: &mut usize,
) -> PyCodeObject {
    let mut consts = Vec::with_capacity(raw.consts.len().min(1024));
    let mut children = Vec::new();
    for item in &raw.consts {
        if *budget == 0 || depth > MAX_MARSHAL_DEPTH {
            break;
        }
        consts.push(convert_const_summary(item, depth + 1, budget));
        if let MarshalValue::Code(child_raw) = item.as_ref() {
            if depth + 1 <= MAX_MARSHAL_DEPTH && *budget > 0 {
                *budget -= 1;
                children.push(convert_code_raw(child_raw, depth + 1, budget));
            }
        }
    }

    PyCodeObject {
        name: raw.name.clone(),
        qualname: raw.qualname.clone(),
        filename: raw.filename.clone(),
        argcount: raw.argcount,
        varnames: raw.varnames.clone(),
        names: raw.names.clone(),
        freevars: raw.freevars.clone(),
        cellvars: raw.cellvars.clone(),
        consts,
        bytecode: raw.bytecode.clone(),
        children,
    }
}

fn collect_marshal_strings(
    val: &MarshalValue,
    out: &mut BTreeSet<String>,
    depth: usize,
    budget: &mut usize,
) {
    if *budget == 0 || depth > MAX_MARSHAL_DEPTH || out.len() >= MAX_PYC_STRINGS {
        return;
    }
    *budget -= 1;

    match val {
        MarshalValue::Str(s) => {
            if !s.is_empty() {
                out.insert(s.clone());
            }
        }
        MarshalValue::Tuple(items)
        | MarshalValue::List(items)
        | MarshalValue::Set(items) => {
            for it in items {
                if *budget == 0 || out.len() >= MAX_PYC_STRINGS {
                    break;
                }
                collect_marshal_strings(it, out, depth + 1, budget);
            }
        }
        MarshalValue::Dict(pairs) => {
            for (k, v) in pairs {
                if *budget == 0 || out.len() >= MAX_PYC_STRINGS {
                    break;
                }
                collect_marshal_strings(k, out, depth + 1, budget);
                collect_marshal_strings(v, out, depth + 1, budget);
            }
        }
        MarshalValue::Code(c) => {
            for s in [&c.name, &c.qualname, &c.filename] {
                if !s.is_empty() && out.len() < MAX_PYC_STRINGS {
                    out.insert(s.clone());
                }
            }
            for list in [&c.names, &c.varnames, &c.freevars, &c.cellvars] {
                for s in list {
                    if !s.is_empty() && out.len() < MAX_PYC_STRINGS {
                        out.insert(s.clone());
                    }
                }
            }
            for item in &c.consts {
                if *budget == 0 || out.len() >= MAX_PYC_STRINGS {
                    break;
                }
                collect_marshal_strings(item, out, depth + 1, budget);
            }
        }
        _ => {}
    }
}

pub(crate) fn parse_marshal_value(
    marshal_bytes: &[u8],
    python_minor: Option<u8>,
) -> (Option<Rc<MarshalValue>>, Vec<String>) {
    let mut reader = MarshalReader::new(marshal_bytes, python_minor);
    let val = reader.read_object(0);
    if val.is_none() && reader.warnings.is_empty() {
        reader.push_warning("truncated or malformed Marshal payload".to_string());
    }
    (val, reader.warnings)
}

pub fn parse_marshal_code_only(marshal_bytes: &[u8], python_minor: Option<u8>) -> PycRichInfo {
    let (val_opt, warnings) = parse_marshal_value(marshal_bytes, python_minor);
    let mut all_strings = BTreeSet::new();
    let mut root = None;

    if let Some(val) = val_opt {
        let mut str_budget = MAX_MARSHAL_NODES;
        collect_marshal_strings(&val, &mut all_strings, 0, &mut str_budget);

        if let MarshalValue::Code(raw) = val.as_ref() {
            let mut code_budget = MAX_MARSHAL_NODES;
            root = Some(convert_code_raw(raw, 0, &mut code_budget));
        }
    }

    let version_label = match python_minor {
        Some(m) => format!("Python 3.{}", m),
        None => "Python 3.x".to_string(),
    };

    PycRichInfo {
        magic: python_minor.map(default_magic_for_minor).unwrap_or(0),
        python_minor,
        version_label,
        root,
        all_strings: all_strings.into_iter().collect(),
        warnings,
    }
}

pub fn parse_pyc_rich(data: &[u8]) -> Option<PycRichInfo> {
    if !is_pyc_magic(data) {
        return None;
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    let python_minor = pyc_minor_version(magic);
    let version_label = pyc_version_label(magic).to_string();

    let mut info = parse_marshal_code_only(&data[16..], python_minor);
    info.magic = magic;
    info.python_minor = python_minor;
    info.version_label = version_label;
    Some(info)
}

/// Parses a headerless raw marshalled Python code object (e.g., PyInstaller `pyi_main.pyc`
/// starting with `0xE3` or `0x63`). Probes Python 3.11+, 3.8–3.10, and 3.7 layouts strictly.
pub fn parse_headerless_pyc_code(data: &[u8], hinted_minor: Option<u8>) -> Option<PycRichInfo> {
    let first = *data.first()?;
    if data.len() < 32 || (first & 0x7f) != b'c' {
        return None;
    }
    let candidates: Vec<u8> = match hinted_minor {
        Some(m) => vec![m],
        None => vec![11, 8, 7],
    };
    for minor in candidates {
        let info = parse_marshal_code_only(data, Some(minor));
        if info.warnings.is_empty() {
            if let Some(ref root) = info.root {
                if !root.bytecode.is_empty() && !root.name.is_empty() {
                    return Some(info);
                }
            }
        }
    }
    None
}

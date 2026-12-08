//! Structured core data models shared across the v0.3.0 multi-format analysis engine.

/// Normalized binary section metadata across PE, ELF, Mach-O, and WASM.
#[derive(Debug, Clone, PartialEq)]
pub struct RichSection {
    pub name: String,
    pub va: u64,
    pub rva: u64,
    pub offset: u64,
    pub size: u64,
    pub virtual_size: u64,
    pub permissions: String,
    pub entropy: f64,
    pub is_code: bool,
    pub is_debug: bool,
}

/// Normalized symbol or function entry recovered from headers, symbol tables, or runtime metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichSymbol {
    pub name: String,
    pub va: u64,
    pub rva: u64,
    pub offset: Option<u64>,
    pub size: u64,
    pub kind: String,
    pub section: Option<String>,
    pub is_user: bool,
}

/// Normalized imported API entry with capability category and CRT denoising flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichImport {
    pub library: String,
    pub symbol: String,
    pub category: String,
    pub likely_crt: bool,
    pub iat_va: Option<u64>,
}

/// Extracted string with location, classification tag, and resolved code cross-references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichString {
    pub value: String,
    pub offset: u64,
    pub va: Option<u64>,
    pub section: String,
    pub tag: String,
    pub xrefs: Vec<String>,
}

/// Single code cross-reference hit with surrounding instruction context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefHit {
    pub from_va: u64,
    pub from_func: Option<String>,
    pub kind: String,
    pub insn: String,
    pub context: Vec<String>,
}

/// Lightweight control-flow summary computed for a disassembled function or window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CfgSummary {
    pub blocks: usize,
    pub callees: Vec<String>,
    pub refs_strings: Vec<String>,
    pub has_loop: bool,
}

/// Annotated disassembly window result for native or bytecode targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisasmResult {
    pub arch: String,
    pub start_va: Option<u64>,
    pub symbol: Option<String>,
    pub lines: Vec<String>,
    pub cfg: CfgSummary,
    pub truncated: bool,
    pub note: Option<String>,
}

/// Minimal tool-specific call syntax hint (e.g., for nested `member` drill-down).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxHint {
    pub action: String,
    pub member: Option<String>,
    pub target: Option<String>,
    pub kind: Option<String>,
}

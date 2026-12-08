//! Headless v0.3.0 Agent-First CLI entrypoint for edgetools-revkit2-rs (`cli-json` stdin & CLI flags).
//! Zero HTML/CSS/JS or HTTP server code — kept ultra-lean for EdgeAgentsTools containers.

use std::env;
use std::io::{self, Read};
use std::process;

use edgetools_revkit2_rs::engine::dispatch;
use edgetools_revkit2_rs::engine::request::{
    parse_action_request_json, ActionKind, ActionRequest, QueryKind, MAX_DISASM_INSNS,
};
use edgetools_revkit2_rs::json::JsonValue;
use edgetools_revkit2_rs::{DEFAULT_MAX_INPUT_BYTES, MAX_HEXDUMP_LEN, TOOL_ID, TOOL_VERSION};

enum CliInput {
    Stdin { pretty: bool },
    Flags(ActionRequest),
}

fn print_usage() {
    eprintln!(
        "{} v{} (headless Agent-First cli-json & CLI)\n\
         Usage:\n\
         \x20 echo '{{\"action\":\"triage\",\"input_file\":\"/inputs/sample.bin\"}}' | {}\n\
         \x20 {} --input <path> [--action <triage|disasm|xrefs|query|bytes>] [options]\n\
         Options:\n\
         \x20 -i, --input <path>             Input binary path (or auto-select single file in EDGETOOLS_INPUT_DIR)\n\
         \x20 -o, --output-dir <dir>         Output directory for lazy artifacts (triage_full.json, audit.json, ...)\n\
         \x20 --action <act>                 triage | disasm | xrefs | query | bytes (default: triage)\n\
         \x20 --kind <kind>                  query sub-view: strings | functions | imports | crypto | members\n\
         \x20 --member <hop1[::hop2[::hop3]]> Nested container member selector (up to 3 hops)\n\
         \x20 --target <ref>                 va:0x.. | rva:0x.. | off:0x.. | symbol | substring\n\
         \x20 --filter <f>                   user | named | native | all (default: user)\n\
         \x20 --query <substr>               Substring filter for query actions\n\
         \x20 --section <name>               Section filter for query/strings\n\
         \x20 --category <name>              Import/crypto category filter\n\
         \x20 --library <name>               Import library filter\n\
         \x20 --limit <n>                    Page limit (1..200, default: 50)\n\
         \x20 --offset <n>                   Pagination offset (default: 0)\n\
         \x20 --max-insns <n>                Disassembly instruction cap (1..{}, default: 80)\n\
         \x20 --length <n>                   Byte window length (16..{}, default: 128)\n\
         \x20 --transform <t>                raw | xor:0xNN | u32_le | u32_be | base64 | utf16le\n\
         \x20 --max-input-bytes <bytes>      Input size cap (1..{})\n\
         \x20 --hexdump-offset <n|0x..>      Legacy byte window offset (routes to bytes if --action omitted)\n\
         \x20 --hexdump-len <n>              Legacy byte window length (16..{})\n\
         \x20 --no-main-disasm               Omit inline mainDisasm from triage\n\
         \x20 --include-crt                  Include CRT boilerplate in queries\n\
         \x20 --include-code-sections        Include code sections in string extraction\n\
         \x20 --no-xor                       Disable single-byte XOR scan\n\
         \x20 --no-progress                  Suppress stderr NDJSON progress lines\n\
         \x20 --pretty                       Pretty-print stdout JSON\n\
         \x20 -h, --help                     Show this help\n\
         \x20 -V, --version                  Show version",
        TOOL_ID,
        TOOL_VERSION,
        TOOL_ID,
        TOOL_ID,
        MAX_DISASM_INSNS,
        MAX_HEXDUMP_LEN,
        DEFAULT_MAX_INPUT_BYTES,
        MAX_HEXDUMP_LEN
    );
}

fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Err(format!("invalid hex integer '{}'", raw));
        }
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer '{}'", raw))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid integer '{}'", raw))
    }
}

fn parse_usize_arg(flag: &str, raw: &str) -> Result<usize, String> {
    let n = parse_u64_arg(raw)?;
    usize::try_from(n).map_err(|_| format!("{} value '{}' overflows usize", flag, raw))
}

fn next_arg_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{} requires a value", flag))
}

fn parse_action_arg(raw: &str) -> Result<ActionKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "triage" => Ok(ActionKind::Triage),
        "disasm" => Ok(ActionKind::Disasm),
        "xrefs" => Ok(ActionKind::Xrefs),
        "query" => Ok(ActionKind::Query),
        "bytes" => Ok(ActionKind::Bytes),
        other => Err(format!(
            "unknown --action '{}': expected triage, disasm, xrefs, query, or bytes",
            other
        )),
    }
}

fn parse_kind_arg(raw: &str) -> Result<QueryKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "strings" => Ok(QueryKind::Strings),
        "functions" => Ok(QueryKind::Functions),
        "imports" => Ok(QueryKind::Imports),
        "crypto" => Ok(QueryKind::Crypto),
        "members" => Ok(QueryKind::Members),
        other => Err(format!(
            "unknown --kind '{}': expected strings, functions, imports, crypto, or members",
            other
        )),
    }
}

fn parse_filter_arg(raw: &str) -> Result<String, String> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "user" | "named" | "native" | "all" => Ok(low),
        _ => Err(format!(
            "unknown --filter '{}': expected user, named, native, or all",
            raw
        )),
    }
}

fn make_rejected_json(message: &str) -> JsonValue {
    JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val("3.0.0")),
        ("status", JsonValue::str_val("rejected")),
        (
            "error",
            JsonValue::obj(vec![("message", JsonValue::str_val(message))]),
        ),
    ])
}

fn print_json_stdout(val: &JsonValue, pretty: bool) {
    if pretty {
        println!("{}", val.to_pretty_string());
    } else {
        println!("{}", val.to_compact_string());
    }
}

fn parse_cli_args() -> Result<CliInput, String> {
    let mut args = env::args().skip(1);
    let mut req = ActionRequest::default();
    let mut has_non_pretty_flags = false;
    let mut cli_pretty = false;
    let mut action_explicit = false;
    let mut hexdump_offset: Option<u64> = None;
    let mut hexdump_len: Option<usize> = None;
    let mut explicit_length: Option<usize> = None;

    while let Some(arg) = args.next() {
        if arg == "--pretty" {
            cli_pretty = true;
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("{} {}", TOOL_ID, TOOL_VERSION);
                process::exit(0);
            }
            "-i" | "--input" => {
                has_non_pretty_flags = true;
                req.input_file = Some(next_arg_val(&mut args, &arg)?);
            }
            "-o" | "--output-dir" => {
                has_non_pretty_flags = true;
                req.output_dir = Some(next_arg_val(&mut args, &arg)?);
            }
            "--action" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--action")?;
                req.action = parse_action_arg(&raw)?;
                action_explicit = true;
            }
            "--kind" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--kind")?;
                req.kind = Some(parse_kind_arg(&raw)?);
            }
            "--member" => {
                has_non_pretty_flags = true;
                req.member = Some(next_arg_val(&mut args, "--member")?);
            }
            "--target" => {
                has_non_pretty_flags = true;
                req.target = Some(next_arg_val(&mut args, "--target")?);
            }
            "--filter" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--filter")?;
                req.filter = parse_filter_arg(&raw)?;
            }
            "--query" => {
                has_non_pretty_flags = true;
                req.query = Some(next_arg_val(&mut args, "--query")?);
            }
            "--section" => {
                has_non_pretty_flags = true;
                req.section = Some(next_arg_val(&mut args, "--section")?);
            }
            "--category" => {
                has_non_pretty_flags = true;
                req.category = Some(next_arg_val(&mut args, "--category")?);
            }
            "--library" => {
                has_non_pretty_flags = true;
                req.library = Some(next_arg_val(&mut args, "--library")?);
            }
            "--limit" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--limit")?;
                req.limit = parse_usize_arg("--limit", &raw)?.clamp(1, 200);
            }
            "--offset" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--offset")?;
                req.offset = parse_usize_arg("--offset", &raw)?;
            }
            "--max-insns" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--max-insns")?;
                req.max_insns = parse_usize_arg("--max-insns", &raw)?.clamp(1, MAX_DISASM_INSNS);
            }
            "--length" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--length")?;
                explicit_length =
                    Some(parse_usize_arg("--length", &raw)?.clamp(16, MAX_HEXDUMP_LEN));
            }
            "--transform" => {
                has_non_pretty_flags = true;
                req.transform = Some(next_arg_val(&mut args, "--transform")?);
            }
            "--max-input-bytes" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--max-input-bytes")?;
                let parsed = parse_u64_arg(&raw)?;
                if parsed == 0 || parsed > DEFAULT_MAX_INPUT_BYTES {
                    return Err(format!(
                        "--max-input-bytes must be between 1 and {}",
                        DEFAULT_MAX_INPUT_BYTES
                    ));
                }
                req.max_input_bytes = parsed;
            }
            "--hexdump-offset" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--hexdump-offset")?;
                hexdump_offset = Some(parse_u64_arg(&raw)?);
            }
            "--hexdump-len" => {
                has_non_pretty_flags = true;
                let raw = next_arg_val(&mut args, "--hexdump-len")?;
                hexdump_len =
                    Some(parse_usize_arg("--hexdump-len", &raw)?.clamp(16, MAX_HEXDUMP_LEN));
            }
            "--no-main-disasm" => {
                has_non_pretty_flags = true;
                req.include_main_disasm = false;
            }
            "--include-crt" => {
                has_non_pretty_flags = true;
                req.include_crt = true;
            }
            "--include-code-sections" => {
                has_non_pretty_flags = true;
                req.include_code_sections = true;
            }
            "--no-xor" => {
                has_non_pretty_flags = true;
                req.enable_xor_scan = Some(false);
            }
            "--no-progress" => {
                has_non_pretty_flags = true;
                req.emit_progress = false;
            }
            other => return Err(format!("unknown argument '{}'", other)),
        }
    }

    if !has_non_pretty_flags {
        return Ok(CliInput::Stdin { pretty: cli_pretty });
    }

    if !action_explicit && hexdump_offset.is_some() {
        req.action = ActionKind::Bytes;
    }
    if req.target.is_none() {
        if let Some(off) = hexdump_offset {
            req.target = Some(format!("off:0x{:x}", off));
        }
    }
    if let Some(len) = explicit_length {
        req.length = len;
    } else if let Some(len) = hexdump_len {
        req.length = len;
    }
    if req.action == ActionKind::Query && req.kind.is_none() {
        req.kind = Some(QueryKind::Strings);
    }
    req.pretty = cli_pretty;
    Ok(CliInput::Flags(req))
}

fn main() {
    let req = match parse_cli_args() {
        Ok(CliInput::Flags(cli_req)) => cli_req,
        Ok(CliInput::Stdin { pretty }) => {
            let mut stdin_buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut stdin_buf) {
                let err_line = JsonValue::obj(vec![
                    ("type", JsonValue::str_val("error")),
                    (
                        "message",
                        JsonValue::str_val(format!("failed to read stdin: {}", e)),
                    ),
                ]);
                eprintln!("{}", err_line.to_compact_string());
                process::exit(2);
            }
            let has_input_dir_env = env::var("EDGETOOLS_INPUT_DIR")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());

            let json_input = if stdin_buf.trim().is_empty() {
                if !has_input_dir_env {
                    print_usage();
                    process::exit(2);
                }
                "{}"
            } else {
                stdin_buf.as_str()
            };

            match parse_action_request_json(json_input) {
                Ok(mut r) => {
                    if pretty {
                        r.pretty = true;
                    }
                    r
                }
                Err(msg) => {
                    let err_json = make_rejected_json(&msg);
                    print_json_stdout(&err_json, pretty);
                    process::exit(3);
                }
            }
        }
        Err(msg) => {
            eprintln!("error: {}", msg);
            process::exit(2);
        }
    };

    match dispatch(&req) {
        Ok(report) => {
            print_json_stdout(&report, req.pretty);
            process::exit(0);
        }
        Err((_msg, err_json)) => {
            print_json_stdout(&err_json, req.pretty);
            process::exit(3);
        }
    }
}

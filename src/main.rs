//! Headless CLI entrypoint for edgetools-revkit2-rs (EdgeAgentsTools cli-json stdin & CLI flags).
//! Zero HTML/CSS/JS or HTTP server code — kept ultra-lean for EdgeAgentsTools containers.

use std::env;
use std::io::{self, Read};
use std::process;

use edgetools_revkit2_rs::{
    parse_task_request_json, run_analysis, TaskRequest, DEFAULT_HEXDUMP_LEN,
    DEFAULT_MAX_INPUT_BYTES, MAX_HEXDUMP_LEN, TOOL_ID, TOOL_VERSION,
};

fn print_usage() {
    eprintln!(
        "{} v{} (headless cli-json)\n\
         Usage:\n\
         \x20 echo '{{\"input_file\":\"/workspace/sample.bin\",\"output_dir\":\"/workspace/out\"}}' | {}\n\
         \x20 {} --input <path> [--output-dir <dir>] [--max-input-bytes <bytes>] [--hexdump-offset <n>] [--hexdump-len <n>] [--no-xor]",
        TOOL_ID, TOOL_VERSION, TOOL_ID, TOOL_ID
    );
}

fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer '{}'", raw))
    } else {
        raw.parse::<u64>()
            .map_err(|_| format!("invalid integer '{}'", raw))
    }
}

fn parse_cli_args() -> Result<Option<TaskRequest>, String> {
    let mut args = env::args().skip(1);
    let mut input_file: Option<String> = None;
    let mut output_dir: Option<String> = None;
    let mut max_input_bytes = DEFAULT_MAX_INPUT_BYTES;
    let mut enable_xor_scan = true;
    let mut hexdump_offset: Option<u64> = None;
    let mut hexdump_len = DEFAULT_HEXDUMP_LEN;

    while let Some(arg) = args.next() {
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
                input_file = Some(
                    args.next()
                        .ok_or_else(|| "--input requires a file path".to_string())?,
                );
            }
            "-o" | "--output-dir" => {
                output_dir = Some(
                    args.next()
                        .ok_or_else(|| "--output-dir requires a directory path".to_string())?,
                );
            }
            "--max-input-bytes" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--max-input-bytes requires an integer".to_string())?;
                let parsed = parse_u64_arg(&raw)?;
                if parsed == 0 || parsed > DEFAULT_MAX_INPUT_BYTES {
                    return Err(format!(
                        "--max-input-bytes must be between 1 and {}",
                        DEFAULT_MAX_INPUT_BYTES
                    ));
                }
                max_input_bytes = parsed;
            }
            "--hexdump-offset" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--hexdump-offset requires an integer or 0x hex".to_string())?;
                hexdump_offset = Some(parse_u64_arg(&raw)?);
            }
            "--hexdump-len" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--hexdump-len requires an integer".to_string())?;
                let parsed = parse_u64_arg(&raw)? as usize;
                hexdump_len = parsed.clamp(16, MAX_HEXDUMP_LEN);
            }
            "--no-xor" => {
                enable_xor_scan = false;
            }
            other => return Err(format!("unknown argument '{}'", other)),
        }
    }

    Ok(input_file.map(|path| TaskRequest {
        input_file: path,
        output_dir,
        max_input_bytes,
        enable_xor_scan,
        hexdump_offset,
        hexdump_len,
        emit_progress: true,
    }))
}

fn main() {
    let req = match parse_cli_args() {
        Ok(Some(cli_req)) => cli_req,
        Ok(None) => {
            let mut stdin_buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut stdin_buf) {
                eprintln!(
                    "{{\"type\":\"error\",\"detail\":\"failed to read stdin: {}\"}}",
                    e
                );
                process::exit(2);
            }
            if stdin_buf.trim().is_empty() {
                print_usage();
                process::exit(2);
            }
            match parse_task_request_json(&stdin_buf) {
                Ok(r) => r,
                Err(msg) => {
                    println!(
                        "{{\"schemaVersion\":\"2.0.0\",\"status\":\"rejected\",\"error\":{{\"message\":\"{}\"}}}}",
                        msg.replace('"', "\\\"")
                    );
                    process::exit(3);
                }
            }
        }
        Err(msg) => {
            eprintln!("error: {}", msg);
            process::exit(2);
        }
    };

    match run_analysis(&req) {
        Ok(report) => {
            println!("{}", report.to_pretty_string());
            process::exit(0);
        }
        Err((_msg, err_json)) => {
            println!("{}", err_json.to_pretty_string());
            process::exit(3);
        }
    }
}

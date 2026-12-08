use std::collections::BTreeMap;

use edgetools_revkit2_rs::engine::disasm_arm64::disasm_arm64_window;
use edgetools_revkit2_rs::engine::disasm_x86::{detect_x86_main_candidate, disasm_x86_window};
use edgetools_revkit2_rs::engine::model::{RichSection, RichSymbol};
use edgetools_revkit2_rs::engine::request::MAX_XREF_SCAN_INSNS;
use edgetools_revkit2_rs::engine::xrefs::build_xref_index;

fn make_section(name: &str, va: u64, offset: u64, size: u64, is_code: bool) -> RichSection {
    RichSection {
        name: name.to_string(),
        va,
        rva: va,
        offset,
        size,
        virtual_size: size,
        permissions: if is_code { "r-x" } else { "r--" }.to_string(),
        entropy: 0.0,
        is_code,
        is_debug: false,
    }
}

fn make_func(name: &str, va: u64, size: u64) -> RichSymbol {
    RichSymbol {
        name: name.to_string(),
        va,
        rva: va,
        offset: None,
        size,
        kind: "func".to_string(),
        section: Some(".text".to_string()),
        is_user: true,
    }
}

#[test]
fn test_x86_64_disasm_inline_rip_string_and_call_annotation() {
    // 0x140001000: push rbp            (55)
    // 0x140001001: mov rbp, rsp        (48 89 e5)
    // 0x140001004: lea rcx, [rip+0xff5] -> 0x140002000 (48 8d 0d f5 0f 00 00)
    // 0x14000100b: call 0x140001100    (e8 f0 00 00 00)
    // 0x140001010: ret                 (c3)
    // 0x140001011: int3 int3 int3      (cc cc cc)
    let code: Vec<u8> = vec![
        0x55,
        0x48, 0x89, 0xe5,
        0x48, 0x8d, 0x0d, 0xf5, 0x0f, 0x00, 0x00,
        0xe8, 0xf0, 0x00, 0x00, 0x00,
        0xc3,
        0xcc, 0xcc, 0xcc,
    ];
    let start_va = 0x14000_1000u64;
    let mut sym_map = BTreeMap::new();
    sym_map.insert(start_va, "greet".to_string());
    sym_map.insert(0x14000_1100, "puts".to_string());

    let mut str_map = BTreeMap::new();
    str_map.insert(0x14000_2000, "hello".to_string());

    let res = disasm_x86_window(&code, start_va, 64, 80, &sym_map, &str_map, true);
    assert_eq!(res.arch, "x86_64");
    assert_eq!(res.start_va, Some(start_va));
    assert_eq!(res.symbol.as_deref(), Some("greet"));
    assert!(!res.truncated);
    assert_eq!(res.lines.len(), 5, "should stop cleanly at ret without int3 padding: {:?}", res.lines);

    for line in &res.lines {
        assert!(!line.contains("db "), "unexpected db fallback in: {}", line);
    }

    assert!(
        res.lines[2].contains("; ") && res.lines[2].contains("\"hello\""),
        "expected inline string annotation in line 2: {}",
        res.lines[2]
    );
    assert!(
        res.lines[3].contains("; ") && res.lines[3].contains("puts"),
        "expected inline call symbol annotation in line 3: {}",
        res.lines[3]
    );
    assert!(res.lines[4].contains("ret"), "expected ret in line 4: {}", res.lines[4]);
    assert!(res.cfg.blocks >= 1, "expected cfg.blocks >= 1, got {}", res.cfg.blocks);
    assert_eq!(res.cfg.callees, vec!["puts".to_string()]);
    assert_eq!(res.cfg.refs_strings, vec!["hello".to_string()]);
    assert!(!res.cfg.has_loop);
}

#[test]
fn test_x86_64_loop_detection_and_main_candidate() {
    // Backward branch loop:
    // 0x401000: xor eax, eax   (31 c0)
    // 0x401002: add eax, 1     (83 c0 01)
    // 0x401005: cmp eax, 10    (83 f8 0a)
    // 0x401008: jl 0x401002    (7c f8)
    // 0x40100a: ret            (c3)
    let loop_code: Vec<u8> = vec![
        0x31, 0xc0,
        0x83, 0xc0, 0x01,
        0x83, 0xf8, 0x0a,
        0x7c, 0xf8,
        0xc3,
    ];
    let sym_map = BTreeMap::new();
    let str_map = BTreeMap::new();
    let res = disasm_x86_window(&loop_code, 0x401000, 64, 80, &sym_map, &str_map, true);
    assert!(res.cfg.has_loop, "backward jl should set has_loop = true");
    assert!(res.cfg.blocks >= 2, "loop should split into >= 2 blocks: {:?}", res.cfg);

    // 1. Symtab high-confidence match
    let syms_with_main = vec![
        make_func("_start", 0x401000, 0x20),
        make_func("main", 0x401200, 0x40),
    ];
    let cand_high = detect_x86_main_candidate(&[], &[], 0x401000, &syms_with_main, 64);
    assert_eq!(
        cand_high,
        Some((0x401200, "high".to_string(), "symtab".to_string()))
    );

    // 2. ELF __libc_start_main pattern (medium confidence)
    // 0x401000: xor ebp, ebp                 (31 ed)
    // 0x401002: lea rdi, [rip + 0x77]        -> 0x401080 (48 8d 3d 77 00 00 00)
    // 0x401009: call 0x401040                (e8 32 00 00 00)
    // 0x40100e: hlt                          (f4)
    let start_code: Vec<u8> = vec![
        0x31, 0xed,
        0x48, 0x8d, 0x3d, 0x77, 0x00, 0x00, 0x00,
        0xe8, 0x32, 0x00, 0x00, 0x00,
        0xf4,
    ];
    let sections = vec![make_section(".text", 0x401000, 0, start_code.len() as u64, true)];
    let plt_syms = vec![make_func("__libc_start_main@plt", 0x401040, 0x10)];
    let cand_med = detect_x86_main_candidate(&start_code, &sections, 0x401000, &plt_syms, 64);
    assert_eq!(
        cand_med,
        Some((0x401080, "medium".to_string(), "crt_pattern".to_string()))
    );

    // 3. Fallback low confidence entry_point
    let nop_code = vec![0x90, 0xc3];
    let nop_secs = vec![make_section(".text", 0x401000, 0, 2, true)];
    let cand_low = detect_x86_main_candidate(&nop_code, &nop_secs, 0x401000, &[], 64);
    assert_eq!(
        cand_low,
        Some((0x401000, "low".to_string(), "entry_point".to_string()))
    );
}

#[test]
fn test_arm64_disasm_adrp_add_string_and_unknown_fallback() {
    // 0x400000: adrp x0, 0x401000     (0xb000_0000)
    // 0x400004: add  x0, x0, #0x20    (0x9100_8000) -> 0x401020
    // 0x400008: bl   +0x40            (0x9400_0010) -> 0x400048
    // 0x40000c: .word 0xffffffff      (0xffff_ffff)
    // 0x400010: ret                   (0xd65f_03c0)
    let words: [u32; 5] = [
        0xb000_0000,
        0x9100_8000,
        0x9400_0010,
        0xffff_ffff,
        0xd65f_03c0,
    ];
    let mut code = Vec::new();
    for w in words {
        code.extend_from_slice(&w.to_le_bytes());
    }

    let mut sym_map = BTreeMap::new();
    sym_map.insert(0x400048, "check_key".to_string());
    let mut str_map = BTreeMap::new();
    str_map.insert(0x401020, "arm64_flag".to_string());

    let res = disasm_arm64_window(&code, 0x400000, 80, &sym_map, &str_map, true);
    assert_eq!(res.arch, "aarch64");
    assert_eq!(res.lines.len(), 5, "expected 5 instructions: {:?}", res.lines);
    assert!(
        res.lines[0].contains("adrp") && res.lines[0].contains("0x401000"),
        "unexpected adrp line: {}",
        res.lines[0]
    );
    assert!(
        res.lines[1].contains("add") && res.lines[1].contains("\"arm64_flag\""),
        "expected adrp+add string annotation in line 1: {}",
        res.lines[1]
    );
    assert!(
        res.lines[2].contains("bl") && res.lines[2].contains("check_key"),
        "expected bl callee annotation in line 2: {}",
        res.lines[2]
    );
    assert!(
        res.lines[3].contains(".word 0xffffffff"),
        "expected unknown opcode .word fallback in line 3: {}",
        res.lines[3]
    );
    assert!(
        res.lines[4].ends_with("ret") || res.lines[4].contains(": ret"),
        "expected ret after unknown word without desync: {}",
        res.lines[4]
    );
    assert_eq!(res.cfg.callees, vec!["check_key".to_string()]);
    assert_eq!(res.cfg.refs_strings, vec!["arm64_flag".to_string()]);
    assert!(!res.truncated);
}

#[test]
fn test_xrefs_lite_links_rip_relative_and_caps_budget() {
    // .text at file offset 0x0, VA 0x140001000, len 0x11
    // .rdata at file offset 0x20, VA 0x140002000, len 0x10 ("secret\0")
    let mut data = vec![0u8; 0x30];
    let text_insns: [u8; 17] = [
        0x55,
        0x48, 0x89, 0xe5,
        0x48, 0x8d, 0x0d, 0xf5, 0x0f, 0x00, 0x00,
        0xe8, 0xf0, 0x00, 0x00, 0x00,
        0xc3,
    ];
    data[0..17].copy_from_slice(&text_insns);
    data[0x20..0x27].copy_from_slice(b"secret\0");

    let sections = vec![
        make_section(".text", 0x14000_1000, 0, 17, true),
        make_section(".rdata", 0x14000_2000, 0x20, 0x10, false),
    ];
    let funcs = vec![
        make_func("main", 0x14000_1000, 17),
        make_func("puts", 0x14000_1100, 16),
    ];
    let mut str_map = BTreeMap::new();
    str_map.insert(0x14000_2000, "secret".to_string());
    let mut sym_map = BTreeMap::new();
    sym_map.insert(0x14000_1000, "main".to_string());
    sym_map.insert(0x14000_1100, "puts".to_string());

    let idx = build_xref_index(
        &data,
        &sections,
        64,
        "x86_64",
        &funcs,
        &str_map,
        &sym_map,
        MAX_XREF_SCAN_INSNS,
    );
    assert!(!idx.capped);
    assert_eq!(idx.scanned_insns, 5);

    let str_hits = idx
        .to_target
        .get(&0x14000_2000)
        .expect("xref hit for .rdata string VA");
    assert_eq!(str_hits.len(), 1);
    assert_eq!(str_hits[0].from_va, 0x14000_1004);
    assert_eq!(str_hits[0].from_func.as_deref(), Some("main"));
    assert_eq!(str_hits[0].kind, "data_ref");
    assert_eq!(str_hits[0].context.len(), 5, "expected +/-2 context lines around hit: {:?}", str_hits[0].context);
    assert!(str_hits[0].context[2].contains("0x140001004:"));

    let call_hits = idx
        .to_target
        .get(&0x14000_1100)
        .expect("xref hit for puts call");
    assert_eq!(call_hits.len(), 1);
    assert_eq!(call_hits[0].from_va, 0x14000_100b);
    assert_eq!(call_hits[0].from_func.as_deref(), Some("main"));
    assert_eq!(call_hits[0].kind, "call");

    // Budget cap check with max_insns = 2
    let capped_idx = build_xref_index(&data, &sections, 64, "x86_64", &funcs, &str_map, &sym_map, 2);
    assert!(capped_idx.capped, "max_insns = 2 should set capped == true");
    assert_eq!(capped_idx.scanned_insns, 2);
}

#[test]
fn test_x86_clamp_escape_indirect_call_and_crt_pattern() {
    // 1. Clamp max_insns > 300 to 300
    let nops = vec![0x90u8; 350];
    let empty_map = BTreeMap::new();
    let clamped = disasm_x86_window(&nops, 0x401000, 64, 500, &empty_map, &empty_map, false);
    assert_eq!(clamped.lines.len(), 300);
    assert!(clamped.truncated);

    // 2. Indirect RIP-relative IAT call + long string with control chars + jmp + int3 padding
    // 0x140001000: lea rcx, [rip + 0xff9] -> 0x140002000 (48 8d 0d f9 0f 00 00)
    // 0x140001007: call qword ptr [rip + 0x1ff3] -> 0x140003000 (ff 15 f3 1f 00 00)
    // 0x14000100d: jmp 0x140001050 (eb 41)
    // 0x14000100f: int3 int3 (cc cc)
    let code: Vec<u8> = vec![
        0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00,
        0xff, 0x15, 0xf3, 0x1f, 0x00, 0x00,
        0xeb, 0x41,
        0xcc, 0xcc,
    ];
    let mut sym_map = BTreeMap::new();
    sym_map.insert(0x14000_3000, "kernel32!OutputDebugStringA".to_string());
    let mut str_map = BTreeMap::new();
    str_map.insert(
        0x14000_2000,
        "line1\nline2\t\"quoted\"_very_long_string_that_exceeds_sixty_four_characters_easily".to_string(),
    );

    let res = disasm_x86_window(&code, 0x14000_1000, 64, 80, &sym_map, &str_map, true);
    assert_eq!(res.lines.len(), 3, "should stop after jmp before int3 padding: {:?}", res.lines);
    assert!(res.lines[0].contains("\\n") && res.lines[0].contains("...\""));
    assert!(res.lines[1].contains("kernel32!OutputDebugStringA"));
    assert_eq!(res.cfg.callees, vec!["kernel32!OutputDebugStringA".to_string()]);
    assert!(!res.truncated);

    // 3. MSVC CRT startup pattern: entry -> call __security_init_cookie -> jmp stub -> call _initterm -> call main_cand -> call exit
    // Layout in .text (VA 0x140001000, offset 0):
    //   0x00 (VA 0x140001000): sub rsp, 0x28          (48 83 ec 28)
    //   0x04 (VA 0x140001004): call 0x140001080       (e8 77 00 00 00)  ; __security_init_cookie
    //   0x09 (VA 0x140001009): add rsp, 0x28          (48 83 c4 28)
    //   0x0d (VA 0x14000100d): jmp  0x140001020       (eb 11)           ; __scrt_common_main_seh
    //   0x20 (VA 0x140001020): call 0x140001090       (e8 6b 00 00 00)  ; _initterm
    //   0x25 (VA 0x140001025): call 0x140001200       (e8 d6 01 00 00)  ; user main candidate
    //   0x2a (VA 0x14000102a): call 0x1400010a0       (e8 71 00 00 00)  ; exit
    //   0x2f (VA 0x14000102f): ret                    (c3)
    let mut pe_code = vec![0x90u8; 0x300];
    pe_code[0x00..0x0f].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x28,
        0xe8, 0x77, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xc4, 0x28,
        0xeb, 0x11,
    ]);
    pe_code[0x20..0x30].copy_from_slice(&[
        0xe8, 0x6b, 0x00, 0x00, 0x00,
        0xe8, 0xd6, 0x01, 0x00, 0x00,
        0xe8, 0x71, 0x00, 0x00, 0x00,
        0xc3,
    ]);
    let secs = vec![make_section(".text", 0x14000_1000, 0, pe_code.len() as u64, true)];
    let syms = vec![
        make_func("__security_init_cookie", 0x14000_1080, 16),
        make_func("_initterm", 0x14000_1090, 16),
        make_func("exit", 0x14000_10a0, 16),
    ];
    let crt_cand = detect_x86_main_candidate(&pe_code, &secs, 0x14000_1000, &syms, 64);
    assert_eq!(
        crt_cand,
        Some((0x14000_1200, "medium".to_string(), "crt_pattern".to_string()))
    );
}

#[test]
fn test_arm64_instructions_loop_and_xrefs() {
    // Test prologue/epilogue, mov, adrp+ldr, cmp, shifts, svc, backward loop, and ARM64 xrefs
    // 0x400000: stp x29, x30, [sp, #-0x10]! (0xa9bf7bfd)
    // 0x400004: mov x29, sp                 (0x910003fd)
    // 0x400008: adrp x1, 0x402000           (0xb0000001 -> page=0x401000; let's use imm=2 => 0xb0000021? immhi=0, immlo=2 => 0xd0000001)
    // 0x40000c: ldr x0, [x1, #0x10]         (0xf9400820) -> 0x402010
    // 0x400010: lsl x2, x0, #3              (0xd37df002 -> immr=61(0x3d), imms=60(0x3c))
    // 0x400014: lsrv x3, x2, x1             (0x9ac12443)
    // 0x400018: cmp x3, #0x1                (0xf100047f)
    // 0x40001c: b.ne 0x40000c               (imm19 = -4 = 0x7fffc -> 0x54ffff81)
    // 0x400020: bl 0x400100                 (imm26 = 0xe0/4 = 0x38 -> 0x94000038)
    // 0x400024: svc #0x80                   (0xd4001001)
    // 0x400028: ldp x29, x30, [sp], #0x10   (0xa8c17bfd)
    // 0x40002c: ret                         (0xd65f03c0)
    let words: [u32; 12] = [
        0xa9bf_7bfd,
        0x9100_03fd,
        0xd000_0001,
        0xf940_0820,
        0xd37d_f002,
        0x9ac1_2443,
        0xf100_047f,
        0x54ff_ff81,
        0x9400_0038,
        0xd400_1001,
        0xa8c1_7bfd,
        0xd65f_03c0,
    ];
    let mut data = Vec::new();
    for w in words {
        data.extend_from_slice(&w.to_le_bytes());
    }

    let mut sym_map = BTreeMap::new();
    sym_map.insert(0x400000, "arm_worker".to_string());
    sym_map.insert(0x400100, "helper".to_string());
    let mut str_map = BTreeMap::new();
    str_map.insert(0x402010, "arm_secret".to_string());

    let res = disasm_arm64_window(&data, 0x400000, 80, &sym_map, &str_map, true);
    assert_eq!(res.lines.len(), 12, "all 12 words decoded: {:?}", res.lines);
    for l in &res.lines {
        assert!(!l.contains(".word"), "unexpected .word in: {}", l);
    }
    assert!(res.lines[0].contains("stp x29, x30, [sp, #-0x10]!"), "{}", res.lines[0]);
    assert!(res.lines[1].contains("mov x29, sp"), "{}", res.lines[1]);
    assert!(res.lines[3].contains("ldr x0, [x1, #0x10]") && res.lines[3].contains("\"arm_secret\""), "{}", res.lines[3]);
    assert!(res.lines[4].contains("lsl x2, x0, #3"), "{}", res.lines[4]);
    assert!(res.lines[5].contains("lsr x3, x2, x1"), "{}", res.lines[5]);
    assert!(res.lines[6].contains("cmp x3, #0x1"), "{}", res.lines[6]);
    assert!(res.lines[7].contains("b.ne 0x40000c"), "{}", res.lines[7]);
    assert!(res.lines[9].contains("svc #0x80"), "{}", res.lines[9]);
    assert!(res.lines[10].contains("ldp x29, x30, [sp], #0x10"), "{}", res.lines[10]);
    assert!(res.cfg.has_loop);
    assert!(res.cfg.blocks >= 2);
    assert_eq!(res.cfg.callees, vec!["helper".to_string()]);
    assert_eq!(res.cfg.refs_strings, vec!["arm_secret".to_string()]);

    // Also test build_xref_index on ARM64 with size == 0 function range resolution
    let sections = vec![make_section(".text", 0x400000, 0, data.len() as u64, true)];
    let funcs = vec![make_func("arm_worker", 0x400000, 0)];
    let xrefs = build_xref_index(
        &data,
        &sections,
        64,
        "aarch64",
        &funcs,
        &str_map,
        &sym_map,
        MAX_XREF_SCAN_INSNS,
    );
    assert!(!xrefs.capped);
    assert_eq!(xrefs.scanned_insns, 12);
    let str_hits = xrefs.to_target.get(&0x402010).expect("arm64 ldr data_ref");
    assert_eq!(str_hits[0].from_va, 0x40000c);
    assert_eq!(str_hits[0].from_func.as_deref(), Some("arm_worker"));
    assert_eq!(str_hits[0].kind, "data_ref");
    assert_eq!(str_hits[0].context.len(), 5);

    let call_hits = xrefs.to_target.get(&0x400100).expect("arm64 bl call");
    assert_eq!(call_hits[0].from_va, 0x400020);
    assert_eq!(call_hits[0].from_func.as_deref(), Some("arm_worker"));
    assert_eq!(call_hits[0].kind, "call");
}

#[test]
fn test_xrefs_cap_per_target_at_64() {
    // 70 consecutive `call 0x401500` instructions -> target bucket capped at 64 hits
    let mut code = Vec::with_capacity(70 * 5);
    let target_va = 0x401500i64;
    for i in 0..70 {
        let next_ip = 0x401000i64 + ((i as i64) + 1) * 5;
        let rel = (target_va - next_ip) as i32;
        code.push(0xe8);
        code.extend_from_slice(&rel.to_le_bytes());
    }
    let sections = vec![make_section(".text", 0x401000, 0, code.len() as u64, true)];
    let mut sym_map = BTreeMap::new();
    sym_map.insert(target_va as u64, "printf".to_string());
    let funcs = vec![make_func("spammer", 0x401000, code.len() as u64)];

    let idx = build_xref_index(
        &code,
        &sections,
        64,
        "x86_64",
        &funcs,
        &BTreeMap::new(),
        &sym_map,
        MAX_XREF_SCAN_INSNS,
    );
    assert_eq!(idx.scanned_insns, 70);
    assert_eq!(idx.to_target.get(&(target_va as u64)).unwrap().len(), 64);
}


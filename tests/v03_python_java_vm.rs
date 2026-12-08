use std::io::Cursor;

use edgetools_revkit2_rs::engine::disasm_vm::{
    disasm_dalvik_code, disasm_jvm_method, disasm_python_code,
};
use edgetools_revkit2_rs::engine::request::MAX_MEMBER_DECOMPRESS_BYTES;
use edgetools_revkit2_rs::formats::classfile::{is_java_class, parse_class_rich};
use edgetools_revkit2_rs::formats::pyc::{
    default_magic_for_minor, is_pyc_magic, parse_pyc, parse_pyc_rich, pyc_minor_version,
    PyConstSummary,
};
use edgetools_revkit2_rs::formats::pyinstaller::{
    detect_and_parse_pyinstaller, extract_pyi_entry, extract_pyz_module, list_pyz_modules,
};
use miniz_oxide::deflate::compress_to_vec_zlib;

fn marshal_short_ascii(buf: &mut Vec<u8>, s: &str) {
    assert!(s.len() <= 255);
    buf.push(b'z');
    buf.push(s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
}

fn marshal_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.push(b's');
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn build_py311_code_marshal(
    name: &str,
    qualname: &str,
    filename: &str,
    bytecode: &[u8],
    const_strs: &[&str],
    names: &[&str],
    varnames: &[&str],
) -> Vec<u8> {
    let mut m = Vec::new();
    m.push(b'c'); // TYPE_CODE
    m.extend_from_slice(&(varnames.len() as u32).to_le_bytes()); // argcount
    m.extend_from_slice(&0u32.to_le_bytes()); // posonlyargcount
    m.extend_from_slice(&0u32.to_le_bytes()); // kwonlyargcount
    m.extend_from_slice(&4u32.to_le_bytes()); // stacksize
    m.extend_from_slice(&0x43u32.to_le_bytes()); // flags

    // co_code
    marshal_bytes(&mut m, bytecode);

    // co_consts: (None, const_strs...)
    m.push(b')'); // TYPE_SMALL_TUPLE
    m.push((1 + const_strs.len()) as u8);
    m.push(b'N'); // None
    for s in const_strs {
        marshal_short_ascii(&mut m, s);
    }

    // co_names
    m.push(b')');
    m.push(names.len() as u8);
    for s in names {
        marshal_short_ascii(&mut m, s);
    }

    // co_localsplusnames
    m.push(b')');
    m.push(varnames.len() as u8);
    for s in varnames {
        marshal_short_ascii(&mut m, s);
    }

    // co_localspluskinds (CO_FAST_LOCAL = 0x20)
    marshal_bytes(&mut m, &vec![0x20u8; varnames.len()]);

    // co_filename, co_name, co_qualname
    marshal_short_ascii(&mut m, filename);
    marshal_short_ascii(&mut m, name);
    marshal_short_ascii(&mut m, qualname);

    // co_firstlineno
    m.extend_from_slice(&1u32.to_le_bytes());
    // co_linetable, co_exceptiontable
    marshal_bytes(&mut m, &[]);
    marshal_bytes(&mut m, &[]);
    m
}

fn wrap_pyc(magic: u16, marshal_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + marshal_payload.len());
    out.extend_from_slice(&magic.to_le_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(marshal_payload);
    out
}

#[test]
fn test_pyc_marshal_and_python_311_inline_cache_disasm() {
    // Python 3.11 (magic 3495):
    // 0x00: LOAD_GLOBAL 0 (idx 0 << 1 = 0) + 5 CACHE entries (10 bytes)
    // 0x0c: LOAD_CONST  1 ("flag{py}")
    // 0x0e: CALL        1 + 4 CACHE entries (8 bytes)
    // 0x18: RETURN_VALUE 0
    let mut bytecode = Vec::new();
    bytecode.extend_from_slice(&[116, 0]); // LOAD_GLOBAL 0
    bytecode.extend_from_slice(&[0u8; 10]); // 5 CACHE words
    bytecode.extend_from_slice(&[100, 1]); // LOAD_CONST 1
    bytecode.extend_from_slice(&[171, 1]); // CALL 1
    bytecode.extend_from_slice(&[0u8; 8]); // 4 CACHE words
    bytecode.extend_from_slice(&[83, 0]); // RETURN_VALUE

    let marshal = build_py311_code_marshal(
        "check",
        "check",
        "chall.py",
        &bytecode,
        &["flag{py}"],
        &["print"],
        &["secret_arg"],
    );
    let pyc = wrap_pyc(3495, &marshal);

    assert!(is_pyc_magic(&pyc));
    assert_eq!(pyc_minor_version(3495), Some(11));
    assert_eq!(default_magic_for_minor(11), 3495);

    // Legacy parse_pyc remains intact
    let legacy = parse_pyc(&pyc);
    assert_eq!(legacy.format.kind, "PYC");

    let rich = parse_pyc_rich(&pyc).expect("should parse Python 3.11 .pyc");
    assert_eq!(rich.magic, 3495);
    assert_eq!(rich.python_minor, Some(11));
    assert!(rich.warnings.is_empty(), "unexpected warnings: {:?}", rich.warnings);
    assert!(rich.all_strings.iter().any(|s| s == "flag{py}"));

    let root = rich.root.as_ref().expect("root CodeObject must exist");
    assert_eq!(root.name, "check");
    assert_eq!(root.names, vec!["print".to_string()]);
    assert_eq!(root.varnames, vec!["secret_arg".to_string()]);
    assert!(root
        .consts
        .iter()
        .any(|c| matches!(c, PyConstSummary::Str(s) if s == "flag{py}")));

    let dis = disasm_python_code(root, rich.python_minor, 80);
    assert_eq!(dis.note, None);
    assert_eq!(
        dis.lines.len(),
        4,
        "inline CACHE entries must be skipped cleanly without desync: {:?}",
        dis.lines
    );
    assert!(dis.lines[0].contains("LOAD_GLOBAL") && dis.lines[0].contains("print"));
    assert!(dis.lines[1].contains("LOAD_CONST") && dis.lines[1].contains("\"flag{py}\""));
    assert!(dis.lines[2].contains("CALL"));
    assert!(dis.lines[3].contains("RETURN_VALUE"));
    assert!(dis.cfg.callees.iter().any(|c| c == "print"));
    assert!(dis.cfg.refs_strings.iter().any(|s| s == "flag{py}"));
}

#[test]
fn test_pyc_314_fallback_and_marshal_ref_safety() {
    // 1. Python 3.14 (magic 3600): Marshal strings extracted, disasm emits fallback note
    let marshal_314 = build_py311_code_marshal(
        "<module>",
        "<module>",
        "future314.py",
        &[0x95, 0x00, 0x24, 0x00],
        &["py314_secret"],
        &["verify"],
        &["arg0"],
    );
    let pyc_314 = wrap_pyc(3600, &marshal_314);
    let rich_314 = parse_pyc_rich(&pyc_314).expect("should parse Python 3.14 Marshal");
    assert_eq!(rich_314.python_minor, Some(14));
    assert!(rich_314.all_strings.iter().any(|s| s == "py314_secret"));

    let root_314 = rich_314.root.as_ref().expect("3.14 root code");
    let dis_314 = disasm_python_code(root_314, rich_314.python_minor, 80);
    assert!(dis_314.lines.is_empty());
    let note = dis_314
        .note
        .as_deref()
        .expect("3.14 disasm must emit explicit unsupported fallback note");
    assert!(
        note.contains("3.14") && note.contains("unsupported"),
        "unexpected 3.14 fallback note: {}",
        note
    );

    // 2. Cyclic FLAG_REF / TYPE_REF bomb must not panic or hang
    let mut cyclic_marshal = Vec::new();
    cyclic_marshal.push(b'(' | 0x80); // TYPE_TUPLE | FLAG_REF -> slot 0
    cyclic_marshal.extend_from_slice(&1u32.to_le_bytes());
    cyclic_marshal.push(b'r'); // TYPE_REF -> slot 0 (self cycle!)
    cyclic_marshal.extend_from_slice(&0u32.to_le_bytes());
    let cyclic_pyc = wrap_pyc(3495, &cyclic_marshal);
    let cyclic_rich = parse_pyc_rich(&cyclic_pyc).expect("cyclic payload should return gracefully");
    assert!(
        !cyclic_rich.warnings.is_empty(),
        "cyclic TYPE_REF should produce a warning"
    );

    // 3. Deeply nested tuples exceeding MAX_MARSHAL_DEPTH (32) must not overflow stack
    let mut deep = Vec::new();
    for _ in 0..45 {
        deep.push(b'(');
        deep.extend_from_slice(&1u32.to_le_bytes());
    }
    deep.push(b'N');
    let deep_pyc = wrap_pyc(3495, &deep);
    let deep_rich = parse_pyc_rich(&deep_pyc).expect("deep payload should return gracefully");
    assert!(
        !deep_rich.warnings.is_empty(),
        "excessive Marshal nesting depth should emit a warning"
    );
}

#[test]
fn test_pyinstaller_cookie_toc_and_extract() {
    // Build synthetic PE stub (128 bytes) + PyInstaller CArchive with:
    // - "pyiboot01_bootstrap" ('s', uncompressed, excluded from main_scripts)
    // - "main_app" ('s', zlib-compressed raw Marshal 3.11 code without 16B header)
    // - "PYZ-00.pyz" ('z', unencrypted PYZ containing "secret_mod")
    // - v21 cookie (88 bytes)
    let mut blob = vec![0u8; 128];
    blob[0..2].copy_from_slice(b"MZ");
    let pkg_start = 128u64;

    let main_marshal = build_py311_code_marshal(
        "<module>",
        "<module>",
        "main_app.py",
        &[116, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 1, 171, 1, 0, 0, 0, 0, 0, 0, 0, 0, 83, 0],
        &["pyi_secret_flag"],
        &["print"],
        &[],
    );
    let main_compressed = compress_to_vec_zlib(&main_marshal, 6);

    let boot_payload = b"boot".to_vec();

    // Build unencrypted PYZ archive
    let mod_marshal = build_py311_code_marshal(
        "<module>",
        "<module>",
        "secret_mod.py",
        &[100, 1, 83, 0],
        &["from_pyz_mod"],
        &[],
        &[],
    );
    let mod_comp = compress_to_vec_zlib(&mod_marshal, 6);
    let mut pyz = Vec::new();
    pyz.extend_from_slice(b"PYZ\x00");
    pyz.extend_from_slice(&3495u16.to_le_bytes());
    pyz.extend_from_slice(b"\r\n");
    let toc_pos_slot = pyz.len();
    pyz.extend_from_slice(&0u32.to_be_bytes());
    pyz.extend_from_slice(&0u32.to_be_bytes()); // 16-byte PYZ header
    let mod_pos = pyz.len() as u32;
    pyz.extend_from_slice(&mod_comp);
    let pyz_toc_pos = pyz.len() as u32;
    pyz[toc_pos_slot..toc_pos_slot + 4].copy_from_slice(&pyz_toc_pos.to_be_bytes());
    // Marshal dict {"secret_mod": (0, mod_pos, mod_comp.len())}
    pyz.push(b'{');
    marshal_short_ascii(&mut pyz, "secret_mod");
    pyz.push(b')');
    pyz.push(3);
    pyz.push(b'i');
    pyz.extend_from_slice(&0i32.to_le_bytes());
    pyz.push(b'i');
    pyz.extend_from_slice(&(mod_pos as i32).to_le_bytes());
    pyz.push(b'i');
    pyz.extend_from_slice(&(mod_comp.len() as i32).to_le_bytes());
    pyz.push(b'0'); // dict terminator TYPE_NULL

    // Write entries into CArchive starting at pkg_start
    let boot_dpos = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&boot_payload);

    let main_dpos = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&main_compressed);

    let pyz_dpos = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&pyz);

    let toc_pos = (blob.len() as u64 - pkg_start) as u32;
    let push_toc_entry = |out: &mut Vec<u8>, dpos: u32, dlen: u32, ulen: u32, cflag: u8, tc: u8, name: &str| {
        let mut entry = Vec::new();
        let raw_len = 18 + name.len() + 1;
        let struct_len = ((raw_len + 15) / 16) * 16;
        entry.extend_from_slice(&(struct_len as u32).to_be_bytes());
        entry.extend_from_slice(&dpos.to_be_bytes());
        entry.extend_from_slice(&dlen.to_be_bytes());
        entry.extend_from_slice(&ulen.to_be_bytes());
        entry.push(cflag);
        entry.push(tc);
        entry.extend_from_slice(name.as_bytes());
        entry.resize(struct_len, 0);
        out.extend_from_slice(&entry);
    };

    push_toc_entry(
        &mut blob,
        boot_dpos,
        boot_payload.len() as u32,
        boot_payload.len() as u32,
        0,
        b's',
        "pyiboot01_bootstrap",
    );
    push_toc_entry(
        &mut blob,
        main_dpos,
        main_compressed.len() as u32,
        main_marshal.len() as u32,
        1,
        b's',
        "main_app",
    );
    push_toc_entry(
        &mut blob,
        pyz_dpos,
        pyz.len() as u32,
        pyz.len() as u32,
        0,
        b'z',
        "PYZ-00.pyz",
    );
    let toc_end = (blob.len() as u64 - pkg_start) as u32;
    let toc_len = toc_end - toc_pos;

    // v21 cookie (88 bytes)
    let pkg_len = toc_end + 88;
    blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    blob.extend_from_slice(&pkg_len.to_be_bytes());
    blob.extend_from_slice(&toc_pos.to_be_bytes());
    blob.extend_from_slice(&toc_len.to_be_bytes());
    blob.extend_from_slice(&311u32.to_be_bytes());
    let mut pylib = [0u8; 64];
    let dll = b"python311.dll";
    pylib[..dll.len()].copy_from_slice(dll);
    blob.extend_from_slice(&pylib);

    let file_len = blob.len() as u64;
    let mut cursor = Cursor::new(blob);
    let info = detect_and_parse_pyinstaller(&mut cursor, file_len)
        .expect("must detect v21 PyInstaller cookie and TOC");
    assert_eq!(info.cookie_version, 21);
    assert_eq!(info.python_version, 311);
    assert_eq!(info.pkg_start, pkg_start);
    assert_eq!(info.main_scripts, vec!["main_app".to_string()]);
    assert_eq!(info.pyz_archive.as_deref(), Some("PYZ-00.pyz"));
    assert!(!info.encrypted_pyz);

    let extracted_main =
        extract_pyi_entry(&mut cursor, &info, "main_app", MAX_MEMBER_DECOMPRESS_BYTES)
            .expect("should extract and prepend .pyc header");
    assert!(is_pyc_magic(&extracted_main));
    let parsed_main = parse_pyc_rich(&extracted_main).expect("extracted entry must parse as .pyc");
    assert_eq!(parsed_main.python_minor, Some(11));
    assert!(parsed_main
        .all_strings
        .iter()
        .any(|s| s == "pyi_secret_flag"));

    let extracted_pyz =
        extract_pyi_entry(&mut cursor, &info, "PYZ-00.pyz", MAX_MEMBER_DECOMPRESS_BYTES)
            .expect("should extract PYZ-00.pyz");
    let (encrypted, mods) = list_pyz_modules(&extracted_pyz).expect("should list PYZ modules");
    assert!(!encrypted);
    assert_eq!(mods, vec!["secret_mod".to_string()]);

    let mod_pyc = extract_pyz_module(
        &extracted_pyz,
        "secret_mod",
        info.python_version,
        MAX_MEMBER_DECOMPRESS_BYTES,
    )
    .expect("should extract module from PYZ with .pyc header");
    let parsed_mod = parse_pyc_rich(&mod_pyc).expect("PYZ module must parse as .pyc");
    assert!(parsed_mod.all_strings.iter().any(|s| s == "from_pyz_mod"));
}

#[test]
fn test_java_class_vs_macho_fat_and_jvm_disasm() {
    // 1. Mach-O Fat header (0xCAFEBABE, nfat_arch = 2) MUST return false for is_java_class
    let mut macho_fat = vec![0u8; 48];
    macho_fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    macho_fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    assert!(!is_java_class(&macho_fat));

    // 2. Build a JDK 11 (major 55) .class file with a 2-slot Long CP entry and checkFlag method
    let mut cp_entries: Vec<Vec<u8>> = Vec::new();
    let add_utf8 = |entries: &mut Vec<Vec<u8>>, s: &str| -> u16 {
        let mut e = vec![1u8];
        e.extend_from_slice(&(s.len() as u16).to_be_bytes());
        e.extend_from_slice(s.as_bytes());
        entries.push(e);
        entries.len() as u16
    };
    let add_class = |entries: &mut Vec<Vec<u8>>, utf8_idx: u16| -> u16 {
        let mut e = vec![7u8];
        e.extend_from_slice(&utf8_idx.to_be_bytes());
        entries.push(e);
        entries.len() as u16
    };
    let add_string = |entries: &mut Vec<Vec<u8>>, utf8_idx: u16| -> u16 {
        let mut e = vec![8u8];
        e.extend_from_slice(&utf8_idx.to_be_bytes());
        entries.push(e);
        entries.len() as u16
    };
    let add_nat = |entries: &mut Vec<Vec<u8>>, n_idx: u16, d_idx: u16| -> u16 {
        let mut e = vec![12u8];
        e.extend_from_slice(&n_idx.to_be_bytes());
        e.extend_from_slice(&d_idx.to_be_bytes());
        entries.push(e);
        entries.len() as u16
    };
    let add_methodref = |entries: &mut Vec<Vec<u8>>, cls_idx: u16, nat_idx: u16| -> u16 {
        let mut e = vec![10u8];
        e.extend_from_slice(&cls_idx.to_be_bytes());
        e.extend_from_slice(&nat_idx.to_be_bytes());
        entries.push(e);
        entries.len() as u16
    };

    let u_this = add_utf8(&mut cp_entries, "CrackMe"); // #1
    let c_this = add_class(&mut cp_entries, u_this); // #2
    let u_super = add_utf8(&mut cp_entries, "java/lang/Object"); // #3
    let c_super = add_class(&mut cp_entries, u_super); // #4
    // Long takes 2 CP slots (#5 and placeholder #6)!
    let mut long_e = vec![5u8];
    long_e.extend_from_slice(&0x1122_3344_5566_7788i64.to_be_bytes());
    cp_entries.push(long_e); // #5
    cp_entries.push(Vec::new()); // #6 skipped slot for accurate CP index numbering

    let u_str_cls = add_utf8(&mut cp_entries, "java/lang/String"); // #7
    let c_str_cls = add_class(&mut cp_entries, u_str_cls); // #8
    let u_equals = add_utf8(&mut cp_entries, "equals"); // #9
    let u_equals_desc = add_utf8(&mut cp_entries, "(Ljava/lang/Object;)Z"); // #10
    let nat_equals = add_nat(&mut cp_entries, u_equals, u_equals_desc); // #11
    let m_equals = add_methodref(&mut cp_entries, c_str_cls, nat_equals); // #12
    let u_flag = add_utf8(&mut cp_entries, "flag{jvm}"); // #13
    let s_flag = add_string(&mut cp_entries, u_flag); // #14
    let u_check_name = add_utf8(&mut cp_entries, "checkFlag"); // #15
    let u_check_desc = add_utf8(&mut cp_entries, "(Ljava/lang/String;)Z"); // #16
    let u_code = add_utf8(&mut cp_entries, "Code"); // #17
    let u_src_attr = add_utf8(&mut cp_entries, "SourceFile"); // #18
    let u_src_file = add_utf8(&mut cp_entries, "CrackMe.java"); // #19

    let cp_count = (cp_entries.len() + 1) as u16;
    let mut cls_bytes = Vec::new();
    cls_bytes.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    cls_bytes.extend_from_slice(&0u16.to_be_bytes()); // minor
    cls_bytes.extend_from_slice(&55u16.to_be_bytes()); // major (Java 11)
    cls_bytes.extend_from_slice(&cp_count.to_be_bytes());
    for e in &cp_entries {
        cls_bytes.extend_from_slice(e);
    }

    cls_bytes.extend_from_slice(&0x0021u16.to_be_bytes()); // ACC_PUBLIC | ACC_SUPER
    cls_bytes.extend_from_slice(&c_this.to_be_bytes());
    cls_bytes.extend_from_slice(&c_super.to_be_bytes());
    cls_bytes.extend_from_slice(&0u16.to_be_bytes()); // interfaces_count
    cls_bytes.extend_from_slice(&0u16.to_be_bytes()); // fields_count

    // methods_count = 1
    cls_bytes.extend_from_slice(&1u16.to_be_bytes());
    cls_bytes.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
    cls_bytes.extend_from_slice(&u_check_name.to_be_bytes());
    cls_bytes.extend_from_slice(&u_check_desc.to_be_bytes());
    cls_bytes.extend_from_slice(&1u16.to_be_bytes()); // attrs_count = 1 (Code)

    let jvm_code: Vec<u8> = vec![
        0x2a, // aload_0
        0x12,
        s_flag as u8, // ldc "flag{jvm}"
        0xb6,
        (m_equals >> 8) as u8,
        (m_equals & 0xff) as u8, // invokevirtual String.equals
        0xac,                    // ireturn
    ];
    let code_attr_len = 2 + 2 + 4 + jvm_code.len() + 2 + 2;
    cls_bytes.extend_from_slice(&u_code.to_be_bytes());
    cls_bytes.extend_from_slice(&(code_attr_len as u32).to_be_bytes());
    cls_bytes.extend_from_slice(&2u16.to_be_bytes()); // max_stack
    cls_bytes.extend_from_slice(&1u16.to_be_bytes()); // max_locals
    cls_bytes.extend_from_slice(&(jvm_code.len() as u32).to_be_bytes());
    cls_bytes.extend_from_slice(&jvm_code);
    cls_bytes.extend_from_slice(&0u16.to_be_bytes()); // exception_table_length
    cls_bytes.extend_from_slice(&0u16.to_be_bytes()); // code attributes_count

    // Class attributes: SourceFile
    cls_bytes.extend_from_slice(&1u16.to_be_bytes());
    cls_bytes.extend_from_slice(&u_src_attr.to_be_bytes());
    cls_bytes.extend_from_slice(&2u32.to_be_bytes());
    cls_bytes.extend_from_slice(&u_src_file.to_be_bytes());

    assert!(is_java_class(&cls_bytes));
    let parsed = parse_class_rich(&cls_bytes).expect("must parse synthetic JDK 11 .class");
    assert_eq!(parsed.major_version, 55);
    assert_eq!(parsed.this_class, "CrackMe");
    assert_eq!(parsed.super_class.as_deref(), Some("java/lang/Object"));
    assert_eq!(parsed.source_file.as_deref(), Some("CrackMe.java"));
    assert!(parsed.cp_strings.iter().any(|s| s == "flag{jvm}"));
    assert_eq!(parsed.methods.len(), 1);
    assert_eq!(parsed.methods[0].name, "checkFlag");
    assert_eq!(parsed.methods[0].descriptor, "(Ljava/lang/String;)Z");

    let dis = disasm_jvm_method(&parsed, &parsed.methods[0], 80);
    assert_eq!(dis.arch, "jvm");
    assert_eq!(dis.lines.len(), 4, "expected 4 JVM instructions: {:?}", dis.lines);
    assert!(dis.lines[1].contains("ldc") && dis.lines[1].contains("\"flag{jvm}\""));
    assert!(
        dis.lines[2].contains("invokevirtual")
            && dis.lines[2].contains("java/lang/String.equals:(Ljava/lang/Object;)Z")
    );
    assert!(dis.lines[3].contains("ireturn"));
    assert_eq!(dis.cfg.refs_strings, vec!["flag{jvm}".to_string()]);
    assert_eq!(
        dis.cfg.callees,
        vec!["java/lang/String.equals:(Ljava/lang/Object;)Z".to_string()]
    );
}

#[test]
fn test_dalvik_disasm_annotations() {
    // 0x0000: const-string v0, string@0     (0x001a, 0x0000)
    // 0x0002: xor-int/lit8 v1, v1, #+0x55   (0x01df, 0x5501)
    // 0x0004: invoke-virtual {v0, v1}, m@0  (0x206e, 0x0000, 0x0010)
    // 0x0007: if-eqz v0, +0x0002 (->0x0009) (0x0038, 0x0002)
    // 0x0009: const/4 v0, #1                (0x1012)
    // 0x000a: return v0                     (0x000f)
    let insns: Vec<u16> = vec![
        0x001a, 0x0000, // const-string v0, string@0
        0x01df, 0x5501, // xor-int/lit8 v1, v1, 0x55
        0x206e, 0x0000, 0x0010, // invoke-virtual {v0, v1}, method@0
        0x0038, 0x0002, // if-eqz v0, +2
        0x1012, // const/4 v0, #1
        0x000f, // return v0
    ];
    let strings = vec!["dex_secret".to_string()];
    let types = vec!["Lcom/example/Auth;".to_string()];
    let fields = vec!["Lcom/example/Auth;->key:I".to_string()];
    let methods = vec!["Lcom/example/Auth;->verify:(Ljava/lang/String;I)Z".to_string()];

    let dis = disasm_dalvik_code(&insns, &strings, &types, &fields, &methods, 80);
    assert_eq!(dis.arch, "dalvik");
    assert_eq!(dis.lines.len(), 6, "expected 6 Dalvik insns: {:?}", dis.lines);
    assert!(dis.lines[0].contains("const-string") && dis.lines[0].contains("\"dex_secret\""));
    assert!(dis.lines[1].contains("xor-int/lit8") && dis.lines[1].contains("0x55"));
    assert!(
        dis.lines[2].contains("invoke-virtual")
            && dis.lines[2].contains("Lcom/example/Auth;->verify:(Ljava/lang/String;I)Z")
    );
    assert!(dis.lines[3].contains("if-eqz"));
    assert!(dis.lines[4].contains("const/4"));
    assert!(dis.lines[5].contains("return"));
    assert_eq!(dis.cfg.refs_strings, vec!["dex_secret".to_string()]);
    assert_eq!(dis.cfg.callees, vec!["Lcom/example/Auth;->verify:(Ljava/lang/String;I)Z".to_string()]);
    assert!(dis.cfg.blocks >= 2);
}

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn test_real_cpython_311_and_313_loop_and_opcodes() {
    let pyc_311 = decode_hex(
        "a70d0d0a000000000000000000000000e30000000000000000000000000100000000000000f30c0000009700\
         640084005a00640153002902630100000000000000000000000500000003000000f346000000970064017d01\
         7c0044005d177d027c017401000000000000000000007c02a6010000ab0100000000000000007a0c00006402\
         7a0000007d018c187c0164036b0200000000530029044ee900000000e901000000e92a0000002901da036f72\
         642903da0173da03616363da0263687303000000202020fa086368616c6c2e7079da05636865636b720b0000\
         000100000073360000008000d805068013d80b0cf00001021cf00001021c8052d8090c8d73903289778c7789\
         1d9821d1081b80238023d8080b88728a09d00111f3000000004e2901720b000000a900720c000000720a0000\
         00fa083c6d6f64756c653e720e00000001000000731e000000f003010101f002040112f000040112f0000401\
         12f000040112f000040112720c000000",
    );
    let r11 = parse_pyc_rich(&pyc_311).expect("real 3.11 pyc");
    assert_eq!(r11.python_minor, Some(11));
    assert!(r11.warnings.is_empty(), "3.11 warnings: {:?}", r11.warnings);
    let fn11 = &r11.root.as_ref().unwrap().children[0];
    assert_eq!(fn11.name, "check");
    let d11 = disasm_python_code(fn11, r11.python_minor, 80);
    assert!(d11.cfg.has_loop, "3.11 loop must set has_loop: {:?}", d11.lines);
    assert!(d11.cfg.callees.contains(&"ord".to_string()));
    assert!(d11.lines.iter().any(|l| l.contains("BINARY_OP") && l.contains("^")));
    assert!(d11.lines.iter().any(|l| l.contains("COMPARE_OP") && l.contains("==")));
    assert!(d11.lines.iter().all(|l| !l.contains("CACHE") && !l.contains("<UNKNOWN>")));

    let pyc_313 = decode_hex(
        "f30d0d0a000000000000000000000000e30000000000000000000000000100000000000000f30a0000009500\
         53001a00720067012902630100000000000000000000000500000003000000f344000000950053016e015500\
         1300481400006e0255015b010000000000000000550235010000000000002d0c000053022d0000006e014d16\
         00000b002000550153033a480000240029044ee900000000e901000000e92a0000002901da036f72642903da\
         0173da03616363da0263687303000000202020da086368616c6c2e7079da05636865636b720b000000010000\
         00732d0000008000d805068013db0b0c8052d8090c8c7390328b77891d9821d1081b8223f103000c0de0080b\
         88728909d00111f3000000004e2901720b000000a900720c000000720a000000da083c6d6f64756c653e720e\
         00000001000000730a000000f003010101f302040112720c000000",
    );
    let r13 = parse_pyc_rich(&pyc_313).expect("real 3.13 pyc");
    assert_eq!(r13.python_minor, Some(13));
    assert!(r13.warnings.is_empty(), "3.13 warnings: {:?}", r13.warnings);
    let fn13 = &r13.root.as_ref().unwrap().children[0];
    assert_eq!(fn13.name, "check");
    let d13 = disasm_python_code(fn13, r13.python_minor, 80);
    assert!(d13.cfg.has_loop, "3.13 JUMP_BACKWARD must set has_loop: {:?}", d13.lines);
    assert!(d13.cfg.callees.contains(&"ord".to_string()));
    assert!(d13.lines.iter().any(|l| l.contains("BINARY_OP") && l.contains("^")));
    assert!(d13.lines.iter().any(|l| l.contains("COMPARE_OP") && l.contains("==")));
    assert!(d13.lines.iter().all(|l| !l.contains("CACHE") && !l.contains("<UNKNOWN>")));
}

#[test]
fn test_pyinstaller_v20_encrypted_pyz_and_size_cap() {
    // PyInstaller v20 (24-byte cookie) with encrypted PYZ + pyimod00_crypto_key + oversized entry cap test
    let mut blob = vec![0u8; 64]; // stub
    let pkg_start = 64u64;
    let mod_bytes = build_py311_code_marshal("<m>", "<m>", "app.py", &[83, 0], &["v20_ok"], &[], &[]);
    let comp = compress_to_vec_zlib(&mod_bytes, 6);

    // Fake encrypted PYZ: PYZ\x00 + magic + toc_pos(16) + 4 zeros + unreadable ciphertext TOC
    let mut enc_pyz = Vec::new();
    enc_pyz.extend_from_slice(b"PYZ\x00");
    enc_pyz.extend_from_slice(&3425u16.to_le_bytes()); // Python 3.9
    enc_pyz.extend_from_slice(b"\r\n");
    enc_pyz.extend_from_slice(&16u32.to_be_bytes());
    enc_pyz.extend_from_slice(&0u32.to_be_bytes());
    enc_pyz.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]);

    let (enc_flag, mods) = list_pyz_modules(&enc_pyz).expect("should report encrypted PYZ");
    assert!(enc_flag);
    assert!(mods.is_empty());

    let dpos_app = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&comp);
    let dpos_key = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(b"aeskey");
    let dpos_pyz = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&enc_pyz);

    let toc_pos = (blob.len() as u64 - pkg_start) as u32;
    let push_toc = |out: &mut Vec<u8>, dpos: u32, dlen: u32, ulen: u32, cflag: u8, tc: u8, name: &str| {
        let raw_len = 18 + name.len() + 1;
        let sl = ((raw_len + 15) / 16) * 16;
        let mut e = Vec::new();
        e.extend_from_slice(&(sl as u32).to_be_bytes());
        e.extend_from_slice(&dpos.to_be_bytes());
        e.extend_from_slice(&dlen.to_be_bytes());
        e.extend_from_slice(&ulen.to_be_bytes());
        e.push(cflag);
        e.push(tc);
        e.extend_from_slice(name.as_bytes());
        e.resize(sl, 0);
        out.extend_from_slice(&e);
    };
    push_toc(&mut blob, dpos_app, comp.len() as u32, mod_bytes.len() as u32, 1, b's', "app");
    push_toc(&mut blob, dpos_key, 6, 6, 0, b'm', "pyimod00_crypto_key");
    push_toc(&mut blob, dpos_pyz, enc_pyz.len() as u32, enc_pyz.len() as u32, 0, b'z', "PYZ-00.pyz");
    let toc_end = (blob.len() as u64 - pkg_start) as u32;
    let toc_len = toc_end - toc_pos;

    // v20 24-byte cookie
    let pkg_len = toc_end + 24;
    blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    blob.extend_from_slice(&pkg_len.to_be_bytes());
    blob.extend_from_slice(&toc_pos.to_be_bytes());
    blob.extend_from_slice(&toc_len.to_be_bytes());
    blob.extend_from_slice(&309u32.to_be_bytes()); // Python 3.9

    let file_len = blob.len() as u64;
    let mut cur = Cursor::new(blob);
    let info = detect_and_parse_pyinstaller(&mut cur, file_len).expect("v20 cookie");
    assert_eq!(info.cookie_version, 20);
    assert_eq!(info.python_version, 309);
    assert!(info.encrypted_pyz);
    assert_eq!(info.crypto_key_entry.as_deref(), Some("pyimod00_crypto_key"));

    // Bounded extraction failure when max_bytes < entry uncompressed_size
    assert!(extract_pyi_entry(&mut cur, &info, "app", 8).is_err());
    let app_pyc = extract_pyi_entry(&mut cur, &info, "app", MAX_MEMBER_DECOMPRESS_BYTES).unwrap();
    let parsed = parse_pyc_rich(&app_pyc).unwrap();
    assert_eq!(parsed.python_minor, Some(9));
    assert_eq!(parsed.magic, 3425);
}

#[test]
fn test_jvm_switch_wide_and_dalvik_payloads_and_clamp() {
    let empty_cls = edgetools_revkit2_rs::formats::classfile::ClassRichInfo {
        major_version: 55,
        minor_version: 0,
        jdk_label: "Java 11".to_string(),
        this_class: "SwitchTest".to_string(),
        super_class: None,
        interfaces: Vec::new(),
        source_file: None,
        fields: Vec::new(),
        methods: Vec::new(),
        cp_strings: Vec::new(),
        cp_resolved: vec![String::new()],
        warnings: Vec::new(),
    };
    // 0x00: iload_0 (0x1a)
    // 0x01: tableswitch (0xaa), pad=2 -> base=0x04, def=23 (0x18), low=1, high=2, off1=23, off2=23
    // 0x18: iconst_0 (0x03)
    // 0x19: goto 0x00 (0xa7, -25 = 0xffe7)
    // 0x1c: ireturn (0xac)
    let mut jvm_code = vec![0x1a, 0xaa, 0x00, 0x00];
    jvm_code.extend_from_slice(&23i32.to_be_bytes());
    jvm_code.extend_from_slice(&1i32.to_be_bytes());
    jvm_code.extend_from_slice(&2i32.to_be_bytes());
    jvm_code.extend_from_slice(&23i32.to_be_bytes());
    jvm_code.extend_from_slice(&23i32.to_be_bytes());
    jvm_code.extend_from_slice(&[0x03, 0xa7, 0xff, 0xe7, 0xac]);
    let method = edgetools_revkit2_rs::formats::classfile::JavaMethodInfo {
        name: "sw".to_string(),
        descriptor: "(I)I".to_string(),
        access_flags: 0x0009,
        code: Some(jvm_code),
    };
    let dis = disasm_jvm_method(&empty_cls, &method, 80);
    assert_eq!(dis.lines.len(), 5, "tableswitch must not desync: {:?}", dis.lines);
    assert!(dis.lines[1].contains("tableswitch"));
    assert!(dis.lines[3].contains("goto 0x0000"));
    assert!(dis.lines[4].contains("ireturn"));
    assert!(dis.cfg.has_loop);

    // Dalvik packed-switch-payload (0x0100, size=2 -> 4 + 2*2 = 8 units) followed by return-void (0x000e)
    let dalvik_insns: Vec<u16> = vec![
        0x0100, 0x0002, 0x0001, 0x0000, 0x0005, 0x0000, 0x0006, 0x0000, 0x000e,
    ];
    let d_dis = disasm_dalvik_code(&dalvik_insns, &[], &[], &[], &[], 80);
    assert_eq!(d_dis.lines.len(), 2, "payload must step cleanly: {:?}", d_dis.lines);
    assert!(d_dis.lines[0].contains("packed-switch-payload"));
    assert!(d_dis.lines[1].contains("return-void"));

    // Clamp > 300 insns
    let nops = vec![0x0000u16; 350];
    let clamped = disasm_dalvik_code(&nops, &[], &[], &[], &[], 999);
    assert_eq!(clamped.lines.len(), 300);
    assert!(clamped.truncated);
}

#[test]
fn test_python_312_compare_op_and_minor_cleanups() {
    // Python 3.12 COMPARE_OP (107) has 1 CACHE entry and encodes op as (arg >> 5) with bool flag (arg & 16):
    //   64 -> ==
    //   80 -> bool(==)
    //   96 -> !=
    let bc_312: Vec<u8> = vec![
        107, 64, 0, 0, // COMPARE_OP 64 (==) + 1 CACHE
        107, 80, 0, 0, // COMPARE_OP 80 (bool(==)) + 1 CACHE
        107, 96, 0, 0, // COMPARE_OP 96 (!=) + 1 CACHE
        83, 0, // RETURN_VALUE
    ];
    let marshal_312 = build_py311_code_marshal(
        "cmp312",
        "cmp312",
        "cmp312.py",
        &bc_312,
        &[],
        &[],
        &[],
    );
    let pyc_312 = wrap_pyc(default_magic_for_minor(12), &marshal_312);
    let rich_312 = parse_pyc_rich(&pyc_312).expect("Python 3.12 .pyc");
    assert_eq!(rich_312.python_minor, Some(12));
    let root_312 = rich_312.root.as_ref().unwrap();
    let dis_312 = disasm_python_code(root_312, rich_312.python_minor, 80);
    assert_eq!(dis_312.lines.len(), 4, "3.12 CACHE desync: {:?}", dis_312.lines);
    assert!(dis_312.lines[0].ends_with("; =="), "expected ==: {}", dis_312.lines[0]);
    assert!(
        dis_312.lines[1].ends_with("; bool(==)"),
        "expected bool(==): {}",
        dis_312.lines[1]
    );
    assert!(dis_312.lines[2].ends_with("; !="), "expected !=: {}", dis_312.lines[2]);
    assert!(dis_312.lines[3].contains("RETURN_VALUE"));

    // Python 3.13 WITH_EXCEPT_START (opcode 44) must NOT take an operand (HAVE_ARGUMENT = 45)
    let bc_313: Vec<u8> = vec![44, 0, 36, 0]; // WITH_EXCEPT_START, RETURN_VALUE
    let marshal_313 = build_py311_code_marshal(
        "with313",
        "with313",
        "with313.py",
        &bc_313,
        &[],
        &[],
        &[],
    );
    let pyc_313 = wrap_pyc(default_magic_for_minor(13), &marshal_313);
    let rich_313 = parse_pyc_rich(&pyc_313).expect("Python 3.13 .pyc");
    let dis_313 = disasm_python_code(rich_313.root.as_ref().unwrap(), Some(13), 80);
    assert_eq!(dis_313.lines.len(), 2);
    assert!(
        dis_313.lines[0].ends_with("WITH_EXCEPT_START"),
        "WITH_EXCEPT_START must not print spurious arg: {}",
        dis_313.lines[0]
    );

    // Dalvik const-wide/high16 (0x19) must emit 12 trailing hex zeros vs 4 for const/high16 (0x15)
    let dalvik_high16: Vec<u16> = vec![0x0015, 0x1234, 0x0119, 0xabcd, 0x000e];
    let dis_d = disasm_dalvik_code(&dalvik_high16, &[], &[], &[], &[], 80);
    assert_eq!(dis_d.lines.len(), 3);
    assert!(
        dis_d.lines[0].contains("#0x12340000"),
        "expected 4 trailing zeros on const/high16: {}",
        dis_d.lines[0]
    );
    assert!(
        dis_d.lines[1].contains("#0xabcd000000000000"),
        "expected 12 trailing zeros on const-wide/high16: {}",
        dis_d.lines[1]
    );
}

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use edgetools_revkit2_rs::engine::dispatch;
use edgetools_revkit2_rs::engine::request::{
    parse_action_request_json, ActionKind, ActionRequest, QueryKind, MAX_STDOUT_BYTES,
};
use edgetools_revkit2_rs::json::{parse_json, JsonValue};
use miniz_oxide::deflate::{compress_to_vec, compress_to_vec_zlib};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "revkit_task6_{}_{}_{}",
            std::process::id(),
            nanos,
            label
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn push_u16_le(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn json_contains_key(val: &JsonValue, target_key: &str) -> bool {
    match val {
        JsonValue::Object(entries) => entries
            .iter()
            .any(|(k, v)| k == target_key || json_contains_key(v, target_key)),
        JsonValue::Array(items) => items.iter().any(|it| json_contains_key(it, target_key)),
        _ => false,
    }
}

/// Builds a realistic MinGW-style PE32+ binary with:
/// - `.text` (`entry` + COFF `main` at VA `0x140001020` calling `puts` with `.rdata` `"Enter key: %s"`)
/// - `.rdata` (user message + user source path + compiler MSYS path)
/// - `.idata` (`msvcrt.dll!puts` and `KERNEL32.dll!VirtualProtect` so CRT denoise triggers)
/// - `/4` -> `.debug_info`
/// - COFF Symbol Table (`main`, `__mingw_CRTStartup`) + String Table (no false overlay)
fn build_synthetic_mingw_pe64() -> Vec<u8> {
    let mut pe = vec![0u8; 0xc00];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let nt = 0x80usize;
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes()); // 4 sections
    pe[coff + 8..coff + 12].copy_from_slice(&0xc00u32.to_le_bytes()); // PointerToSymbolTable
    pe[coff + 12..coff + 16].copy_from_slice(&2u32.to_le_bytes()); // NumberOfSymbols
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI console
    pe[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    // DataDirectory[1] Import Table -> RVA 0x3020, size 60
    let dd = opt + 112;
    pe[dd + 8..dd + 12].copy_from_slice(&0x3020u32.to_le_bytes());
    pe[dd + 12..dd + 16].copy_from_slice(&60u32.to_le_bytes());

    let sec0 = opt + 240;
    let write_sec = |buf: &mut [u8], idx: usize, name: &[u8; 8], vsize: u32, rva: u32, rsize: u32, roff: u32, chars: u32| {
        let s = sec0 + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&roff.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(&mut pe, 0, b".text\0\0\0", 0x100, 0x1000, 0x200, 0x400, 0x6000_0020);
    write_sec(&mut pe, 1, b".rdata\0\0", 0x100, 0x2000, 0x200, 0x600, 0x4000_0040);
    write_sec(&mut pe, 2, b".idata\0\0", 0x100, 0x3000, 0x200, 0x800, 0xc000_0040);
    write_sec(&mut pe, 3, b"/4\0\0\0\0\0\0", 0x40, 0x4000, 0x200, 0xa00, 0x4200_0040);

    // .text at 0x400 (VA 0x140001000): CRT _start calls main (0x140001020)
    let crt_stub: [u8; 14] = [
        0x48, 0x83, 0xec, 0x28, // 0x1000: sub rsp, 0x28
        0xe8, 0x17, 0x00, 0x00, 0x00, // 0x1004: call 0x1020
        0x48, 0x83, 0xc4, 0x28, // 0x1009: add rsp, 0x28
        0xc3, // 0x100d: ret
    ];
    pe[0x400..0x400 + crt_stub.len()].copy_from_slice(&crt_stub);

    // main at 0x420 (VA 0x140001020):
    let main_code: [u8; 29] = [
        0x55,
        0x48, 0x89, 0xe5,
        0x48, 0x83, 0xec, 0x20,
        0x48, 0x8d, 0x0d, 0xd1, 0x0f, 0x00, 0x00,
        0xff, 0x15, 0xcb, 0x1f, 0x00, 0x00,
        0x31, 0xc0,
        0x48, 0x83, 0xc4, 0x20,
        0x5d,
        0xc3,
    ];
    pe[0x420..0x420 + main_code.len()].copy_from_slice(&main_code);

    // .rdata at 0x600 (VA 0x140002000)
    pe[0x600..0x60e].copy_from_slice(b"Enter key: %s\0");
    let user_src = b"C:\\Users\\alice\\ctf\\easy_check.cpp\0";
    pe[0x620..0x620 + user_src.len()].copy_from_slice(user_src);
    let comp_src = b"C:/msys64/mingw64/include/c++/13.2.0/iostream\0";
    pe[0x660..0x660 + comp_src.len()].copy_from_slice(comp_src);

    // .idata at 0x800 (RVA 0x3000)
    pe[0x800..0x808].copy_from_slice(&0x30b0u64.to_le_bytes()); // IAT msvcrt!puts (VA 0x140003000)
    pe[0x810..0x818].copy_from_slice(&0x30c0u64.to_le_bytes()); // IAT KERNEL32!VirtualProtect (VA 0x140003010)
    // Import Desc 0 at 0x820 (RVA 0x3020)
    pe[0x820..0x824].copy_from_slice(&0x3060u32.to_le_bytes());
    pe[0x82c..0x830].copy_from_slice(&0x3090u32.to_le_bytes());
    pe[0x830..0x834].copy_from_slice(&0x3000u32.to_le_bytes());
    // Import Desc 1 at 0x834 (RVA 0x3034)
    pe[0x834..0x838].copy_from_slice(&0x3070u32.to_le_bytes());
    pe[0x840..0x844].copy_from_slice(&0x309cu32.to_le_bytes());
    pe[0x844..0x848].copy_from_slice(&0x3010u32.to_le_bytes());
    // ILTs
    pe[0x860..0x868].copy_from_slice(&0x30b0u64.to_le_bytes());
    pe[0x870..0x878].copy_from_slice(&0x30c0u64.to_le_bytes());
    // DLL names & hint/names
    pe[0x890..0x89b].copy_from_slice(b"msvcrt.dll\0");
    pe[0x89c..0x8a9].copy_from_slice(b"KERNEL32.dll\0");
    pe[0x8b2..0x8b7].copy_from_slice(b"puts\0");
    pe[0x8c2..0x8d1].copy_from_slice(b"VirtualProtect\0");

    // .debug_info at 0xa00
    pe[0xa00..0xa08].copy_from_slice(b"DWARFv04");

    // COFF Symbol Table at 0xc00
    pe.extend_from_slice(b"main\0\0\0\0");
    push_u32_le(&mut pe, 0x20);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2);
    pe.push(0);

    push_u32_le(&mut pe, 0);
    push_u32_le(&mut pe, 16); // strtab offset 16 -> "__mingw_CRTStartup"
    push_u32_le(&mut pe, 0x00);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2);
    pe.push(0);

    // COFF String Table
    let strtab_len = 4u32 + 12u32 + 19u32;
    push_u32_le(&mut pe, strtab_len);
    pe.extend_from_slice(b".debug_info\0");
    pe.extend_from_slice(b"__mingw_CRTStartup\0");
    pe
}

fn marshal_short_ascii(buf: &mut Vec<u8>, s: &str) {
    buf.push(b'z');
    buf.push(s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
}

fn marshal_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.push(b's');
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn build_py311_pyc() -> Vec<u8> {
    // 0x00: LOAD_GLOBAL 0 (print) + 5 CACHE entries (10 bytes)
    // 0x0c: LOAD_CONST 1 ("flag{py_triage}")
    // 0x0e: CALL 1 + 4 CACHE entries (8 bytes)
    // 0x18: RETURN_VALUE 0
    let mut bc = Vec::new();
    bc.extend_from_slice(&[116, 0]);
    bc.extend_from_slice(&[0u8; 10]);
    bc.extend_from_slice(&[100, 1]);
    bc.extend_from_slice(&[171, 1]);
    bc.extend_from_slice(&[0u8; 8]);
    bc.extend_from_slice(&[83, 0]);

    let mut m = Vec::new();
    m.push(b'c');
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&4u32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    marshal_bytes(&mut m, &bc);
    m.push(b')');
    m.push(2);
    m.push(b'N');
    marshal_short_ascii(&mut m, "flag{py_triage}");
    m.push(b')');
    m.push(1);
    marshal_short_ascii(&mut m, "print");
    m.push(b')');
    m.push(0);
    marshal_bytes(&mut m, &[]);
    marshal_short_ascii(&mut m, "chall.py");
    marshal_short_ascii(&mut m, "<module>");
    marshal_short_ascii(&mut m, "<module>");
    m.extend_from_slice(&1u32.to_le_bytes());
    marshal_bytes(&mut m, &[]);
    marshal_bytes(&mut m, &[]);

    let mut out = Vec::new();
    out.extend_from_slice(&3495u16.to_le_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&m);
    out
}

fn build_java_class(class_name: &str, method_name: &str, flag_str: &str) -> Vec<u8> {
    let mut cp: Vec<Vec<u8>> = Vec::new();
    let add_utf8 = |cp: &mut Vec<Vec<u8>>, s: &str| -> u16 {
        let mut e = vec![1u8];
        e.extend_from_slice(&(s.len() as u16).to_be_bytes());
        e.extend_from_slice(s.as_bytes());
        cp.push(e);
        cp.len() as u16
    };
    let add_cls = |cp: &mut Vec<Vec<u8>>, u: u16| -> u16 {
        let mut e = vec![7u8];
        e.extend_from_slice(&u.to_be_bytes());
        cp.push(e);
        cp.len() as u16
    };
    let add_str = |cp: &mut Vec<Vec<u8>>, u: u16| -> u16 {
        let mut e = vec![8u8];
        e.extend_from_slice(&u.to_be_bytes());
        cp.push(e);
        cp.len() as u16
    };
    let add_nat = |cp: &mut Vec<Vec<u8>>, n: u16, d: u16| -> u16 {
        let mut e = vec![12u8];
        e.extend_from_slice(&n.to_be_bytes());
        e.extend_from_slice(&d.to_be_bytes());
        cp.push(e);
        cp.len() as u16
    };
    let add_mref = |cp: &mut Vec<Vec<u8>>, c: u16, nat: u16| -> u16 {
        let mut e = vec![10u8];
        e.extend_from_slice(&c.to_be_bytes());
        e.extend_from_slice(&nat.to_be_bytes());
        cp.push(e);
        cp.len() as u16
    };

    let u_this = add_utf8(&mut cp, class_name); // 1
    let c_this = add_cls(&mut cp, u_this); // 2
    let u_sup = add_utf8(&mut cp, "java/lang/Object"); // 3
    let c_sup = add_cls(&mut cp, u_sup); // 4
    let u_str_cls = add_utf8(&mut cp, "java/lang/String"); // 5
    let c_str_cls = add_cls(&mut cp, u_str_cls); // 6
    let u_eq = add_utf8(&mut cp, "equals"); // 7
    let u_eq_d = add_utf8(&mut cp, "(Ljava/lang/Object;)Z"); // 8
    let nat_eq = add_nat(&mut cp, u_eq, u_eq_d); // 9
    let m_eq = add_mref(&mut cp, c_str_cls, nat_eq); // 10
    let u_flag = add_utf8(&mut cp, flag_str); // 11
    let s_flag = add_str(&mut cp, u_flag); // 12
    let u_main = add_utf8(&mut cp, method_name); // 13
    let u_main_d = add_utf8(&mut cp, "([Ljava/lang/String;)V"); // 14
    let u_code = add_utf8(&mut cp, "Code"); // 15

    let mut cls = Vec::new();
    cls.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&55u16.to_be_bytes());
    cls.extend_from_slice(&((cp.len() + 1) as u16).to_be_bytes());
    for e in &cp {
        cls.extend_from_slice(e);
    }
    cls.extend_from_slice(&0x0021u16.to_be_bytes());
    cls.extend_from_slice(&c_this.to_be_bytes());
    cls.extend_from_slice(&c_sup.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes()); // interfaces
    cls.extend_from_slice(&0u16.to_be_bytes()); // fields
    cls.extend_from_slice(&1u16.to_be_bytes()); // 1 method
    cls.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
    cls.extend_from_slice(&u_main.to_be_bytes());
    cls.extend_from_slice(&u_main_d.to_be_bytes());
    cls.extend_from_slice(&1u16.to_be_bytes()); // Code attr

    let jvm_code: Vec<u8> = vec![
        0x2a, // aload_0
        0x12,
        s_flag as u8, // ldc flag
        0xb6,
        (m_eq >> 8) as u8,
        (m_eq & 0xff) as u8, // invokevirtual String.equals
        0x57, // pop
        0xb1, // return
    ];
    let code_attr_len = 2 + 2 + 4 + jvm_code.len() + 2 + 2;
    cls.extend_from_slice(&u_code.to_be_bytes());
    cls.extend_from_slice(&(code_attr_len as u32).to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes());
    cls.extend_from_slice(&1u16.to_be_bytes());
    cls.extend_from_slice(&(jvm_code.len() as u32).to_be_bytes());
    cls.extend_from_slice(&jvm_code);
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes()); // class attrs
    cls
}

fn build_java_main_class(class_name: &str, flag_str: &str) -> Vec<u8> {
    build_java_class(class_name, "main", flag_str)
}

fn build_zip(entries: &[(&str, u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, method, raw) in entries {
        let comp = if method == 8 {
            compress_to_vec(raw, 6)
        } else {
            raw.to_vec()
        };
        let local_off = out.len() as u32;
        let nb = name.as_bytes();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&comp);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn encode_axml_utf8_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(0x80 | ((len >> 8) as u8 & 0x7f));
        out.push((len & 0xff) as u8);
    }
}

fn build_axml_manifest() -> Vec<u8> {
    let strs = [
        "manifest",
        "package",
        "com.ctf.ez",
        "versionName",
        "1.0",
        "application",
        "debuggable",
        "activity",
        "name",
        ".MainActivity",
        "intent-filter",
        "action",
        "android.intent.action.MAIN",
        "category",
        "android.intent.category.LAUNCHER",
        "uses-permission",
        "android.permission.INTERNET",
    ];
    let mut offsets = Vec::new();
    let mut sdata = Vec::new();
    for s in strs {
        offsets.push(sdata.len() as u32);
        encode_axml_utf8_len(&mut sdata, s.len());
        encode_axml_utf8_len(&mut sdata, s.len());
        sdata.extend_from_slice(s.as_bytes());
        sdata.push(0);
    }
    while sdata.len() % 4 != 0 {
        sdata.push(0);
    }
    let sstart = 28 + strs.len() * 4;
    let pool_sz = sstart + sdata.len();
    let mut body = Vec::new();
    body.extend_from_slice(&0x0001u16.to_le_bytes());
    body.extend_from_slice(&28u16.to_le_bytes());
    body.extend_from_slice(&(pool_sz as u32).to_le_bytes());
    body.extend_from_slice(&(strs.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0x0100u32.to_le_bytes());
    body.extend_from_slice(&(sstart as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        body.extend_from_slice(&o.to_le_bytes());
    }
    body.extend_from_slice(&sdata);

    let push_start = |out: &mut Vec<u8>, name_idx: u32, attrs: &[(u32, u32, u8, u32)]| {
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        p.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        p.extend_from_slice(&name_idx.to_le_bytes());
        p.extend_from_slice(&20u16.to_le_bytes());
        p.extend_from_slice(&20u16.to_le_bytes());
        p.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        for &(an, rv, dt, d) in attrs {
            p.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            p.extend_from_slice(&an.to_le_bytes());
            p.extend_from_slice(&rv.to_le_bytes());
            p.extend_from_slice(&8u16.to_le_bytes());
            p.push(0);
            p.push(dt);
            p.extend_from_slice(&d.to_le_bytes());
        }
        out.extend_from_slice(&0x0102u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&((8 + p.len()) as u32).to_le_bytes());
        out.extend_from_slice(&p);
    };
    let push_end = |out: &mut Vec<u8>, name_idx: u32| {
        out.extend_from_slice(&0x0103u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&name_idx.to_le_bytes());
    };

    push_start(&mut body, 0, &[(1, 2, 0x03, 2), (3, 4, 0x03, 4)]); // manifest
    push_start(&mut body, 15, &[(8, 16, 0x03, 16)]); // uses-permission
    push_end(&mut body, 15);
    push_start(&mut body, 5, &[(6, 0xFFFF_FFFF, 0x12, 1)]); // application debuggable=true
    push_start(&mut body, 7, &[(8, 9, 0x03, 9)]); // activity .MainActivity
    push_start(&mut body, 10, &[]); // intent-filter
    push_start(&mut body, 11, &[(8, 12, 0x03, 12)]); // action MAIN
    push_end(&mut body, 11);
    push_start(&mut body, 13, &[(8, 14, 0x03, 14)]); // category LAUNCHER
    push_end(&mut body, 13);
    push_end(&mut body, 10);
    push_end(&mut body, 7);
    push_end(&mut body, 5);
    push_end(&mut body, 0);

    let mut doc = Vec::new();
    doc.extend_from_slice(&0x0003u16.to_le_bytes());
    doc.extend_from_slice(&8u16.to_le_bytes());
    doc.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    doc.extend_from_slice(&body);
    doc
}

fn write_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn build_synthetic_dex() -> Vec<u8> {
    let strings = [
        "Landroidx/core/Helper;",
        "Lcom/ctf/ez/MainActivity;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "V",
        "Z",
        "checkNative",
        "dex_secret_flag",
        "fwHelper",
        "verifyFlag",
    ];
    let idx_of = |s: &str| strings.iter().position(|&x| x == s).unwrap() as u32;
    let types = [
        idx_of("V"),
        idx_of("Z"),
        idx_of("Ljava/lang/Object;"),
        idx_of("Ljava/lang/String;"),
        idx_of("Landroidx/core/Helper;"),
        idx_of("Lcom/ctf/ez/MainActivity;"),
    ];
    let header_size = 112usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + types.len() * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 3 * 8;
    let data_off = class_defs_off + 2 * 32;
    let mut buf = vec![0u8; data_off];

    let mut string_offs = Vec::new();
    for s in strings {
        string_offs.push(buf.len() as u32);
        write_uleb128(&mut buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    while buf.len() % 4 != 0 {
        buf.push(0);
    }

    let secret_idx = idx_of("dex_secret_flag") as u16;
    let code_item_off = buf.len() as u32;
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&4u32.to_le_bytes());
    for u in [0x001au16, secret_idx, 0x1012, 0x000f] {
        buf.extend_from_slice(&u.to_le_bytes());
    }

    let foo_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0);

    let main_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0x0101); // ACC_PUBLIC | ACC_NATIVE
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 2);
    write_uleb128(&mut buf, 0x0001);
    write_uleb128(&mut buf, code_item_off);

    let file_size = buf.len() as u32;
    buf[0..8].copy_from_slice(b"dex\n035\0");
    buf[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
    buf[0x24..0x28].copy_from_slice(&(header_size as u32).to_le_bytes());
    buf[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[0x38..0x3c].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[0x3c..0x40].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
    buf[0x40..0x44].copy_from_slice(&(types.len() as u32).to_le_bytes());
    buf[0x44..0x48].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
    buf[0x48..0x4c].copy_from_slice(&1u32.to_le_bytes());
    buf[0x4c..0x50].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
    buf[0x58..0x5c].copy_from_slice(&3u32.to_le_bytes());
    buf[0x5c..0x60].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
    buf[0x60..0x64].copy_from_slice(&2u32.to_le_bytes());
    buf[0x64..0x68].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
    buf[0x68..0x6c].copy_from_slice(&(file_size - data_off as u32).to_le_bytes());
    buf[0x6c..0x70].copy_from_slice(&(data_off as u32).to_le_bytes());

    for (i, off) in string_offs.iter().enumerate() {
        let p = string_ids_off + i * 4;
        buf[p..p + 4].copy_from_slice(&off.to_le_bytes());
    }
    for (i, s_idx) in types.iter().enumerate() {
        let p = type_ids_off + i * 4;
        buf[p..p + 4].copy_from_slice(&s_idx.to_le_bytes());
    }
    buf[proto_ids_off..proto_ids_off + 4].copy_from_slice(&idx_of("V").to_le_bytes());
    let methods = [
        (4u16, 0u16, idx_of("fwHelper")),
        (5u16, 0u16, idx_of("checkNative")),
        (5u16, 0u16, idx_of("verifyFlag")),
    ];
    for (i, &(c, pr, n)) in methods.iter().enumerate() {
        let p = method_ids_off + i * 8;
        buf[p..p + 2].copy_from_slice(&c.to_le_bytes());
        buf[p + 2..p + 4].copy_from_slice(&pr.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&n.to_le_bytes());
    }
    for (i, &(c, sup, coff)) in [(4u32, 2u32, foo_data_off), (5u32, 2u32, main_data_off)]
        .iter()
        .enumerate()
    {
        let p = class_defs_off + i * 32;
        buf[p..p + 4].copy_from_slice(&c.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[p + 8..p + 12].copy_from_slice(&sup.to_le_bytes());
        buf[p + 16..p + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf[p + 24..p + 28].copy_from_slice(&coff.to_le_bytes());
    }
    buf
}

#[test]
fn test_triage_one_shot_inline_disasm_and_no_prose_advice() {
    let dir = TempDirGuard::new("triage_pe");
    let pe_path = dir.0.join("easy_check.exe");
    let out_dir = dir.0.join("outputs");
    fs::write(&pe_path, build_synthetic_mingw_pe64()).expect("write PE fixture");

    let req = ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        output_dir: Some(out_dir.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let res1 = dispatch(&req).expect("triage PE64");
    let res2 = dispatch(&req).expect("triage PE64 repeat");
    let compact1 = res1.to_compact_string();
    let compact2 = res2.to_compact_string();

    assert_eq!(compact1, compact2, "stdout triage must be byte-for-byte deterministic");
    assert_eq!(res1.get("schemaVersion").and_then(|v| v.as_str()), Some("3.0.0"));
    assert_eq!(res1.get("action").and_then(|v| v.as_str()), Some("triage"));
    assert_eq!(res1.get("status").and_then(|v| v.as_str()), Some("succeeded"));

    assert!(!json_contains_key(&res1, "advice"));
    assert!(!json_contains_key(&res1, "strategy"));
    assert!(!json_contains_key(&res1, "pitfalls"));
    assert!(!json_contains_key(&res1, "hotspots"));
    assert!(!json_contains_key(&res1, "elapsedMs"));
    assert!(!json_contains_key(&res1, "durationMs"));
    assert!(!json_contains_key(&res1, "timestamp"));

    assert!(
        compact1.len() < 5_000,
        "typical triage stdout must stay < 5_000 bytes, got {} bytes: {}",
        compact1.len(),
        compact1
    );

    let main_dis = res1.get("mainDisasm").expect("mainDisasm must be present");
    let lines = match main_dis.get("lines") {
        Some(JsonValue::Array(arr)) => arr,
        other => panic!("expected mainDisasm.lines array, got {:?}", other),
    };
    assert!(!lines.is_empty() && lines.len() <= 60);
    let joined_lines: String = lines
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined_lines.contains("Enter key: %s"),
        "expected inline string annotation in mainDisasm:\n{}",
        joined_lines
    );
    assert!(
        joined_lines.contains("puts"),
        "expected IAT puts annotation in mainDisasm:\n{}",
        joined_lines
    );

    // False-positive & toolchain denoising checks
    assert_eq!(
        res1.get("risk").and_then(|r| r.get("level")).and_then(|v| v.as_str()),
        Some("low"),
        "benign MinGW fixture must have low risk: {:?}",
        res1.get("risk")
    );
    assert_eq!(
        res1.get("highlights").and_then(|h| h.get("overlay")),
        Some(&JsonValue::Null),
        "COFF symtab must NOT be reported as overlay"
    );
    assert!(out_dir.join("triage_full.json").is_file());
    assert!(out_dir.join("audit.json").is_file());
}

#[test]
fn test_triage_pyc_jar_apk_and_member_hints() {
    let dir = TempDirGuard::new("triage_containers");

    // 1. Python 3.11 .pyc
    let pyc_path = dir.0.join("chall.pyc");
    fs::write(&pyc_path, build_py311_pyc()).expect("write pyc");
    let pyc_req = ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(pyc_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let pyc_res = dispatch(&pyc_req).expect("triage pyc");
    assert!(pyc_res.get("highlights").and_then(|h| h.get("pyc")).is_some());
    let pyc_lines = pyc_res
        .get("mainDisasm")
        .and_then(|d| d.get("lines"))
        .and_then(|v| match v {
            JsonValue::Array(a) => Some(a.clone()),
            _ => None,
        })
        .expect("pyc mainDisasm.lines");
    assert!(!pyc_lines.is_empty());
    assert!(pyc_lines
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("flag{py_triage}")));

    // 2. Java .jar with Main-Class
    let class_bytes = build_java_main_class("com/ctf/Main", "flag{jar_ok}");
    let manifest = b"Manifest-Version: 1.0\r\nMain-Class: com.ctf.Main\r\n\r\n";
    let jar_bytes = build_zip(&[
        ("META-INF/MANIFEST.MF", 0, manifest),
        ("com/ctf/Main.class", 8, &class_bytes),
    ]);
    let jar_path = dir.0.join("app.jar");
    fs::write(&jar_path, &jar_bytes).expect("write jar");
    let jar_req = ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(jar_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let jar_res = dispatch(&jar_req).expect("triage jar");
    assert_eq!(
        jar_res
            .get("highlights")
            .and_then(|h| h.get("jar"))
            .and_then(|j| j.get("mainClass"))
            .and_then(|v| v.as_str()),
        Some("com.ctf.Main")
    );
    assert!(jar_res.get("mainDisasm").and_then(|d| d.get("lines")).is_some());
    let jar_hints = match jar_res.get("hints") {
        Some(JsonValue::Array(a)) => a,
        other => panic!("expected hints array for jar: {:?}", other),
    };
    assert!(!jar_hints.is_empty() && jar_hints.len() <= 2);
    assert!(jar_hints
        .iter()
        .any(|h| h.get("member").and_then(|m| m.as_str()) == Some("com/ctf/Main.class")));

    // 3. Android .apk with AXML + DEX + native lib
    let axml = build_axml_manifest();
    let dex = build_synthetic_dex();
    let apk_bytes = build_zip(&[
        ("AndroidManifest.xml", 8, &axml),
        ("classes.dex", 8, &dex),
        ("lib/arm64-v8a/libnative.so", 0, b"\x7fELF"),
    ]);
    let apk_path = dir.0.join("app.apk");
    fs::write(&apk_path, &apk_bytes).expect("write apk");
    let apk_req = ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(apk_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let apk_res = dispatch(&apk_req).expect("triage apk");
    let apk_hl = apk_res
        .get("highlights")
        .and_then(|h| h.get("apk"))
        .expect("highlights.apk");
    assert_eq!(
        apk_hl.get("package").and_then(|v| v.as_str()),
        Some("com.ctf.ez")
    );
    assert_eq!(
        apk_hl.get("launcherActivity").and_then(|v| v.as_str()),
        Some(".MainActivity")
    );
    let apk_lines = apk_res
        .get("mainDisasm")
        .and_then(|d| d.get("lines"))
        .and_then(|v| match v {
            JsonValue::Array(a) => Some(a.clone()),
            _ => None,
        })
        .expect("apk mainDisasm.lines");
    assert!(apk_lines
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("dex_secret_flag")));

    let apk_hints = match apk_res.get("hints") {
        Some(JsonValue::Array(a)) => a,
        other => panic!("expected hints array for apk: {:?}", other),
    };
    assert!(!apk_hints.is_empty() && apk_hints.len() <= 2);
    assert!(apk_hints.iter().any(|h| {
        matches!(
            h.get("member").and_then(|m| m.as_str()),
            Some("classes.dex") | Some("lib/arm64-v8a/libnative.so")
        )
    }));
}

#[test]
fn test_non_triage_actions_are_lazy_on_outputs() {
    let dir = TempDirGuard::new("lazy_outputs");
    let bin_path = dir.0.join("sample.bin");
    let out_dir = dir.0.join("outputs");
    fs::write(&bin_path, b"hello_lazy_world\0\x01\x02\x03\x04flag{lazy_ok}\0").expect("write bin");

    let q_req = ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Strings),
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        output_dir: Some(out_dir.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let q_res = dispatch(&q_req).expect("query(strings)");
    assert_eq!(q_res.get("action").and_then(|v| v.as_str()), Some("query"));
    assert!(out_dir.join("audit.json").is_file());
    assert!(!out_dir.join("triage_full.json").exists());
    assert!(!out_dir.join("symbols.json").exists());
    assert!(!out_dir.join("query_full.json").exists());

    let b_req = ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        output_dir: Some(out_dir.to_string_lossy().into_owned()),
        target: Some("off:0".to_string()),
        length: 32,
        emit_progress: false,
        ..ActionRequest::default()
    };
    let b_res = dispatch(&b_req).expect("bytes");
    assert_eq!(b_res.get("action").and_then(|v| v.as_str()), Some("bytes"));
    assert!(out_dir.join("audit.json").is_file());
    assert!(!out_dir.join("triage_full.json").exists());
    assert!(!out_dir.join("symbols.json").exists());
    assert!(!out_dir.join("bytes_full.json").exists());
}

#[test]
fn test_stdout_16kb_hard_cap_spills_to_outputs() {
    let dir = TempDirGuard::new("stdout_cap");
    let bin_path = dir.0.join("many_strings.bin");
    let out_dir = dir.0.join("outputs");

    let mut blob = Vec::new();
    for i in 0..300 {
        let s = format!(
            "long_unique_string_entry_{:03}_padding_padding_padding_padding_padding_padding_padding_padding_padding\0",
            i
        );
        blob.extend_from_slice(s.as_bytes());
    }
    fs::write(&bin_path, &blob).expect("write many_strings");

    let req = parse_action_request_json(&format!(
        r#"{{"action":"query","kind":"strings","input_file":"{}","output_dir":"{}","limit":200,"emit_progress":false}}"#,
        bin_path.to_string_lossy().replace('\\', "\\\\"),
        out_dir.to_string_lossy().replace('\\', "\\\\"),
    ))
    .expect("parse request");

    let res = dispatch(&req).expect("query(strings, limit=200)");
    let compact = res.to_compact_string();
    assert!(
        compact.len() <= MAX_STDOUT_BYTES,
        "stdout JSON ({} bytes) must be <= {}",
        compact.len(),
        MAX_STDOUT_BYTES
    );
    assert_eq!(
        res.get("budget")
            .and_then(|b| b.get("truncated"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        res.get("budget")
            .and_then(|b| b.get("overflowFile"))
            .and_then(|v| v.as_str()),
        Some("query_full.json")
    );
    assert_eq!(
        res.get("budget")
            .and_then(|b| b.get("limit"))
            .and_then(|v| v.as_u64()),
        Some(MAX_STDOUT_BYTES as u64)
    );

    let spilled_path = out_dir.join("query_full.json");
    assert!(spilled_path.is_file(), "expected query_full.json spill");
    assert!(!out_dir.join("triage_full.json").exists());
    let spilled_raw = fs::read_to_string(&spilled_path).expect("read query_full.json");
    let spilled_json = parse_json(&spilled_raw).expect("valid spilled json");
    let items_len = match spilled_json.get("items") {
        Some(JsonValue::Array(arr)) => arr.len(),
        _ => 0,
    };
    assert_eq!(items_len, 200, "spilled query_full.json must hold untruncated 200 items");
}

#[test]
fn test_const_scan_tea_sm4_custom_b64_and_bytes_transforms() {
    let dir = TempDirGuard::new("crypto_and_bytes");
    let bin_path = dir.0.join("crypto.bin");

    let mut blob = Vec::new();
    // 1. TEA delta 0x9e3779b9 (LE)
    blob.extend_from_slice(&0x9e37_79b9u32.to_le_bytes());
    blob.extend_from_slice(&[0u8; 12]);
    // 2. SM4 S-Box 16-byte prefix
    blob.extend_from_slice(&[
        0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c,
        0x05,
    ]);
    blob.extend_from_slice(&[0u8; 16]);
    // 3. Custom Base64 alphabet (64 unique chars != standard/url-safe)
    blob.extend_from_slice(b"zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210!@");
    blob.push(0);

    // 4. Bytes transform test regions:
    // Off 128: XOR 0x55 of "SECRET_XOR_PAYLOAD"
    blob.resize(128, 0);
    for &b in b"SECRET_XOR_PAYLOAD" {
        blob.push(b ^ 0x55);
    }
    // Off 160: u32_le [0x11223344, 0xaabbccdd]
    blob.resize(160, 0);
    blob.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    blob.extend_from_slice(&0xaabb_ccddu32.to_le_bytes());
    // Off 192: UTF-16LE "HELLO_UTF16"
    blob.resize(192, 0);
    for u in "HELLO_UTF16".encode_utf16() {
        blob.extend_from_slice(&u.to_le_bytes());
    }

    fs::write(&bin_path, &blob).expect("write crypto.bin");

    let q_crypto = ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Crypto),
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    };
    let c_res = dispatch(&q_crypto).expect("query(crypto)");
    let c_compact = c_res.to_compact_string();
    assert!(c_compact.contains("TEA"), "missing TEA detection: {}", c_compact);
    assert!(c_compact.contains("SM4"), "missing SM4 detection: {}", c_compact);
    assert!(
        c_compact.contains("Custom Base64"),
        "missing Custom Base64 detection: {}",
        c_compact
    );

    // bytes: raw
    let b_raw = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        target: Some("off:0".to_string()),
        length: 16,
        transform: Some("raw".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes raw");
    assert!(b_raw.to_compact_string().contains("b9 79 37 9e"));

    // bytes: xor:0x55
    let b_xor = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        target: Some("off:128".to_string()),
        length: 18,
        transform: Some("xor:0x55".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes xor:0x55");
    assert!(b_xor.to_compact_string().contains("SECRET_XOR_PAYLOAD"));

    // bytes: u32_le
    let b_u32 = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        target: Some("off:160".to_string()),
        length: 16,
        transform: Some("u32_le".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes u32_le");
    let u32_str = b_u32.to_compact_string();
    assert!(u32_str.contains("0x11223344"), "{}", u32_str);
    assert!(u32_str.contains("0xaabbccdd"), "{}", u32_str);

    // bytes: utf16le
    let b_u16 = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(bin_path.to_string_lossy().into_owned()),
        target: Some("off:192".to_string()),
        length: 22,
        transform: Some("utf16le".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes utf16le");
    assert!(b_u16.to_compact_string().contains("HELLO_UTF16"));
}

#[test]
fn test_disasm_and_xrefs_across_pe_jar_apk_arm32() {
    let dir = TempDirGuard::new("disasm_xrefs");
    let pe_path = dir.0.join("easy_check.exe");
    fs::write(&pe_path, build_synthetic_mingw_pe64()).expect("write PE64");

    // 1. Triage denoised checks: .debug_* collapse, compilerPathsCount, userSourcePaths
    let tri = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("triage PE64");
    let tri_s = tri.to_compact_string();
    assert!(tri_s.contains(".debug_* (1 sections)"), "missing .debug_* collapse: {}", tri_s);
    assert!(tri_s.contains("easy_check.cpp"), "missing user source path: {}", tri_s);
    assert!(!tri_s.contains("msys64"), "boilerplate path must not leak into triage strings: {}", tri_s);

    // 2. disasm by symbol, VA, RVA, FileOffset
    for target in ["main", "va:0x140001020", "rva:0x1020", "off:0x420"] {
        let d = dispatch(&ActionRequest {
            action: ActionKind::Disasm,
            input_file: Some(pe_path.to_string_lossy().into_owned()),
            target: Some(target.to_string()),
            emit_progress: false,
            ..ActionRequest::default()
        })
        .unwrap_or_else(|e| panic!("disasm target '{}' failed: {:?}", target, e));
        let ds = d.to_compact_string();
        assert!(ds.contains("Enter key: %s"), "missing inline string on {}: {}", target, ds);
        assert!(ds.contains("puts"), "missing puts annotation on {}: {}", target, ds);
    }

    // 3. xrefs by string, IAT API, and VA
    for target in ["Enter key", "puts", "va:0x140002000"] {
        let xr = dispatch(&ActionRequest {
            action: ActionKind::Xrefs,
            input_file: Some(pe_path.to_string_lossy().into_owned()),
            target: Some(target.to_string()),
            emit_progress: false,
            ..ActionRequest::default()
        })
        .unwrap_or_else(|e| panic!("xrefs target '{}' failed: {:?}", target, e));
        let xs = xr.to_compact_string();
        assert!(xs.contains("main"), "expected caller main in xrefs for '{}': {}", target, xs);
    }

    // 4. APK disasm & ACC_NATIVE error & DEX xrefs
    let axml = build_axml_manifest();
    let dex = build_synthetic_dex();
    let apk_bytes = build_zip(&[
        ("AndroidManifest.xml", 8, &axml),
        ("classes.dex", 8, &dex),
    ]);
    let apk_path = dir.0.join("app.apk");
    fs::write(&apk_path, &apk_bytes).expect("write apk");

    let apk_dis = dispatch(&ActionRequest {
        action: ActionKind::Disasm,
        input_file: Some(apk_path.to_string_lossy().into_owned()),
        target: Some("verifyFlag".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("apk disasm verifyFlag");
    assert!(apk_dis.to_compact_string().contains("dex_secret_flag"));

    let native_err = dispatch(&ActionRequest {
        action: ActionKind::Disasm,
        input_file: Some(apk_path.to_string_lossy().into_owned()),
        target: Some("checkNative".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect_err("ACC_NATIVE method cannot be Dalvik-disassembled");
    assert!(native_err.0.contains("ACC_NATIVE"));

    let apk_xrefs = dispatch(&ActionRequest {
        action: ActionKind::Xrefs,
        input_file: Some(apk_path.to_string_lossy().into_owned()),
        target: Some("dex_secret_flag".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("apk xrefs");
    assert!(apk_xrefs.to_compact_string().contains("verifyFlag"));

    // 5. ARM32 ELF clean out-of-scope note
    let mut elf_arm = vec![0u8; 0x180];
    elf_arm[0..4].copy_from_slice(b"\x7fELF");
    elf_arm[4] = 1; // 32-bit
    elf_arm[5] = 1; // LE
    elf_arm[6] = 1;
    elf_arm[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf_arm[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    elf_arm[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf_arm[24..28].copy_from_slice(&0x8000u32.to_le_bytes()); // e_entry
    elf_arm[32..36].copy_from_slice(&0x100u32.to_le_bytes()); // e_shoff
    elf_arm[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf_arm[46..48].copy_from_slice(&40u16.to_le_bytes()); // e_shentsize
    elf_arm[48..50].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
    elf_arm[50..52].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx
    let shstr = b"\0.shstrtab\0.text\0";
    elf_arm[0xc0..0xc0 + shstr.len()].copy_from_slice(shstr);
    // section 1 (.shstrtab)
    let s1 = 0x100 + 40;
    elf_arm[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf_arm[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
    elf_arm[s1 + 16..s1 + 20].copy_from_slice(&0xc0u32.to_le_bytes());
    elf_arm[s1 + 20..s1 + 24].copy_from_slice(&(shstr.len() as u32).to_le_bytes());
    // section 2 (.text)
    let s2 = 0x100 + 80;
    elf_arm[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    elf_arm[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    elf_arm[s2 + 8..s2 + 12].copy_from_slice(&6u32.to_le_bytes());
    elf_arm[s2 + 12..s2 + 16].copy_from_slice(&0x8000u32.to_le_bytes());
    elf_arm[s2 + 16..s2 + 20].copy_from_slice(&0x80u32.to_le_bytes());
    elf_arm[s2 + 20..s2 + 24].copy_from_slice(&16u32.to_le_bytes());

    let arm_path = dir.0.join("libarm.so");
    fs::write(&arm_path, &elf_arm).expect("write arm32 elf");
    let arm_dis = dispatch(&ActionRequest {
        action: ActionKind::Disasm,
        input_file: Some(arm_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("arm32 clean note");
    let arm_s = arm_dis.to_compact_string();
    assert!(arm_s.contains("arm64-v8a"), "expected ARM32 note: {}", arm_s);

    // 6. JAR cross-class disasm with `pkg/Class.method` syntax (`com/ctf/Other.check`)
    let main_cls = build_java_main_class("com/ctf/Main", "flag{jar_main}");
    let other_cls = build_java_class("com/ctf/Other", "check", "flag{jar_other_check}");
    let manifest = b"Manifest-Version: 1.0\r\nMain-Class: com.ctf.Main\r\n\r\n";
    let jar_bytes = build_zip(&[
        ("META-INF/MANIFEST.MF", 0, manifest),
        ("com/ctf/Main.class", 8, &main_cls),
        ("com/ctf/Other.class", 8, &other_cls),
    ]);
    let jar_path = dir.0.join("multi.jar");
    fs::write(&jar_path, &jar_bytes).expect("write multi.jar");

    let jar_cross = dispatch(&ActionRequest {
        action: ActionKind::Disasm,
        input_file: Some(jar_path.to_string_lossy().into_owned()),
        target: Some("com/ctf/Other.check".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("disasm cross-class com/ctf/Other.check");
    let jcs = jar_cross.to_compact_string();
    assert!(
        jcs.contains("flag{jar_other_check}"),
        "expected cross-class constant from com/ctf/Other.class: {}",
        jcs
    );
}

#[test]
fn test_query_functions_imports_members_and_symbols_threshold() {
    let dir = TempDirGuard::new("query_views");
    let pe_path = dir.0.join("easy_check.exe");
    fs::write(&pe_path, build_synthetic_mingw_pe64()).expect("write PE64");

    // 1. query(functions): filter="user" vs filter="all"
    let q_fn_user = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Functions),
        filter: "user".to_string(),
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query functions user");
    let fu_s = q_fn_user.to_compact_string();
    assert!(fu_s.contains("\"main\""));
    assert!(!fu_s.contains("__mingw_CRTStartup"));

    let q_fn_all = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Functions),
        filter: "all".to_string(),
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query functions all");
    assert!(q_fn_all.to_compact_string().contains("__mingw_CRTStartup"));

    // 2. query(imports): CRT denoised by default vs include_crt=true
    let q_imp_default = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Imports),
        include_crt: false,
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query imports default");
    let id_s = q_imp_default.to_compact_string();
    assert!(id_s.contains("puts"));
    assert!(!id_s.contains("VirtualProtect"), "likelyCrt VirtualProtect must be hidden by default");

    let q_imp_crt = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Imports),
        include_crt: true,
        input_file: Some(pe_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query imports include_crt");
    assert!(q_imp_crt.to_compact_string().contains("VirtualProtect"));

    // 3. >50 symbols threshold triggers symbols.json ONLY on triage, NOT on query(functions)
    let mut many_elf = vec![0u8; 0x2000];
    let mut strtab = vec![0u8];
    let mut syms = vec![0u8; 24]; // STN_UNDEF
    for idx in 0..55u64 {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(format!("user_func_{:02}\0", idx).as_bytes());
        let va = 0x401000 + idx * 8;
        syms.extend_from_slice(&name_off.to_le_bytes());
        syms.push(0x12); // STB_GLOBAL | STT_FUNC
        syms.push(0);
        syms.extend_from_slice(&1u16.to_le_bytes()); // .text
        syms.extend_from_slice(&va.to_le_bytes());
        syms.extend_from_slice(&8u64.to_le_bytes());
    }
    let shstr = b"\0.text\0.strtab\0.symtab\0.shstrtab\0";
    let str_off = 0x400usize;
    many_elf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    let sym_off = 0x900usize;
    many_elf[sym_off..sym_off + syms.len()].copy_from_slice(&syms);
    let shstr_off = 0x1100usize;
    many_elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    let shoff = 0x1200usize;

    many_elf[0..4].copy_from_slice(b"\x7fELF");
    many_elf[4] = 2;
    many_elf[5] = 1;
    many_elf[6] = 1;
    many_elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    many_elf[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
    many_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    many_elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    many_elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    many_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    many_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    many_elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    many_elf[62..64].copy_from_slice(&4u16.to_le_bytes());

    let set_sh = |buf: &mut [u8], i: usize, nm: u32, ty: u32, fl: u64, va: u64, off: u64, sz: u64, link: u32, es: u64| {
        let o = shoff + i * 64;
        buf[o..o + 4].copy_from_slice(&nm.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&ty.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&fl.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
        buf[o + 40..o + 44].copy_from_slice(&link.to_le_bytes());
        buf[o + 56..o + 64].copy_from_slice(&es.to_le_bytes());
    };
    set_sh(&mut many_elf, 1, 1, 1, 6, 0x401000, 0x200, 0x200, 0, 0);
    set_sh(&mut many_elf, 2, 7, 3, 0, 0, str_off as u64, strtab.len() as u64, 0, 0);
    set_sh(&mut many_elf, 3, 15, 2, 0, 0, sym_off as u64, syms.len() as u64, 2, 24);
    set_sh(&mut many_elf, 4, 23, 3, 0, 0, shstr_off as u64, shstr.len() as u64, 0, 0);

    let many_path = dir.0.join("many_syms.elf");
    fs::write(&many_path, &many_elf).expect("write many_syms.elf");
    let lazy_out = dir.0.join("lazy_out");
    dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Functions),
        input_file: Some(many_path.to_string_lossy().into_owned()),
        output_dir: Some(lazy_out.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query functions on many_syms");
    assert!(lazy_out.join("audit.json").is_file());
    assert!(!lazy_out.join("symbols.json").exists(), "query must remain lazy");

    let tri_out = dir.0.join("tri_out");
    let tri_many = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(many_path.to_string_lossy().into_owned()),
        output_dir: Some(tri_out.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("triage many_syms");
    assert!(tri_out.join("symbols.json").is_file(), "triage with >50 symbols must write symbols.json");
    assert_eq!(
        tri_many
            .get("artifacts")
            .and_then(|a| a.get("symbols"))
            .and_then(|v| v.as_str()),
        Some("symbols.json")
    );
}

#[test]
fn test_triage_pyinstaller_and_nested_pyz_member() {
    let build_code = |filename: &str, bc: &[u8], cstr: &str, name_opt: Option<&str>| -> Vec<u8> {
        let mut m = Vec::new();
        m.push(b'c');
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&4u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        marshal_bytes(&mut m, bc);
        m.push(b')');
        m.push(2);
        m.push(b'N');
        marshal_short_ascii(&mut m, cstr);
        m.push(b')');
        if let Some(n) = name_opt {
            m.push(1);
            marshal_short_ascii(&mut m, n);
        } else {
            m.push(0);
        }
        m.push(b')');
        m.push(0);
        marshal_bytes(&mut m, &[]);
        marshal_short_ascii(&mut m, filename);
        marshal_short_ascii(&mut m, "<module>");
        marshal_short_ascii(&mut m, "<module>");
        m.extend_from_slice(&1u32.to_le_bytes());
        marshal_bytes(&mut m, &[]);
        marshal_bytes(&mut m, &[]);
        m
    };

    let main_marshal = build_code(
        "main_app.py",
        &[116, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 1, 171, 1, 0, 0, 0, 0, 0, 0, 0, 0, 83, 0],
        "flag{pyi_auto}",
        Some("print"),
    );
    let main_comp = compress_to_vec_zlib(&main_marshal, 6);

    let mod_marshal = build_code("secret_mod.py", &[100, 1, 83, 0], "flag{from_pyz}", None);
    let mod_comp = compress_to_vec_zlib(&mod_marshal, 6);
    let mut pyz = Vec::new();
    pyz.extend_from_slice(b"PYZ\x00");
    pyz.extend_from_slice(&3495u16.to_le_bytes());
    pyz.extend_from_slice(b"\r\n");
    let toc_slot = pyz.len();
    pyz.extend_from_slice(&0u32.to_be_bytes());
    pyz.extend_from_slice(&0u32.to_be_bytes());
    let mod_pos = pyz.len() as u32;
    pyz.extend_from_slice(&mod_comp);
    let pyz_toc_pos = pyz.len() as u32;
    pyz[toc_slot..toc_slot + 4].copy_from_slice(&pyz_toc_pos.to_be_bytes());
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
    pyz.push(b'0');

    let mut blob = vec![0u8; 128];
    blob[0..2].copy_from_slice(b"MZ");
    let pkg_start = 128u64;
    let main_dpos = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&main_comp);
    let pyz_dpos = (blob.len() as u64 - pkg_start) as u32;
    blob.extend_from_slice(&pyz);

    let toc_pos = (blob.len() as u64 - pkg_start) as u32;
    let push_toc = |out: &mut Vec<u8>, dpos: u32, dlen: u32, ulen: u32, cf: u8, tc: u8, name: &str| {
        let mut entry = Vec::new();
        let sl = ((18 + name.len() + 1 + 15) / 16) * 16;
        entry.extend_from_slice(&(sl as u32).to_be_bytes());
        entry.extend_from_slice(&dpos.to_be_bytes());
        entry.extend_from_slice(&dlen.to_be_bytes());
        entry.extend_from_slice(&ulen.to_be_bytes());
        entry.push(cf);
        entry.push(tc);
        entry.extend_from_slice(name.as_bytes());
        entry.resize(sl, 0);
        out.extend_from_slice(&entry);
    };
    push_toc(&mut blob, main_dpos, main_comp.len() as u32, main_marshal.len() as u32, 1, b's', "main_app");
    push_toc(&mut blob, pyz_dpos, pyz.len() as u32, pyz.len() as u32, 0, b'z', "PYZ-00.pyz");
    let toc_end = (blob.len() as u64 - pkg_start) as u32;
    let toc_len = toc_end - toc_pos;
    let pkg_len = toc_end + 88;
    blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    blob.extend_from_slice(&pkg_len.to_be_bytes());
    blob.extend_from_slice(&toc_pos.to_be_bytes());
    blob.extend_from_slice(&toc_len.to_be_bytes());
    blob.extend_from_slice(&311u32.to_be_bytes());
    let mut pylib = [0u8; 64];
    pylib[..13].copy_from_slice(b"python311.dll");
    blob.extend_from_slice(&pylib);

    let dir = TempDirGuard::new("pyinstaller");
    let pyi_path = dir.0.join("app.exe");
    let out_dir = dir.0.join("outputs");
    fs::write(&pyi_path, &blob).expect("write pyinstaller");

    let tri = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(pyi_path.to_string_lossy().into_owned()),
        output_dir: Some(out_dir.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("triage pyinstaller");
    let ts = tri.to_compact_string();
    assert!(ts.contains("flag{pyi_auto}"), "expected mainDisasm flag in PyInstaller triage: {}", ts);
    assert!(out_dir.join("pyi_main.pyc").is_file(), "expected pyi_main.pyc artifact");

    let q_mem = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Members),
        input_file: Some(pyi_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query pyinstaller members");
    let ms = q_mem.to_compact_string();
    assert!(ms.contains("pyi:main_app") && ms.contains("pyz:secret_mod"), "{}", ms);

    let sub = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(pyi_path.to_string_lossy().into_owned()),
        member: Some("pyz:secret_mod".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("triage pyz:secret_mod");
    assert!(sub.to_compact_string().contains("flag{from_pyz}"));
}

#[test]
fn test_fat_macho_members_and_bytes_base64_u32be_and_rejected() {
    let build_macho = |cputype: u32| -> Vec<u8> {
        let mut m = vec![0u8; 0x500];
        m[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        m[4..8].copy_from_slice(&cputype.to_le_bytes());
        m[8..12].copy_from_slice(&3u32.to_le_bytes());
        m[12..16].copy_from_slice(&2u32.to_le_bytes());
        m[16..20].copy_from_slice(&2u32.to_le_bytes());
        m[20..24].copy_from_slice(&(152u32 + 24).to_le_bytes());
        let s = 32usize;
        m[s..s + 4].copy_from_slice(&0x19u32.to_le_bytes());
        m[s + 4..s + 8].copy_from_slice(&152u32.to_le_bytes());
        m[s + 8..s + 14].copy_from_slice(b"__TEXT");
        m[s + 24..s + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        m[s + 32..s + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        m[s + 48..s + 56].copy_from_slice(&0x500u64.to_le_bytes());
        m[s + 56..s + 60].copy_from_slice(&5u32.to_le_bytes());
        m[s + 60..s + 64].copy_from_slice(&5u32.to_le_bytes());
        m[s + 64..s + 68].copy_from_slice(&1u32.to_le_bytes());
        let sc = s + 72;
        m[sc..sc + 6].copy_from_slice(b"__text");
        m[sc + 16..sc + 22].copy_from_slice(b"__TEXT");
        m[sc + 32..sc + 40].copy_from_slice(&0x1_0000_0400u64.to_le_bytes());
        m[sc + 40..sc + 48].copy_from_slice(&16u64.to_le_bytes());
        m[sc + 48..sc + 52].copy_from_slice(&0x400u32.to_le_bytes());
        let lc_main = s + 152;
        m[lc_main..lc_main + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
        m[lc_main + 4..lc_main + 8].copy_from_slice(&24u32.to_le_bytes());
        m[lc_main + 8..lc_main + 16].copy_from_slice(&0x400u64.to_le_bytes());
        m[0x400..0x404].copy_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]);
        m
    };

    let s_x64 = build_macho(0x0100_0007);
    let s_arm = build_macho(0x0100_000c);
    let mut fat = Vec::new();
    fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    // Arch 0: x86_64 at 0x1000
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&0x1000u32.to_be_bytes());
    fat.extend_from_slice(&(s_x64.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    // Arch 1: arm64 at 0x2000
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&0x2000u32.to_be_bytes());
    fat.extend_from_slice(&(s_arm.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    fat.resize(0x1000, 0);
    fat.extend_from_slice(&s_x64);
    fat.resize(0x2000, 0);
    fat.extend_from_slice(&s_arm);

    let dir = TempDirGuard::new("fat_bytes");
    let fat_path = dir.0.join("universal");
    fs::write(&fat_path, &fat).expect("write fat macho");

    let tri = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(fat_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("triage fat macho");
    assert!(tri.to_compact_string().contains("slice:"));

    let mem = dispatch(&ActionRequest {
        action: ActionKind::Query,
        kind: Some(QueryKind::Members),
        input_file: Some(fat_path.to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("query fat macho members");
    let ms = mem.to_compact_string();
    assert!(ms.contains("slice:x86_64") && ms.contains("slice:aarch64"), "{}", ms);

    // bytes u32_be & base64
    let b64_path = dir.0.join("b64.bin");
    fs::write(&b64_path, b"ZmxhZ3tiNjRfb2t9").expect("write base64 file");
    let b64 = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(b64_path.to_string_lossy().into_owned()),
        target: Some("off:0".to_string()),
        length: 16,
        transform: Some("base64".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes base64");
    assert!(b64.to_compact_string().contains("flag{b64_ok}"));

    let u32be = dispatch(&ActionRequest {
        action: ActionKind::Bytes,
        input_file: Some(fat_path.to_string_lossy().into_owned()),
        target: Some("off:0".to_string()),
        length: 16,
        transform: Some("u32_be".to_string()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect("bytes u32_be");
    assert!(u32be.to_compact_string().contains("0xcafebabe"));

    // Rejected error contract
    let err_missing = dispatch(&ActionRequest {
        action: ActionKind::Triage,
        input_file: Some(dir.0.join("does_not_exist.bin").to_string_lossy().into_owned()),
        emit_progress: false,
        ..ActionRequest::default()
    })
    .expect_err("nonexistent file must reject");
    assert_eq!(err_missing.1.get("schemaVersion").and_then(|v| v.as_str()), Some("3.0.0"));
    assert_eq!(err_missing.1.get("status").and_then(|v| v.as_str()), Some("rejected"));
    assert!(err_missing.1.get("error").and_then(|e| e.get("message")).is_some());
}

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use edgetools_revkit2_rs::engine::container::{
    is_streaming_container_file, resolve_target_payload,
};
use edgetools_revkit2_rs::engine::disasm_vm::disasm_dalvik_code;
use edgetools_revkit2_rs::DEFAULT_MAX_INPUT_BYTES;
use edgetools_revkit2_rs::formats::axml::parse_axml;
use edgetools_revkit2_rs::formats::classfile::{is_java_class, parse_class_rich};
use edgetools_revkit2_rs::formats::dex::{
    is_dex_magic, is_framework_class, parse_dex_rich, read_dex_method_insns,
};
use edgetools_revkit2_rs::formats::zip::{
    detect_apk_packers, extract_apk_dex_files_budgeted, extract_zip_member_streaming,
    parse_jar_manifest, read_zip_directory_streaming, ZipEntryMeta,
};
use miniz_oxide::deflate::{compress_to_vec, compress_to_vec_zlib};

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "revkit_task5_{}_{}_{}",
            std::process::id(),
            nanos,
            name
        ));
        Self(path)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// ============================================================================
// Synthetic Binary Builders
// ============================================================================

fn encode_axml_utf8_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(0x80 | ((len >> 8) as u8 & 0x7f));
        out.push((len & 0xff) as u8);
    }
}

fn push_axml_chunk(out: &mut Vec<u8>, chunk_type: u16, header_size: u16, payload: &[u8]) {
    let total = 8 + payload.len();
    out.extend_from_slice(&chunk_type.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    // Caller includes remaining header bytes (if header_size > 8) at start of payload
    out.extend_from_slice(payload);
}

fn build_axml_string_pool(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(strings.len());
    let mut str_data = Vec::new();
    for s in strings {
        offsets.push(str_data.len() as u32);
        if utf8 {
            let utf16_len = s.encode_utf16().count();
            let raw = s.as_bytes();
            encode_axml_utf8_len(&mut str_data, utf16_len);
            encode_axml_utf8_len(&mut str_data, raw.len());
            str_data.extend_from_slice(raw);
            str_data.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            str_data.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                str_data.extend_from_slice(&u.to_le_bytes());
            }
            str_data.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    while str_data.len() % 4 != 0 {
        str_data.push(0);
    }

    let header_size = 28u16;
    let strings_start = (header_size as usize) + strings.len() * 4;
    let total_size = strings_start + str_data.len();

    let mut chunk = Vec::with_capacity(total_size);
    chunk.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    chunk.extend_from_slice(&header_size.to_le_bytes());
    chunk.extend_from_slice(&(total_size as u32).to_le_bytes());
    chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    let flags: u32 = if utf8 { 0x0100 } else { 0x0000 };
    chunk.extend_from_slice(&flags.to_le_bytes());
    chunk.extend_from_slice(&(strings_start as u32).to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        chunk.extend_from_slice(&off.to_le_bytes());
    }
    chunk.extend_from_slice(&str_data);
    chunk
}

struct AxmlAttrSpec {
    ns: u32,
    name: u32,
    raw_value: u32,
    data_type: u8,
    data: u32,
}

fn build_axml_start_elem(name_idx: u32, attrs: &[AxmlAttrSpec]) -> Vec<u8> {
    let mut body = Vec::new();
    // Remaining 8 bytes of 16-byte ResXMLTree_node header
    body.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
    body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    // ResXMLTree_attrExt (20 bytes)
    body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    body.extend_from_slice(&name_idx.to_le_bytes());
    body.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
    body.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
    body.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // idIndex
    body.extend_from_slice(&0u16.to_le_bytes()); // classIndex
    body.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
    for a in attrs {
        body.extend_from_slice(&a.ns.to_le_bytes());
        body.extend_from_slice(&a.name.to_le_bytes());
        body.extend_from_slice(&a.raw_value.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
        body.push(0); // res0
        body.push(a.data_type);
        body.extend_from_slice(&a.data.to_le_bytes());
    }
    let mut out = Vec::new();
    push_axml_chunk(&mut out, 0x0102, 16, &body);
    out
}

fn build_axml_end_elem(name_idx: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
    body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    body.extend_from_slice(&name_idx.to_le_bytes());
    let mut out = Vec::new();
    push_axml_chunk(&mut out, 0x0103, 16, &body);
    out
}

fn wrap_axml_document(chunks: &[u8]) -> Vec<u8> {
    let mut doc = Vec::with_capacity(8 + chunks.len());
    doc.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    doc.extend_from_slice(&8u16.to_le_bytes());
    doc.extend_from_slice(&((8 + chunks.len()) as u32).to_le_bytes());
    doc.extend_from_slice(chunks);
    doc
}

fn write_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn build_synthetic_dex() -> (Vec<u8>, u16) {
    // Strings
    let strings = [
        "Landroidx/core/Foo;",
        "Lcom/ctf/ez/MainActivity;",
        "Lcom/google/android/gms/Ads;",
        "Lcom/google/ctf/AppClass;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "V",
        "Z",
        "ZL",
        "adInit",
        "checkNative",
        "helper",
        "secret_flag_key",
        "verifyFlag",
    ];
    let idx_of = |s: &str| -> u32 {
        strings
            .iter()
            .position(|&x| x == s)
            .expect("missing test string") as u32
    };

    // Types
    let types = [
        idx_of("V"),                           // 0: void
        idx_of("Z"),                           // 1: boolean
        idx_of("Ljava/lang/Object;"),          // 2
        idx_of("Ljava/lang/String;"),          // 3
        idx_of("Landroidx/core/Foo;"),         // 4
        idx_of("Lcom/ctf/ez/MainActivity;"),   // 5
        idx_of("Lcom/google/android/gms/Ads;"),// 6
        idx_of("Lcom/google/ctf/AppClass;"),   // 7
    ];

    // Reserve header (112) + tables
    let header_size = 112usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + types.len() * 4;
    let proto_count = 2usize; // 0: ()V, 1: (Ljava/lang/String;)Z
    let field_ids_off = proto_ids_off + proto_count * 12;
    let field_count = 1usize; // 0: MainActivity.flag:String
    let method_ids_off = field_ids_off + field_count * 8;
    let method_count = 5usize;
    let class_defs_off = method_ids_off + method_count * 8;
    let class_count = 4usize;
    let data_off = class_defs_off + class_count * 32;

    let mut buf = vec![0u8; data_off];

    // String data items
    let mut string_offs = Vec::with_capacity(strings.len());
    for s in strings {
        string_offs.push(buf.len() as u32);
        write_uleb128(&mut buf, s.encode_utf16().count() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    while buf.len() % 4 != 0 {
        buf.push(0);
    }

    // Proto 1 param type_list: [1, type_idx(String)=3]
    let proto1_params_off = buf.len() as u32;
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&3u16.to_le_bytes());
    while buf.len() % 4 != 0 {
        buf.push(0);
    }

    // code_item for verifyFlag: const-string v0, string@idx(secret_flag_key); const/4 v0, #1; return v0
    let secret_idx = idx_of("secret_flag_key") as u16;
    let code_item_off = buf.len() as u32;
    buf.extend_from_slice(&2u16.to_le_bytes()); // registers_size
    buf.extend_from_slice(&2u16.to_le_bytes()); // ins_size
    buf.extend_from_slice(&0u16.to_le_bytes()); // outs_size
    buf.extend_from_slice(&0u16.to_le_bytes()); // tries_size
    buf.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
    buf.extend_from_slice(&4u32.to_le_bytes()); // insns_size = 4 u16 units
    let insns: [u16; 4] = [0x001a, secret_idx, 0x1012, 0x000f];
    for u in insns {
        buf.extend_from_slice(&u.to_le_bytes());
    }

    // class_data_item 0: Landroidx/core/Foo; -> direct_methods: method 0 (helper, ACC_PUBLIC=1, code_off=0)
    let foo_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0); // static_fields
    write_uleb128(&mut buf, 0); // instance_fields
    write_uleb128(&mut buf, 1); // direct_methods
    write_uleb128(&mut buf, 0); // virtual_methods
    write_uleb128(&mut buf, 0); // method_idx_diff = 0
    write_uleb128(&mut buf, 0x0001); // ACC_PUBLIC
    write_uleb128(&mut buf, 0);

    // class_data_item 1: Lcom/ctf/ez/MainActivity;
    // direct_methods: method 1 (checkNative, ACC_PUBLIC | ACC_NATIVE = 0x0101, code_off=0)
    // virtual_methods: method 2 (verifyFlag, ACC_PUBLIC = 0x0001, code_off=code_item_off)
    let main_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1); // direct_methods
    write_uleb128(&mut buf, 1); // virtual_methods
    write_uleb128(&mut buf, 1); // method_idx_diff = 1
    write_uleb128(&mut buf, 0x0101); // ACC_PUBLIC | ACC_NATIVE
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 2); // virtual method_idx_diff = 2 (resets from 0!)
    write_uleb128(&mut buf, 0x0001); // ACC_PUBLIC
    write_uleb128(&mut buf, code_item_off);

    // class_data_item 2: Ads (method 3)
    let ads_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 3);
    write_uleb128(&mut buf, 0x0001);
    write_uleb128(&mut buf, 0);

    // class_data_item 3: AppClass (method 4)
    let app_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 1);
    write_uleb128(&mut buf, 0);
    write_uleb128(&mut buf, 4);
    write_uleb128(&mut buf, 0x0001);
    write_uleb128(&mut buf, 0);

    let file_size = buf.len() as u32;
    let data_size = file_size - (data_off as u32);

    // Fill header
    buf[0..8].copy_from_slice(b"dex\n035\0");
    buf[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
    buf[0x24..0x28].copy_from_slice(&(header_size as u32).to_le_bytes());
    buf[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[0x38..0x3c].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[0x3c..0x40].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
    buf[0x40..0x44].copy_from_slice(&(types.len() as u32).to_le_bytes());
    buf[0x44..0x48].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
    buf[0x48..0x4c].copy_from_slice(&(proto_count as u32).to_le_bytes());
    buf[0x4c..0x50].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
    buf[0x50..0x54].copy_from_slice(&(field_count as u32).to_le_bytes());
    buf[0x54..0x58].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
    buf[0x58..0x5c].copy_from_slice(&(method_count as u32).to_le_bytes());
    buf[0x5c..0x60].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
    buf[0x60..0x64].copy_from_slice(&(class_count as u32).to_le_bytes());
    buf[0x64..0x68].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
    buf[0x68..0x6c].copy_from_slice(&data_size.to_le_bytes());
    buf[0x6c..0x70].copy_from_slice(&(data_off as u32).to_le_bytes());

    // string_ids
    for (i, off) in string_offs.iter().enumerate() {
        let p = string_ids_off + i * 4;
        buf[p..p + 4].copy_from_slice(&off.to_le_bytes());
    }
    // type_ids
    for (i, str_idx) in types.iter().enumerate() {
        let p = type_ids_off + i * 4;
        buf[p..p + 4].copy_from_slice(&str_idx.to_le_bytes());
    }
    // proto_ids: 0 -> ()V, 1 -> (String)Z
    buf[proto_ids_off..proto_ids_off + 4].copy_from_slice(&idx_of("V").to_le_bytes());
    buf[proto_ids_off + 4..proto_ids_off + 8].copy_from_slice(&0u32.to_le_bytes());
    buf[proto_ids_off + 8..proto_ids_off + 12].copy_from_slice(&0u32.to_le_bytes());

    let p1 = proto_ids_off + 12;
    buf[p1..p1 + 4].copy_from_slice(&idx_of("ZL").to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[p1 + 8..p1 + 12].copy_from_slice(&proto1_params_off.to_le_bytes());

    // field_ids: MainActivity.secret_flag_key: String
    buf[field_ids_off..field_ids_off + 2].copy_from_slice(&5u16.to_le_bytes());
    buf[field_ids_off + 2..field_ids_off + 4].copy_from_slice(&3u16.to_le_bytes());
    buf[field_ids_off + 4..field_ids_off + 8]
        .copy_from_slice(&idx_of("secret_flag_key").to_le_bytes());

    // method_ids
    let methods_spec = [
        (4u16, 0u16, idx_of("helper")),      // 0
        (5u16, 1u16, idx_of("checkNative")), // 1
        (5u16, 1u16, idx_of("verifyFlag")),  // 2
        (6u16, 0u16, idx_of("adInit")),      // 3
        (7u16, 0u16, idx_of("helper")),      // 4
    ];
    for (i, &(c_idx, p_idx, n_idx)) in methods_spec.iter().enumerate() {
        let p = method_ids_off + i * 8;
        buf[p..p + 2].copy_from_slice(&c_idx.to_le_bytes());
        buf[p + 2..p + 4].copy_from_slice(&p_idx.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&n_idx.to_le_bytes());
    }

    // class_defs
    let class_specs = [
        (4u32, 2u32, foo_data_off),
        (5u32, 2u32, main_data_off),
        (6u32, 2u32, ads_data_off),
        (7u32, 2u32, app_data_off),
    ];
    for (i, &(c_idx, sup_idx, cdata_off)) in class_specs.iter().enumerate() {
        let p = class_defs_off + i * 32;
        buf[p..p + 4].copy_from_slice(&c_idx.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&0x0001u32.to_le_bytes());
        buf[p + 8..p + 12].copy_from_slice(&sup_idx.to_le_bytes());
        buf[p + 16..p + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf[p + 24..p + 28].copy_from_slice(&cdata_off.to_le_bytes());
    }

    (buf, secret_idx)
}

fn build_minimal_java_class(class_name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\xca\xfe\xba\xbe");
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&55u16.to_be_bytes()); // Java 11
    out.extend_from_slice(&5u16.to_be_bytes()); // cp_count = 5 (1..4)
    // #1 Utf8 class_name
    out.push(1);
    out.extend_from_slice(&(class_name.len() as u16).to_be_bytes());
    out.extend_from_slice(class_name.as_bytes());
    // #2 Class -> #1
    out.push(7);
    out.extend_from_slice(&1u16.to_be_bytes());
    // #3 Utf8 java/lang/Object
    let obj = b"java/lang/Object";
    out.push(1);
    out.extend_from_slice(&(obj.len() as u16).to_be_bytes());
    out.extend_from_slice(obj);
    // #4 Class -> #3
    out.push(7);
    out.extend_from_slice(&3u16.to_be_bytes());
    // access_flags, this=2, super=4, ifaces=0, fields=0, methods=0, attrs=0
    out.extend_from_slice(&0x0021u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

struct ZipBuildEntry<'a> {
    name: &'a str,
    method: u16,
    comp_data: &'a [u8],
    declared_uncomp_size: u32,
}

fn build_zip(entries: &[ZipBuildEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for e in entries {
        let local_off = out.len() as u32;
        let name_b = e.name.as_bytes();
        // Local File Header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(e.comp_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.declared_uncomp_size.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(e.comp_data);

        // Central Directory Header
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&e.method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(e.comp_data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&e.declared_uncomp_size.to_le_bytes());
        cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name_b);
    }

    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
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

// ============================================================================
// Required TDD Tests
// ============================================================================

#[test]
fn test_axml_parser_extracts_package_permissions_and_exported() {
    let strs = [
        "http://schemas.android.com/apk/res/android", // 0
        "manifest",                                   // 1
        "package",                                    // 2
        "com.ctf.ez",                                 // 3
        "versionName",                                // 4
        "1.2.3",                                      // 5
        "versionCode",                                // 6
        "uses-sdk",                                   // 7
        "minSdkVersion",                              // 8
        "targetSdkVersion",                           // 9
        "uses-permission",                            // 10
        "name",                                       // 11
        "android.permission.INTERNET",                // 12
        "android.permission.ACCESS_NETWORK_STATE",    // 13
        "application",                                // 14
        "debuggable",                                 // 15
        "allowBackup",                                // 16
        "activity",                                   // 17
        ".MainActivity",                              // 18
        "intent-filter",                              // 19
        "action",                                     // 20
        "android.intent.action.MAIN",                 // 21
        "category",                                   // 22
        "android.intent.category.LAUNCHER",           // 23
        ".HiddenActivity",                            // 24
        "exported",                                   // 25
        "service",                                    // 26
        ".BgService",                                 // 27
    ];

    let mut body = Vec::new();
    body.extend_from_slice(&build_axml_string_pool(&strs, true));
    // <manifest package="com.ctf.ez" versionName="1.2.3" versionCode=42>
    body.extend_from_slice(&build_axml_start_elem(
        1,
        &[
            AxmlAttrSpec { ns: 0xFFFF_FFFF, name: 2, raw_value: 3, data_type: 0x03, data: 3 },
            AxmlAttrSpec { ns: 0, name: 4, raw_value: 5, data_type: 0x03, data: 5 },
            AxmlAttrSpec { ns: 0, name: 6, raw_value: 0xFFFF_FFFF, data_type: 0x10, data: 42 },
        ],
    ));
    // <uses-sdk minSdkVersion=24 targetSdkVersion=34 />
    body.extend_from_slice(&build_axml_start_elem(
        7,
        &[
            AxmlAttrSpec { ns: 0, name: 8, raw_value: 0xFFFF_FFFF, data_type: 0x10, data: 24 },
            AxmlAttrSpec { ns: 0, name: 9, raw_value: 0xFFFF_FFFF, data_type: 0x10, data: 34 },
        ],
    ));
    body.extend_from_slice(&build_axml_end_elem(7));
    // <uses-permission name="android.permission.INTERNET" />
    body.extend_from_slice(&build_axml_start_elem(
        10,
        &[AxmlAttrSpec { ns: 0, name: 11, raw_value: 12, data_type: 0x03, data: 12 }],
    ));
    body.extend_from_slice(&build_axml_end_elem(10));
    // <uses-permission name="android.permission.ACCESS_NETWORK_STATE" />
    body.extend_from_slice(&build_axml_start_elem(
        10,
        &[AxmlAttrSpec { ns: 0, name: 11, raw_value: 13, data_type: 0x03, data: 13 }],
    ));
    body.extend_from_slice(&build_axml_end_elem(10));
    // <application debuggable=true allowBackup=false>
    body.extend_from_slice(&build_axml_start_elem(
        14,
        &[
            AxmlAttrSpec { ns: 0, name: 15, raw_value: 0xFFFF_FFFF, data_type: 0x12, data: 0xFFFF_FFFF },
            AxmlAttrSpec { ns: 0, name: 16, raw_value: 0xFFFF_FFFF, data_type: 0x12, data: 0 },
        ],
    ));
    // <activity name=".MainActivity"> <intent-filter> <action MAIN/> <category LAUNCHER/> </intent-filter> </activity>
    body.extend_from_slice(&build_axml_start_elem(
        17,
        &[AxmlAttrSpec { ns: 0, name: 11, raw_value: 18, data_type: 0x03, data: 18 }],
    ));
    body.extend_from_slice(&build_axml_start_elem(19, &[]));
    body.extend_from_slice(&build_axml_start_elem(
        20,
        &[AxmlAttrSpec { ns: 0, name: 11, raw_value: 21, data_type: 0x03, data: 21 }],
    ));
    body.extend_from_slice(&build_axml_end_elem(20));
    body.extend_from_slice(&build_axml_start_elem(
        22,
        &[AxmlAttrSpec { ns: 0, name: 11, raw_value: 23, data_type: 0x03, data: 23 }],
    ));
    body.extend_from_slice(&build_axml_end_elem(22));
    body.extend_from_slice(&build_axml_end_elem(19));
    body.extend_from_slice(&build_axml_end_elem(17));
    // <activity name=".HiddenActivity" exported="false"><intent-filter><action MAIN/></intent-filter></activity>
    body.extend_from_slice(&build_axml_start_elem(
        17,
        &[
            AxmlAttrSpec { ns: 0, name: 11, raw_value: 24, data_type: 0x03, data: 24 },
            AxmlAttrSpec { ns: 0, name: 25, raw_value: 0xFFFF_FFFF, data_type: 0x12, data: 0 },
        ],
    ));
    body.extend_from_slice(&build_axml_start_elem(19, &[]));
    body.extend_from_slice(&build_axml_end_elem(19));
    body.extend_from_slice(&build_axml_end_elem(17));
    // <service name=".BgService" exported="true" />
    body.extend_from_slice(&build_axml_start_elem(
        26,
        &[
            AxmlAttrSpec { ns: 0, name: 11, raw_value: 27, data_type: 0x03, data: 27 },
            AxmlAttrSpec { ns: 0, name: 25, raw_value: 0xFFFF_FFFF, data_type: 0x12, data: 1 },
        ],
    ));
    body.extend_from_slice(&build_axml_end_elem(26));
    body.extend_from_slice(&build_axml_end_elem(14));
    body.extend_from_slice(&build_axml_end_elem(1));

    let axml_utf8 = wrap_axml_document(&body);
    let parsed = parse_axml(&axml_utf8).expect("UTF-8 AXML must parse");
    assert_eq!(parsed.package.as_deref(), Some("com.ctf.ez"));
    assert_eq!(parsed.version_name.as_deref(), Some("1.2.3"));
    assert_eq!(parsed.version_code.as_deref(), Some("42"));
    assert_eq!(parsed.min_sdk.as_deref(), Some("24"));
    assert_eq!(parsed.target_sdk.as_deref(), Some("34"));
    assert!(parsed.debuggable);
    assert!(!parsed.allow_backup);
    assert_eq!(
        parsed.permissions,
        vec![
            "android.permission.ACCESS_NETWORK_STATE".to_string(),
            "android.permission.INTERNET".to_string(),
        ]
    );
    assert_eq!(parsed.launcher_activity.as_deref(), Some(".MainActivity"));
    assert_eq!(
        parsed.all_activities,
        vec![".MainActivity".to_string(), ".HiddenActivity".to_string()]
    );
    assert_eq!(
        parsed.exported_components,
        vec![
            ("activity".to_string(), ".MainActivity".to_string()),
            ("service".to_string(), ".BgService".to_string()),
        ]
    );

    // Also test UTF-16LE string pool encoding
    let mut body_u16 = Vec::new();
    body_u16.extend_from_slice(&build_axml_string_pool(&strs, false));
    body_u16.extend_from_slice(&body[build_axml_string_pool(&strs, true).len()..]);
    let axml_utf16 = wrap_axml_document(&body_u16);
    let parsed_u16 = parse_axml(&axml_utf16).expect("UTF-16LE AXML must parse");
    assert_eq!(parsed_u16.package.as_deref(), Some("com.ctf.ez"));
    assert_eq!(parsed_u16.launcher_activity.as_deref(), Some(".MainActivity"));
    assert_eq!(parsed_u16.exported_components, parsed.exported_components);

    // Also test RES_XML_RESOURCE_MAP_TYPE fallback when attribute names in string pool are empty
    let strs_obf = [
        "",               // 0 -> mapped to 0x01010003 (name)
        "",               // 1 -> mapped to 0x0101000f (debuggable)
        "manifest",       // 2
        "package",        // 3
        "com.obf.app",    // 4
        "application",    // 5
        "uses-permission",// 6
        "android.permission.CAMERA", // 7
    ];
    let mut obf_body = Vec::new();
    obf_body.extend_from_slice(&build_axml_string_pool(&strs_obf, true));
    let mut res_map_payload = Vec::new();
    res_map_payload.extend_from_slice(&0x0101_0003u32.to_le_bytes()); // 0: name
    res_map_payload.extend_from_slice(&0x0101_000fu32.to_le_bytes()); // 1: debuggable
    push_axml_chunk(&mut obf_body, 0x0180, 8, &res_map_payload);
    obf_body.extend_from_slice(&build_axml_start_elem(
        2,
        &[AxmlAttrSpec { ns: 0xFFFF_FFFF, name: 3, raw_value: 4, data_type: 0x03, data: 4 }],
    ));
    obf_body.extend_from_slice(&build_axml_start_elem(
        6,
        &[AxmlAttrSpec { ns: 0, name: 0, raw_value: 7, data_type: 0x03, data: 7 }],
    ));
    obf_body.extend_from_slice(&build_axml_end_elem(6));
    obf_body.extend_from_slice(&build_axml_start_elem(
        5,
        &[AxmlAttrSpec { ns: 0, name: 1, raw_value: 0xFFFF_FFFF, data_type: 0x12, data: 1 }],
    ));
    obf_body.extend_from_slice(&build_axml_end_elem(5));
    obf_body.extend_from_slice(&build_axml_end_elem(2));
    let parsed_obf = parse_axml(&wrap_axml_document(&obf_body)).expect("res_map AXML must parse");
    assert_eq!(parsed_obf.package.as_deref(), Some("com.obf.app"));
    assert!(parsed_obf.debuggable);
    assert_eq!(
        parsed_obf.permissions,
        vec!["android.permission.CAMERA".to_string()]
    );
}

#[test]
fn test_dex_parser_filters_framework_and_finds_jni() {
    let (dex, secret_idx) = build_synthetic_dex();
    assert!(is_dex_magic(&dex));
    assert!(!is_dex_magic(b"dex\n035\x01"));

    assert!(is_framework_class("Landroidx/core/Foo;"));
    assert!(is_framework_class("androidx.core.Foo"));
    assert!(is_framework_class("com.google.android.gms.Ads"));
    assert!(!is_framework_class("Lcom/ctf/ez/MainActivity;"));
    assert!(!is_framework_class("com.ctf.ez.MainActivity"));

    let info = parse_dex_rich(&dex, Some("com.google.ctf")).expect("DEX must parse");
    assert_eq!(info.version, "035");
    assert!(info.warnings.is_empty(), "unexpected DEX warnings: {:?}", info.warnings);

    let foo_cls = info
        .classes
        .iter()
        .find(|c| c.name == "androidx.core.Foo")
        .expect("androidx.core.Foo must be parsed");
    assert!(foo_cls.is_framework);

    let ads_cls = info
        .classes
        .iter()
        .find(|c| c.name == "com.google.android.gms.Ads")
        .expect("Ads class must be parsed");
    assert!(ads_cls.is_framework);

    let app_override_cls = info
        .classes
        .iter()
        .find(|c| c.name == "com.google.ctf.AppClass")
        .expect("AppClass must be parsed");
    assert!(
        !app_override_cls.is_framework,
        "app_package_hint 'com.google.ctf' must exempt matching package from framework filter"
    );

    let main_cls = info
        .classes
        .iter()
        .find(|c| c.name == "com.ctf.ez.MainActivity")
        .expect("MainActivity must be parsed");
    assert!(!main_cls.is_framework);

    assert_eq!(info.native_methods.len(), 1);
    assert_eq!(info.native_methods[0].name, "checkNative");
    assert_eq!(info.native_methods[0].class_name, "com.ctf.ez.MainActivity");
    assert!(info.native_methods[0].is_native);
    assert_eq!(info.native_methods[0].code_off, 0);

    let verify_method = main_cls
        .methods
        .iter()
        .find(|m| m.name == "verifyFlag")
        .expect("verifyFlag must exist");
    assert!(!verify_method.is_native);
    assert!(verify_method.code_off > 0);

    let insns = read_dex_method_insns(&dex, verify_method.code_off)
        .expect("read_dex_method_insns must read code_item");
    assert_eq!(insns, vec![0x001a, secret_idx, 0x1012, 0x000f]);

    let dis = disasm_dalvik_code(
        &insns,
        &info.strings,
        &info.types,
        &info.fields,
        &info.methods,
        40,
    );
    assert!(
        dis.cfg.refs_strings.iter().any(|s| s == "secret_flag_key"),
        "DEX string table must wire into Dalvik disasm: {:?}",
        dis.lines
    );
}

#[test]
fn test_streaming_zip_zipbomb_guard_and_multihop() {
    let class_bytes = build_minimal_java_class("Main");
    let class_comp = compress_to_vec(&class_bytes, 6);

    let zeros_64k = vec![0u8; 64 * 1024];
    let bomb_comp = compress_to_vec(&zeros_64k, 6);

    let inner_zip = build_zip(&[
        ZipBuildEntry {
            name: "Main.class",
            method: 8,
            comp_data: &class_comp,
            declared_uncomp_size: class_bytes.len() as u32,
        },
        ZipBuildEntry {
            name: "../escape.txt",
            method: 0,
            comp_data: b"pwn",
            declared_uncomp_size: 3,
        },
        ZipBuildEntry {
            name: "bomb.bin",
            method: 8,
            comp_data: &bomb_comp,
            // Lying header claims 512 bytes even though inflate emits 64 KiB
            declared_uncomp_size: 512,
        },
    ]);

    let outer_zip = build_zip(&[ZipBuildEntry {
        name: "inner.zip",
        method: 0,
        comp_data: &inner_zip,
        declared_uncomp_size: inner_zip.len() as u32,
    }]);

    let guard = TempFileGuard::new("outer.zip");
    fs::write(&guard.0, &outer_zip).expect("write temp outer.zip");

    // Top-level ZIP detection & streaming non-loading check
    assert_eq!(
        is_streaming_container_file(&guard.0).unwrap().as_deref(),
        Some("ZIP")
    );
    let top_res = resolve_target_payload(&guard.0, None, DEFAULT_MAX_INPUT_BYTES)
        .expect("top-level ZIP resolves as streaming container");
    assert_eq!(top_res.container_kind.as_deref(), Some("ZIP"));
    assert!(top_res.data.is_empty(), "streaming ZIP must not load archive into RAM");
    assert_eq!(top_res.source_file_path.as_deref(), Some(guard.0.as_path()));

    // 2-hop resolution inner.zip::Main.class
    let resolved = resolve_target_payload(
        &guard.0,
        Some("inner.zip::Main.class"),
        DEFAULT_MAX_INPUT_BYTES,
    )
    .expect("2-hop inner.zip::Main.class must resolve");
    assert_eq!(
        resolved.member_chain,
        vec!["inner.zip".to_string(), "Main.class".to_string()]
    );
    assert!(is_java_class(&resolved.data));
    let cls = parse_class_rich(&resolved.data).expect("resolved .class must parse");
    assert_eq!(cls.this_class, "Main");

    // Path traversal rejection via hop parser
    assert!(
        resolve_target_payload(
            &guard.0,
            Some("inner.zip::../escape.txt"),
            DEFAULT_MAX_INPUT_BYTES
        )
        .is_err()
    );

    // Direct streaming directory & zip-bomb bounded inflate guard
    let mut inner_cur = Cursor::new(inner_zip.as_slice());
    let entries = read_zip_directory_streaming(&mut inner_cur, inner_zip.len() as u64)
        .expect("read inner.zip directory");
    let escape_entry = entries.iter().find(|e| e.name == "../escape.txt").unwrap();
    assert!(escape_entry.unsafe_path);
    assert!(extract_zip_member_streaming(&mut inner_cur, escape_entry, 4096).is_err());

    let bomb_entry = entries.iter().find(|e| e.name == "bomb.bin").unwrap();
    let bomb_res = extract_zip_member_streaming(&mut inner_cur, bomb_entry, 1024);
    assert!(
        bomb_res.is_err(),
        "64 KiB deflate stream must be rejected at 1024-byte cap even if header lies"
    );

    // Also confirm PyInstaller pyi: / pyz: smoke check via resolve_target_payload
    let mut pyi_blob = vec![0u8; 32];
    let pkg_start = 32u64;
    let fake_mod = b"\x63\x00\x00\x00";
    let fake_comp = compress_to_vec_zlib(fake_mod, 6);
    let dpos = (pyi_blob.len() as u64 - pkg_start) as u32;
    pyi_blob.extend_from_slice(&fake_comp);
    let toc_pos = (pyi_blob.len() as u64 - pkg_start) as u32;
    let sl = 32u32;
    pyi_blob.extend_from_slice(&sl.to_be_bytes());
    pyi_blob.extend_from_slice(&dpos.to_be_bytes());
    pyi_blob.extend_from_slice(&(fake_comp.len() as u32).to_be_bytes());
    pyi_blob.extend_from_slice(&(fake_mod.len() as u32).to_be_bytes());
    pyi_blob.push(1);
    pyi_blob.push(b'x');
    pyi_blob.extend_from_slice(b"flag.txt");
    pyi_blob.resize(pyi_blob.len() + (sl as usize - 18 - 8), 0);
    let toc_len = (pyi_blob.len() as u64 - pkg_start) as u32 - toc_pos;
    let pkg_len = toc_pos + toc_len + 24;
    pyi_blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    pyi_blob.extend_from_slice(&pkg_len.to_be_bytes());
    pyi_blob.extend_from_slice(&toc_pos.to_be_bytes());
    pyi_blob.extend_from_slice(&toc_len.to_be_bytes());
    pyi_blob.extend_from_slice(&311u32.to_be_bytes());

    let pyi_guard = TempFileGuard::new("pyi.exe");
    fs::write(&pyi_guard.0, &pyi_blob).expect("write temp pyi.exe");
    assert_eq!(
        is_streaming_container_file(&pyi_guard.0).unwrap().as_deref(),
        Some("PyInstaller")
    );
    let pyi_res =
        resolve_target_payload(&pyi_guard.0, Some("pyi:flag.txt"), DEFAULT_MAX_INPUT_BYTES)
            .expect("pyi:flag.txt must resolve");
    assert_eq!(pyi_res.data, fake_mod);

    // 3-hop resolution succeeds, 4-hop rejected, missing member shows samples
    let lvl3_zip = build_zip(&[ZipBuildEntry {
        name: "secret.txt",
        method: 0,
        comp_data: b"flag{3hop}",
        declared_uncomp_size: 10,
    }]);
    let lvl2_zip = build_zip(&[ZipBuildEntry {
        name: "lvl3.zip",
        method: 0,
        comp_data: &lvl3_zip,
        declared_uncomp_size: lvl3_zip.len() as u32,
    }]);
    let lvl1_zip = build_zip(&[ZipBuildEntry {
        name: "lvl2.zip",
        method: 0,
        comp_data: &lvl2_zip,
        declared_uncomp_size: lvl2_zip.len() as u32,
    }]);
    let hop3_guard = TempFileGuard::new("hop3.zip");
    fs::write(&hop3_guard.0, &lvl1_zip).expect("write hop3.zip");

    let hop3_res = resolve_target_payload(
        &hop3_guard.0,
        Some("lvl2.zip::lvl3.zip::secret.txt"),
        DEFAULT_MAX_INPUT_BYTES,
    )
    .expect("3-hop chain must succeed");
    assert_eq!(hop3_res.data, b"flag{3hop}");
    assert!(
        resolve_target_payload(
            &hop3_guard.0,
            Some("lvl2.zip::lvl3.zip::secret.txt::extra"),
            DEFAULT_MAX_INPUT_BYTES
        )
        .is_err()
    );
    let miss_err = resolve_target_payload(
        &hop3_guard.0,
        Some("missing_entry.bin"),
        DEFAULT_MAX_INPUT_BYTES,
    )
    .unwrap_err();
    assert!(miss_err.contains("lvl2.zip"), "missing error must include sample entries: {}", miss_err);

    // Synthetic Fat Mach-O slice:<arch> check
    let mut fat = Vec::new();
    fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2
    // slice 0: x86_64 at offset 0x100, size 16
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&0x100u32.to_be_bytes());
    fat.extend_from_slice(&16u32.to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    // slice 1: arm64 at offset 0x200, size 8
    fat.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&0x200u32.to_be_bytes());
    fat.extend_from_slice(&8u32.to_be_bytes());
    fat.extend_from_slice(&14u32.to_be_bytes());
    fat.resize(0x208, 0);
    fat[0x100..0x110].copy_from_slice(b"X86_64_SLICE_DAT");
    fat[0x200..0x208].copy_from_slice(b"ARM64_OK");

    let fat_guard = TempFileGuard::new("fat.bin");
    fs::write(&fat_guard.0, &fat).expect("write fat.bin");
    let fat_top = resolve_target_payload(&fat_guard.0, None, DEFAULT_MAX_INPUT_BYTES).unwrap();
    assert_eq!(fat_top.container_kind, None);
    assert_eq!(fat_top.data.len(), fat.len());
    let arm_res = resolve_target_payload(&fat_guard.0, Some("slice:arm64"), DEFAULT_MAX_INPUT_BYTES)
        .expect("slice:arm64 must resolve");
    assert_eq!(arm_res.data, b"ARM64_OK");
}

#[test]
fn test_multidex_budget_graceful_degradation() {
    let dex1 = vec![b'1'; 1000];
    let dex2 = vec![b'2'; 1000];
    let dex3 = vec![b'3'; 1000];

    // Intentionally place classes3.dex before classes2.dex to verify numeric ordering
    let apk_bytes = build_zip(&[
        ZipBuildEntry {
            name: "AndroidManifest.xml",
            method: 0,
            comp_data: b"axml",
            declared_uncomp_size: 4,
        },
        ZipBuildEntry {
            name: "classes3.dex",
            method: 0,
            comp_data: &dex3,
            declared_uncomp_size: dex3.len() as u32,
        },
        ZipBuildEntry {
            name: "classes.dex",
            method: 0,
            comp_data: &dex1,
            declared_uncomp_size: dex1.len() as u32,
        },
        ZipBuildEntry {
            name: "classes2.dex",
            method: 0,
            comp_data: &dex2,
            declared_uncomp_size: dex2.len() as u32,
        },
    ]);

    let mut cur = Cursor::new(apk_bytes.as_slice());
    let entries = read_zip_directory_streaming(&mut cur, apk_bytes.len() as u64)
        .expect("read APK directory");

    let (dexes, warnings) = extract_apk_dex_files_budgeted(&mut cur, &entries, 2200);
    assert_eq!(dexes.len(), 2, "must fit first 2 DEXes within 2200-byte budget");
    assert_eq!(dexes[0].0, "classes.dex");
    assert_eq!(dexes[0].1, dex1);
    assert_eq!(dexes[1].0, "classes2.dex");
    assert_eq!(dexes[1].1, dex2);
    assert!(
        !warnings.is_empty(),
        "must record graceful degradation warning instead of error when 3rd DEX exceeds budget"
    );
}

#[test]
fn test_jar_manifest_and_apk_packer_detection() {
    let manifest_raw = b"Manifest-Version: 1.0\r\n\
Created-By: 17.0.9\r\n\
Main-Class: com.ctf.example.verylongpackagename.MainEntr\r\n yPoint\r\n\
Class-Path: lib/one.jar lib/tw\r\n o.jar\r\n\
\r\n\
Name: com/ctf/example/Other.class\r\n\
SHA-256-Digest: deadbeef\r\n";

    let (main_class, attrs) = parse_jar_manifest(manifest_raw);
    assert_eq!(
        main_class.as_deref(),
        Some("com.ctf.example.verylongpackagename.MainEntryPoint")
    );
    assert!(attrs
        .iter()
        .any(|(k, v)| k == "Class-Path" && v == "lib/one.jar lib/two.jar"));
    assert!(attrs
        .iter()
        .any(|(k, v)| k == "Created-By" && v == "17.0.9"));

    let make_entry = |name: &str| ZipEntryMeta {
        name: name.to_string(),
        local_header_off: 0,
        compressed_size: 16,
        uncompressed_size: 16,
        method: 0,
        encrypted: false,
        unsafe_path: false,
    };

    let entries = vec![
        make_entry("lib/arm64-v8a/libjiagu_a64.so"),
        make_entry("lib/armeabi-v7a/libSecShell.so"),
        make_entry("lib/arm64-v8a/libDexHelper.so"),
        make_entry("lib/arm64-v8a/libexecmain.so"),
        make_entry("lib/armeabi-v7a/libshella-4.1.so"),
        make_entry("lib/arm64-v8a/libtup.so"),
        make_entry("lib/arm64-v8a/libddog.so"),
        make_entry("lib/arm64-v8a/libbaiduprotect.so"),
        make_entry("lib/arm64-v8a/libmobisec.so"),
    ];
    let packers = detect_apk_packers(&entries);
    for expected in [
        "360 Jiagu",
        "Bangcle/SecNeo",
        "Ijiami",
        "Tencent Legu",
        "Naga",
        "Baidu",
        "Ali",
    ] {
        assert!(
            packers.iter().any(|p| p.contains(expected)),
            "missing packer '{}' in {:?}",
            expected,
            packers
        );
    }
}

#[test]
fn test_dex_and_axml_string_aliasing_budget_guard() {
    // 1. DEX aliased string_ids amplification (5000 * 4096 = 20 MiB > 16 MiB budget)
    let alias_count = 5000usize;
    let header_size = 112usize;
    let string_ids_off = header_size;
    let class_defs_off = string_ids_off + alias_count * 4;
    let str_data_off = class_defs_off;
    let mut dex = vec![0u8; str_data_off];
    let payload_off = dex.len() as u32;
    write_uleb128(&mut dex, 4096);
    dex.extend(std::iter::repeat(b'A').take(4096));
    dex.push(0);

    // Also test oversized class_data_item field count abort warning
    let bad_cdata_off = dex.len() as u32;
    write_uleb128(&mut dex, 100_000); // sf_cnt > MAX_DEX_CLASS_ITEMS
    write_uleb128(&mut dex, 0);
    write_uleb128(&mut dex, 0);
    write_uleb128(&mut dex, 0);

    let class_defs_off = dex.len();
    dex.resize(class_defs_off + 32, 0);
    dex[class_defs_off + 8..class_defs_off + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    dex[class_defs_off + 24..class_defs_off + 28].copy_from_slice(&bad_cdata_off.to_le_bytes());

    let file_size = dex.len() as u32;
    dex[0..8].copy_from_slice(b"dex\n035\0");
    dex[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
    dex[0x24..0x28].copy_from_slice(&(header_size as u32).to_le_bytes());
    dex[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    dex[0x38..0x3c].copy_from_slice(&(alias_count as u32).to_le_bytes());
    dex[0x3c..0x40].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
    dex[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
    dex[0x64..0x68].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
    for i in 0..alias_count {
        let p = string_ids_off + i * 4;
        dex[p..p + 4].copy_from_slice(&payload_off.to_le_bytes());
    }

    let dex_info = parse_dex_rich(&dex, None).expect("aliased DEX must parse gracefully");
    assert!(
        dex_info.strings.len() < alias_count,
        "aliased DEX string pool must truncate at 16 MiB budget: len={}",
        dex_info.strings.len()
    );
    let total_dex_bytes: usize = dex_info.strings.iter().map(String::len).sum();
    assert!(total_dex_bytes <= 16 * 1024 * 1024);
    assert!(
        dex_info.warnings.iter().any(|w| w.contains("budget")),
        "expected budget warning in {:?}",
        dex_info.warnings
    );
    assert!(
        dex_info
            .warnings
            .iter()
            .any(|w| w.contains("class_data_item counts exceed safety cap")),
        "expected class_data_item cap warning in {:?}",
        dex_info.warnings
    );

    // 2. AXML aliased UTF-8 string pool amplification (5000 * 4096 = 20 MiB > 16 MiB budget)
    let axml_header_size = 28u16;
    let strings_start = (axml_header_size as usize) + alias_count * 4;
    let mut str_blob = Vec::new();
    encode_axml_utf8_len(&mut str_blob, 4096);
    encode_axml_utf8_len(&mut str_blob, 4096);
    str_blob.extend(std::iter::repeat(b'B').take(4096));
    str_blob.push(0);
    while str_blob.len() % 4 != 0 {
        str_blob.push(0);
    }
    let pool_size = strings_start + str_blob.len();
    let mut pool = Vec::with_capacity(pool_size);
    pool.extend_from_slice(&0x0001u16.to_le_bytes());
    pool.extend_from_slice(&axml_header_size.to_le_bytes());
    pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
    pool.extend_from_slice(&(alias_count as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF8_FLAG
    pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..alias_count {
        pool.extend_from_slice(&0u32.to_le_bytes());
    }
    pool.extend_from_slice(&str_blob);
    let axml_doc = wrap_axml_document(&pool);

    let axml_res = parse_axml(&axml_doc).expect("aliased AXML must parse gracefully");
    assert!(
        axml_res.warnings.iter().any(|w| w.contains("budget")),
        "expected AXML string budget warning in {:?}",
        axml_res.warnings
    );
}

#[test]
fn test_zip64_locator_overflow_and_truncated_extra_guard() {
    // 1. ZIP64 locator with z64_off = u64::MAX - 10 must not overflow or panic
    let mut overflow_zip = Vec::new();
    // 20-byte ZIP64 EOCD Locator right before EOCD
    overflow_zip.extend_from_slice(b"PK\x06\x07");
    overflow_zip.extend_from_slice(&0u32.to_le_bytes());
    overflow_zip.extend_from_slice(&(u64::MAX - 10).to_le_bytes());
    overflow_zip.extend_from_slice(&1u32.to_le_bytes());
    // 22-byte EOCD with sentinel 0xFFFF / 0xFFFF_FFFF
    overflow_zip.extend_from_slice(b"PK\x05\x06");
    overflow_zip.extend_from_slice(&0u16.to_le_bytes());
    overflow_zip.extend_from_slice(&0u16.to_le_bytes());
    overflow_zip.extend_from_slice(&0xFFFFu16.to_le_bytes());
    overflow_zip.extend_from_slice(&0xFFFFu16.to_le_bytes());
    overflow_zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    overflow_zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    overflow_zip.extend_from_slice(&0u16.to_le_bytes());

    let mut cur1 = Cursor::new(overflow_zip.as_slice());
    let res1 = read_zip_directory_streaming(&mut cur1, overflow_zip.len() as u64);
    assert!(
        res1.is_err(),
        "overflowing ZIP64 locator + sentinel CD offset must fail cleanly"
    );

    // 2. Truncated ZIP64 extra field (header_id=0x0001, data_len=4) with sentinel uncomp_size
    let mut trunc_zip = Vec::new();
    let cd_off = trunc_zip.len() as u32;
    let name = b"short.bin";
    let extra = [0x01u8, 0x00, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44]; // only 4 bytes, not 8!
    trunc_zip.extend_from_slice(b"PK\x01\x02");
    trunc_zip.extend_from_slice(&20u16.to_le_bytes());
    trunc_zip.extend_from_slice(&20u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u32.to_le_bytes());
    trunc_zip.extend_from_slice(&10u32.to_le_bytes()); // compressed_size
    trunc_zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // sentinel uncompressed_size
    trunc_zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    trunc_zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u32.to_le_bytes());
    trunc_zip.extend_from_slice(&0u32.to_le_bytes());
    trunc_zip.extend_from_slice(name);
    trunc_zip.extend_from_slice(&extra);
    let cd_size = (trunc_zip.len() as u32) - cd_off;

    trunc_zip.extend_from_slice(b"PK\x05\x06");
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());
    trunc_zip.extend_from_slice(&1u16.to_le_bytes());
    trunc_zip.extend_from_slice(&1u16.to_le_bytes());
    trunc_zip.extend_from_slice(&cd_size.to_le_bytes());
    trunc_zip.extend_from_slice(&cd_off.to_le_bytes());
    trunc_zip.extend_from_slice(&0u16.to_le_bytes());

    let mut cur2 = Cursor::new(trunc_zip.as_slice());
    let entries2 = read_zip_directory_streaming(&mut cur2, trunc_zip.len() as u64)
        .expect("truncated ZIP64 extra field must not panic");
    assert_eq!(entries2.len(), 1);
    assert_eq!(entries2[0].uncompressed_size, 0xFFFF_FFFF);
}

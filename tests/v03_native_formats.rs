use edgetools_revkit2_rs::formats::native::{
    classify_import, is_fat_macho, list_fat_slices, offset_to_va, parse_native_rich, va_to_offset,
};
use edgetools_revkit2_rs::formats::wasm::{parse_wasm, parse_wasm_rich};

fn push_u16_le(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64_le(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_be(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u64_be(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_leb_u32(buf: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb_i32(buf: &mut Vec<u8>, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if done {
            buf.push(b);
            break;
        } else {
            buf.push(b | 0x80);
        }
    }
}

fn wasm_section(sec_id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![sec_id];
    push_leb_u32(&mut out, payload.len() as u32);
    out.extend_from_slice(payload);
    out
}

#[test]
fn test_pe_coff_symtab_long_section_names_and_pdata() {
    // Build minimal PE32+ (x86_64) with 3 sections: .text, /4 (".debug_info"), .pdata
    // Layout:
    //   0x000..0x080: DOS header + stub
    //   0x080..0x188: NT Headers 64 (4 + 20 + 240 = 264 bytes)
    //   0x188..0x200: 3 Section headers (120 bytes)
    //   0x200..0x400: .text (RVA 0x1000, size 0x200)
    //   0x400..0x600: /4 -> .debug_info (RVA 0x2000, size 0x200)
    //   0x600..0x800: .pdata (RVA 0x3000, size 0x200)
    //   0x800..0x824: COFF Symbol Table (2 symbols * 18 bytes = 36 bytes)
    //   0x824..0x847: COFF String Table (4-byte len + ".debug_info\0" + "__mingw_CRTStartup\0")
    let mut pe = vec![0u8; 0x800];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // NT Signature + FileHeader
    let nt = 0x80usize;
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes()); // NumberOfSections
    pe[coff + 8..coff + 12].copy_from_slice(&0x800u32.to_le_bytes()); // PointerToSymbolTable
    pe[coff + 12..coff + 16].copy_from_slice(&2u32.to_le_bytes()); // NumberOfSymbols
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // OptionalHeader64 (starts at coff + 20 = 0x98)
    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    pe[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    pe[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes()); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TS_AWARE
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // DataDirectory[3] (Exception Table -> .pdata at RVA 0x3000, size 12)
    let dd = opt + 112;
    pe[dd + 3 * 8..dd + 3 * 8 + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[dd + 3 * 8 + 4..dd + 3 * 8 + 8].copy_from_slice(&12u32.to_le_bytes());

    // Section headers start at 0x188
    let sec0 = opt + 240;
    // .text
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CNT_CODE | MEM_EXECUTE | MEM_READ

    // /4 -> ".debug_info"
    let sec1 = sec0 + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b"/4\0\0\0\0\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x40u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0x4200_0040u32.to_le_bytes()); // CNT_INITIALIZED_DATA | MEM_DISCARDABLE | MEM_READ

    // .pdata
    let sec2 = sec0 + 80;
    pe[sec2..sec2 + 8].copy_from_slice(b".pdata\0\0");
    pe[sec2 + 8..sec2 + 12].copy_from_slice(&12u32.to_le_bytes());
    pe[sec2 + 12..sec2 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[sec2 + 16..sec2 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec2 + 20..sec2 + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[sec2 + 36..sec2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    // Put some code in .text & .debug_info & RUNTIME_FUNCTION in .pdata
    pe[0x220..0x224].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    pe[0x400..0x408].copy_from_slice(b"DWARFv04");
    pe[0x600..0x604].copy_from_slice(&0x1020u32.to_le_bytes()); // BeginAddress RVA
    pe[0x604..0x608].copy_from_slice(&0x1050u32.to_le_bytes()); // EndAddress RVA
    pe[0x608..0x60c].copy_from_slice(&0x2000u32.to_le_bytes()); // UnwindInfo

    // COFF Symbol 0: "main" (inline short name, section 1, value 0x20, DTYPE_FUNCTION=0x20, EXTERNAL=2)
    pe.extend_from_slice(b"main\0\0\0\0");
    push_u32_le(&mut pe, 0x20);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2); // IMAGE_SYM_CLASS_EXTERNAL
    pe.push(0); // aux count

    // COFF Symbol 1: "__mingw_CRTStartup" (long name in string table at offset 16)
    push_u32_le(&mut pe, 0);
    push_u32_le(&mut pe, 16);
    push_u32_le(&mut pe, 0x00);
    push_u16_le(&mut pe, 1);
    push_u16_le(&mut pe, 0x20);
    pe.push(2);
    pe.push(0);

    // COFF String Table at 0x824
    let mut strtab = Vec::new();
    let total_strtab_len = 4u32 + 12u32 + 19u32; // ".debug_info\0" (12) + "__mingw_CRTStartup\0" (19)
    push_u32_le(&mut strtab, total_strtab_len);
    strtab.extend_from_slice(b".debug_info\0");
    strtab.extend_from_slice(b"__mingw_CRTStartup\0");
    pe.extend_from_slice(&strtab);

    let info = parse_native_rich(&pe).expect("parse PE32+");
    assert_eq!(info.format, "PE32+");
    assert_eq!(info.arch, "x86_64");
    assert_eq!(info.bitness, 64);
    assert!(info.little_endian);
    assert_eq!(info.subsystem.as_deref(), Some("console"));
    assert_eq!(info.image_base, 0x1_4000_0000);
    assert_eq!(info.entry_rva, 0x1000);
    assert_eq!(info.entry_va, 0x1_4000_1000);
    assert_eq!(info.entry_off, Some(0x200));

    let dbg_sec = info
        .sections
        .iter()
        .find(|s| s.name == ".debug_info")
        .expect("resolved /4 to .debug_info");
    assert!(dbg_sec.is_debug);
    assert!(info.has_dwarf);
    assert!(!info.stripped);

    let text_sec = info.sections.iter().find(|s| s.name == ".text").unwrap();
    assert!(text_sec.is_code);
    assert!(!text_sec.is_debug);

    let main_sym = info
        .symbols
        .iter()
        .find(|s| s.name == "main")
        .expect("main symbol");
    assert_eq!(main_sym.va, 0x1_4000_1020);
    assert_eq!(main_sym.rva, 0x1020);
    assert_eq!(main_sym.offset, Some(0x220));
    assert_eq!(main_sym.kind, "func");
    assert!(main_sym.is_user);

    let crt_sym = info
        .symbols
        .iter()
        .find(|s| s.name == "__mingw_CRTStartup")
        .expect("crt symbol");
    assert!(!crt_sym.is_user);

    assert_eq!(info.overlay, None, "COFF symtab+strtab must not be overlay");
    assert_eq!(
        info.pdata_functions,
        vec![(0x1_4000_1020, 0x1_4000_1050)]
    );
    assert_eq!(va_to_offset(&info, 0x1_4000_1020), Some(0x220));
    assert_eq!(offset_to_va(&info, 0x220), Some(0x1_4000_1020));

    // Also verify CRT import classification helper
    assert_eq!(
        classify_import("KERNEL32.dll", "VirtualProtect", true),
        ("process_mem".to_string(), true)
    );
    assert_eq!(
        classify_import("KERNEL32.dll", "VirtualProtect", false),
        ("process_mem".to_string(), false)
    );
    assert_eq!(
        classify_import("KERNEL32.dll", "IsDebuggerPresent", true),
        ("anti_debug".to_string(), false)
    );
}

#[test]
fn test_pe_dotnet_clr_header_and_us_strings() {
    // Build minimal PE32 with CLR DataDirectory[14] -> ImageCor20Header -> BSJB metadata -> #US stream
    let mut pe = vec![0u8; 0x600];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let nt = 0x80usize;
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
    pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes()); // OptionalHeader32 + 16 DDs = 96 + 128
    pe[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // ImageBase
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // console
    pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Build CLR COR20 + BSJB inside .text at file offset 0x200 (RVA 0x1000)
    let mut bsjb = Vec::new();
    bsjb.extend_from_slice(b"BSJB");
    push_u16_le(&mut bsjb, 1);
    push_u16_le(&mut bsjb, 1);
    push_u32_le(&mut bsjb, 0);
    push_u32_le(&mut bsjb, 12); // version string len padded to 4
    bsjb.extend_from_slice(b"v4.0.30319\0\0");
    push_u16_le(&mut bsjb, 0); // flags
    push_u16_le(&mut bsjb, 2); // 2 streams: #Strings and #US

    // Build stream payloads first
    let strings_stream = b"\0<Module>\0SecretApp.dll\0".to_vec();
    let utf16_secret: Vec<u8> = "SecretToken"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let mut us_stream = vec![0u8]; // index 0 empty
    us_stream.push((utf16_secret.len() + 1) as u8);
    us_stream.extend_from_slice(&utf16_secret);
    us_stream.push(0x00); // terminal flag

    // Stream headers size:
    // "#Strings\0" (9 -> 12 bytes) + 8 = 20 bytes
    // "#US\0" (4 bytes) + 8 = 12 bytes
    let headers_end = bsjb.len() + 20 + 12;
    let strings_off = headers_end as u32;
    let us_off = strings_off + strings_stream.len() as u32;

    push_u32_le(&mut bsjb, strings_off);
    push_u32_le(&mut bsjb, strings_stream.len() as u32);
    bsjb.extend_from_slice(b"#Strings\0\0\0\0");

    push_u32_le(&mut bsjb, us_off);
    push_u32_le(&mut bsjb, us_stream.len() as u32);
    bsjb.extend_from_slice(b"#US\0");

    bsjb.extend_from_slice(&strings_stream);
    bsjb.extend_from_slice(&us_stream);

    // DataDirectory[14] (COM_DESCRIPTOR) at opt + 96 + 14*8 -> RVA 0x1000, size 72
    let dd14 = opt + 96 + 14 * 8;
    pe[dd14..dd14 + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[dd14 + 4..dd14 + 8].copy_from_slice(&72u32.to_le_bytes());

    // Section .text
    let sec0 = opt + 224;
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // Write ImageCor20Header at 0x200 (RVA 0x1000), Metadata at RVA 0x1048 (offset 0x248)
    pe[0x200..0x204].copy_from_slice(&72u32.to_le_bytes()); // cb
    pe[0x204..0x206].copy_from_slice(&2u16.to_le_bytes());
    pe[0x206..0x208].copy_from_slice(&5u16.to_le_bytes());
    pe[0x208..0x20c].copy_from_slice(&0x1048u32.to_le_bytes()); // MetaData RVA
    pe[0x20c..0x210].copy_from_slice(&(bsjb.len() as u32).to_le_bytes()); // MetaData Size
    pe[0x248..0x248 + bsjb.len()].copy_from_slice(&bsjb);

    let info = parse_native_rich(&pe).expect("parse .NET PE");
    let dn = info.dot_net.expect("DotNetInfo detected");
    assert_eq!(dn.runtime_version, "v4.0.30319");
    assert_eq!(dn.assembly_name.as_deref(), Some("SecretApp.dll"));
    assert!(
        dn.user_strings.iter().any(|s| s == "SecretToken"),
        "expected SecretToken in {:?}",
        dn.user_strings
    );
}

#[test]
fn test_elf64_symtab_va_size_and_plt_mapping() {
    // Build minimal ELF64 LE (ET_EXEC, x86_64):
    //   0x000..0x040: Elf64_Ehdr
    //   0x040..0x0e8: 3 Elf64_Phdr (PT_LOAD, PT_INTERP, PT_GNU_STACK) (3 * 56 = 168 bytes)
    //   0x100..0x120: .interp ("/lib64/ld-linux-x86-64.so.2\0")
    //   0x120..0x140: .plt (VA 0x401000, 32 bytes: 16B PLT[0] + 16B stub at 0x401010 -> jmp [rip+disp] to GOT 0x404018)
    //   0x140..0x180: .text (VA 0x401100, 64 bytes)
    //   0x180..0x1a0: .got.plt (VA 0x404000, 32 bytes)
    //   0x1a0..0x1b0: .dynstr ("\0puts\0libc.so.6\0")
    //   0x1b0..0x1e0: .dynsym (2 Elf64_Sym * 24 = 48 bytes)
    //   0x1e0..0x1f8: .rela.plt (1 Elf64_Rela * 24 = 24 bytes)
    //   0x1f8..0x220: .strtab ("\0main\0__libc_start_main\0")
    //   0x220..0x268: .symtab (3 Elf64_Sym * 24 = 72 bytes)
    //   0x268..0x2d0: .shstrtab
    //   0x2d0..0x590: 11 Elf64_Shdr (11 * 64 = 704 bytes)
    let mut elf = vec![0u8; 0x600];

    let interp_bytes = b"/lib64/ld-linux-x86-64.so.2\0";
    elf[0x100..0x100 + interp_bytes.len()].copy_from_slice(interp_bytes);

    // .plt at 0x120 (VA 0x401000): PLT[0] NOPs, PLT[1] at 0x401010 = jmp qword ptr [rip + disp32] -> 0x404018
    // insn at 0x401010 is 6 bytes (next rip = 0x401016). disp32 = 0x404018 - 0x401016 = 0x3002
    elf[0x130..0x132].copy_from_slice(&[0xff, 0x25]);
    elf[0x132..0x136].copy_from_slice(&0x3002i32.to_le_bytes());

    // .text at 0x140 (VA 0x401100)
    elf[0x140..0x144].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);

    // .dynstr at 0x1a0
    let dynstr = b"\0puts\0libc.so.6\0";
    elf[0x1a0..0x1a0 + dynstr.len()].copy_from_slice(dynstr);

    // .dynsym at 0x1b0: sym 0 null, sym 1 = puts (st_name=1, STB_GLOBAL|STT_FUNC=0x12, shndx=0)
    let dynsym1 = 0x1b0 + 24;
    elf[dynsym1..dynsym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[dynsym1 + 4] = 0x12;

    // .rela.plt at 0x1e0: r_offset=0x404018, r_info=(1<<32)|7, r_addend=0
    elf[0x1e0..0x1e8].copy_from_slice(&0x404018u64.to_le_bytes());
    elf[0x1e8..0x1f0].copy_from_slice(&((1u64 << 32) | 7u64).to_le_bytes());

    // .strtab at 0x1f8
    let strtab = b"\0main\0__libc_start_main\0";
    elf[0x1f8..0x1f8 + strtab.len()].copy_from_slice(strtab);

    // .symtab at 0x220: sym 0 null, sym 1 = main (VA 0x401100, size 48), sym 2 = __libc_start_main (VA 0x401130, size 16)
    let sym1 = 0x220 + 24;
    elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sym1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    elf[sym1 + 6..sym1 + 8].copy_from_slice(&3u16.to_le_bytes()); // .text
    elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x401100u64.to_le_bytes());
    elf[sym1 + 16..sym1 + 24].copy_from_slice(&48u64.to_le_bytes());

    let sym2 = 0x220 + 48;
    elf[sym2..sym2 + 4].copy_from_slice(&6u32.to_le_bytes());
    elf[sym2 + 4] = 0x12;
    elf[sym2 + 6..sym2 + 8].copy_from_slice(&3u16.to_le_bytes());
    elf[sym2 + 8..sym2 + 16].copy_from_slice(&0x401130u64.to_le_bytes());
    elf[sym2 + 16..sym2 + 24].copy_from_slice(&16u64.to_le_bytes());

    // .shstrtab at 0x268
    let shstr = b"\0.shstrtab\0.interp\0.text\0.plt\0.got.plt\0.dynstr\0.dynsym\0.rela.plt\0.strtab\0.symtab\0";
    elf[0x268..0x268 + shstr.len()].copy_from_slice(shstr);
    let name_off = |target: &[u8]| -> u32 {
        let mut needle = Vec::with_capacity(target.len() + 2);
        needle.push(0);
        needle.extend_from_slice(target);
        needle.push(0);
        shstr
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .map(|p| (p + 1) as u32)
            .unwrap()
    };

    // Elf64_Ehdr
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x401100u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    let shoff = 0x2d0usize;
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&11u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

    // Phdr 0: PT_LOAD (vaddr 0x400000, offset 0, filesz 0x600)
    let p0 = 0x40;
    elf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[p0 + 16..p0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[p0 + 24..p0 + 32].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[p0 + 32..p0 + 40].copy_from_slice(&0x600u64.to_le_bytes());
    elf[p0 + 40..p0 + 48].copy_from_slice(&0x5000u64.to_le_bytes());

    // Phdr 1: PT_INTERP (offset 0x100, filesz 28)
    let p1 = 0x40 + 56;
    elf[p1..p1 + 4].copy_from_slice(&3u32.to_le_bytes());
    elf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
    elf[p1 + 8..p1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
    elf[p1 + 16..p1 + 24].copy_from_slice(&0x400100u64.to_le_bytes());
    elf[p1 + 32..p1 + 40].copy_from_slice(&(interp_bytes.len() as u64).to_le_bytes());

    // Phdr 2: PT_GNU_STACK (RW, no X)
    let p2 = 0x40 + 112;
    elf[p2..p2 + 4].copy_from_slice(&0x6474e551u32.to_le_bytes());
    elf[p2 + 4..p2 + 8].copy_from_slice(&6u32.to_le_bytes());

    // Helper to write Shdr
    let write_sh = |buf: &mut [u8],
                    idx: usize,
                    name: &[u8],
                    sh_type: u32,
                    flags: u64,
                    addr: u64,
                    off: u64,
                    size: u64,
                    link: u32,
                    info: u32,
                    entsize: u64| {
        let o = shoff + idx * 64;
        buf[o..o + 4].copy_from_slice(&name_off(name).to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
        buf[o + 40..o + 44].copy_from_slice(&link.to_le_bytes());
        buf[o + 44..o + 48].copy_from_slice(&info.to_le_bytes());
        buf[o + 48..o + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[o + 56..o + 64].copy_from_slice(&entsize.to_le_bytes());
    };

    write_sh(&mut elf, 1, b".shstrtab", 3, 0, 0, 0x268, shstr.len() as u64, 0, 0, 0);
    write_sh(&mut elf, 2, b".interp", 1, 2, 0x400100, 0x100, interp_bytes.len() as u64, 0, 0, 0);
    write_sh(&mut elf, 3, b".text", 1, 6, 0x401100, 0x140, 0x40, 0, 0, 0);
    write_sh(&mut elf, 4, b".plt", 1, 6, 0x401000, 0x120, 32, 0, 0, 16);
    write_sh(&mut elf, 5, b".got.plt", 1, 3, 0x404000, 0x180, 32, 0, 0, 8);
    write_sh(&mut elf, 6, b".dynstr", 3, 2, 0x4001a0, 0x1a0, dynstr.len() as u64, 0, 0, 0);
    write_sh(&mut elf, 7, b".dynsym", 11, 2, 0x4001b0, 0x1b0, 48, 6, 1, 24);
    write_sh(&mut elf, 8, b".rela.plt", 4, 2, 0x4001e0, 0x1e0, 24, 7, 5, 24);
    write_sh(&mut elf, 9, b".strtab", 3, 0, 0, 0x1f8, strtab.len() as u64, 0, 0, 0);
    write_sh(&mut elf, 10, b".symtab", 2, 0, 0, 0x220, 72, 9, 1, 24);

    let info = parse_native_rich(&elf).expect("parse ELF64");
    assert_eq!(info.format, "ELF64");
    assert_eq!(info.arch, "x86_64");
    assert_eq!(info.bitness, 64);
    assert!(info.little_endian);
    assert_eq!(info.interp.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
    assert!(!info.stripped);

    let main_sym = info
        .symbols
        .iter()
        .find(|s| s.name == "main")
        .expect("ELF main symbol");
    assert_eq!(main_sym.va, 0x401100);
    assert_eq!(main_sym.size, 48);
    assert_eq!(main_sym.offset, Some(0x140));
    assert_eq!(main_sym.kind, "func");
    assert!(main_sym.is_user);

    let crt_sym = info
        .symbols
        .iter()
        .find(|s| s.name == "__libc_start_main")
        .expect("libc_start_main");
    assert!(!crt_sym.is_user);

    assert!(
        info.plt_stubs.contains(&(0x401010, "puts".to_string())),
        "expected (0x401010, puts) in {:?}",
        info.plt_stubs
    );
    assert!(info.mitigations.contains(&("nx".to_string(), true)));

    // Unmapped non-ALLOC sections (s.va == 0 like .shstrtab/.symtab) must NOT hijack VA=0 or low VA lookups
    assert_eq!(va_to_offset(&info, 0), None);
    assert_eq!(va_to_offset(&info, 0x10), None);
    assert_eq!(va_to_offset(&info, 0x401100), Some(0x140));
    assert_eq!(offset_to_va(&info, 0x268), None);
}

fn build_minimal_macho64(cputype: u32, dylib_path: &str) -> Vec<u8> {
    // Header (32) + LC_SEGMENT_64 (72 + 80 = 152) + LC_MAIN (24) + LC_LOAD_DYLIB (24 + aligned str)
    let mut dylib_cmd = Vec::new();
    let dylib_str_len = dylib_path.len() + 1;
    let dylib_cmd_size = (24 + dylib_str_len + 7) & !7;
    push_u32_le(&mut dylib_cmd, 0x0c); // LC_LOAD_DYLIB
    push_u32_le(&mut dylib_cmd, dylib_cmd_size as u32);
    push_u32_le(&mut dylib_cmd, 24); // name offset
    push_u32_le(&mut dylib_cmd, 0); // timestamp
    push_u32_le(&mut dylib_cmd, 0x10000); // current version
    push_u32_le(&mut dylib_cmd, 0x10000); // compat version
    dylib_cmd.extend_from_slice(dylib_path.as_bytes());
    dylib_cmd.resize(dylib_cmd_size, 0);

    let sizeofcmds = 152 + 24 + dylib_cmd_size;
    let total_size = 0x500usize;
    let mut m = vec![0u8; total_size];

    // MachHeader64 LE
    push_u32_be(&mut m[0..4].try_into().unwrap(), 0); // overwrite below
    m[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64 in LE
    m[4..8].copy_from_slice(&cputype.to_le_bytes());
    m[8..12].copy_from_slice(&3u32.to_le_bytes()); // cpusubtype
    m[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    m[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
    m[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    m[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE

    // Cmd 0: LC_SEGMENT_64 __TEXT with 1 section __text
    let s = 32usize;
    m[s..s + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    m[s + 4..s + 8].copy_from_slice(&152u32.to_le_bytes());
    m[s + 8..s + 14].copy_from_slice(b"__TEXT");
    m[s + 24..s + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    m[s + 32..s + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // vmsize
    m[s + 40..s + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    m[s + 48..s + 56].copy_from_slice(&(total_size as u64).to_le_bytes()); // filesize
    m[s + 56..s + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot
    m[s + 60..s + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot r-x
    m[s + 64..s + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

    // Section64 __text at s + 72
    let sc = s + 72;
    m[sc..sc + 6].copy_from_slice(b"__text");
    m[sc + 16..sc + 22].copy_from_slice(b"__TEXT");
    m[sc + 32..sc + 40].copy_from_slice(&0x1_0000_0400u64.to_le_bytes()); // addr
    m[sc + 40..sc + 48].copy_from_slice(&16u64.to_le_bytes()); // size
    m[sc + 48..sc + 52].copy_from_slice(&0x400u32.to_le_bytes()); // offset
    m[sc + 52..sc + 56].copy_from_slice(&2u32.to_le_bytes()); // align 4
    m[sc + 64..sc + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes()); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

    // Cmd 1: LC_MAIN at s + 152
    let lc_main = s + 152;
    m[lc_main..lc_main + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    m[lc_main + 4..lc_main + 8].copy_from_slice(&24u32.to_le_bytes());
    m[lc_main + 8..lc_main + 16].copy_from_slice(&0x400u64.to_le_bytes());

    // Cmd 2: LC_LOAD_DYLIB
    let lc_dylib = lc_main + 24;
    m[lc_dylib..lc_dylib + dylib_cmd.len()].copy_from_slice(&dylib_cmd);

    // Code bytes in __text
    m[0x400..0x404].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
    m
}

#[test]
fn test_macho64_and_fat_slices() {
    let thin_x64 = build_minimal_macho64(0x0100_0007, "/usr/lib/libSystem.B.dylib");
    let thin_arm64 = build_minimal_macho64(0x0100_000c, "/usr/lib/libSystem.B.dylib");

    // Thin Mach-O 64 checks
    assert!(!is_fat_macho(&thin_x64));
    let thin_info = parse_native_rich(&thin_x64).expect("parse thin Mach-O 64");
    assert_eq!(thin_info.format, "Mach-O 64");
    assert_eq!(thin_info.arch, "x86_64");
    assert_eq!(thin_info.bitness, 64);
    assert!(thin_info.little_endian);
    assert_eq!(thin_info.entry_va, 0x1_0000_0400);
    assert_eq!(thin_info.entry_off, Some(0x400));
    assert!(
        thin_info
            .imports
            .iter()
            .any(|i| i.library == "/usr/lib/libSystem.B.dylib"),
        "expected libSystem in {:?}",
        thin_info.imports
    );
    assert!(thin_info.mitigations.contains(&("pie".to_string(), true)));

    // Build Fat Mach-O with 2 slices (x86_64 + arm64)
    let mut fat = Vec::new();
    push_u32_be(&mut fat, 0xCAFE_BABE);
    push_u32_be(&mut fat, 2); // nfat_arch = 2
    let off1 = 0x1000u32;
    let off2 = off1 + thin_x64.len() as u32;
    // FatArch32 #0: x86_64
    push_u32_be(&mut fat, 0x0100_0007);
    push_u32_be(&mut fat, 3);
    push_u32_be(&mut fat, off1);
    push_u32_be(&mut fat, thin_x64.len() as u32);
    push_u32_be(&mut fat, 12);
    // FatArch32 #1: arm64
    push_u32_be(&mut fat, 0x0100_000c);
    push_u32_be(&mut fat, 0);
    push_u32_be(&mut fat, off2);
    push_u32_be(&mut fat, thin_arm64.len() as u32);
    push_u32_be(&mut fat, 12);
    fat.resize(off1 as usize, 0);
    fat.extend_from_slice(&thin_x64);
    fat.extend_from_slice(&thin_arm64);

    assert!(is_fat_macho(&fat));
    let slices = list_fat_slices(&fat);
    assert_eq!(slices.len(), 2);
    assert_eq!(slices[0].arch, "x86_64");
    assert_eq!(slices[0].offset, off1 as u64);
    assert_eq!(slices[0].size, thin_x64.len() as u64);
    assert_eq!(slices[1].arch, "aarch64");
    assert_eq!(slices[1].offset, off2 as u64);
    assert_eq!(slices[1].size, thin_arm64.len() as u64);

    let fat_info = parse_native_rich(&fat).expect("parse Fat Mach-O");
    assert_eq!(fat_info.arch, "x86_64");
    assert_eq!(fat_info.entry_va, 0x1_0000_0400);
    assert_eq!(fat_info.entry_off, Some(off1 as u64 + 0x400));

    // Java .class (0xCAFEBABE, minor=0, major=55 -> Java 11) must NOT be misclassified as Fat Mach-O
    let mut java_class = Vec::new();
    push_u32_be(&mut java_class, 0xCAFE_BABE);
    push_u32_be(&mut java_class, 55); // minor=0, major=55
    java_class.extend_from_slice(&[0u8; 64]);
    assert!(!is_fat_macho(&java_class));
    assert!(list_fat_slices(&java_class).is_empty());
    assert!(parse_native_rich(&java_class).is_none());
}

#[test]
fn test_wasm_name_and_data_sections() {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\x00asm\x01\x00\x00\x00");

    // Section 1: Type (1 type: () -> i32)
    wasm.extend_from_slice(&wasm_section(1, &[1, 0x60, 0, 1, 0x7f]));
    // Section 3: Function (1 func, type 0)
    wasm.extend_from_slice(&wasm_section(3, &[1, 0]));
    // Section 5: Memory (1 mem, min=1)
    wasm.extend_from_slice(&wasm_section(5, &[1, 0, 1]));
    // Section 7: Export ("check", func, idx 0)
    let mut exp_sec = vec![1u8];
    push_leb_u32(&mut exp_sec, 5);
    exp_sec.extend_from_slice(b"check");
    exp_sec.push(0x00); // func
    push_leb_u32(&mut exp_sec, 0);
    wasm.extend_from_slice(&wasm_section(7, &exp_sec));
    // Section 10: Code (1 body: i32.const 1; end)
    wasm.extend_from_slice(&wasm_section(10, &[1, 4, 0, 0x41, 0x01, 0x0b]));

    // Section 11: Data (1 active segment at i32.const 1024 containing "\0\x01hello_wasm\0")
    let mut data_sec = vec![1u8]; // 1 segment
    data_sec.push(0x00); // active segment mem 0
    data_sec.push(0x41); // i32.const
    push_sleb_i32(&mut data_sec, 1024);
    data_sec.push(0x0b); // end
    let payload = b"\x00\x01hello_wasm\x00";
    push_leb_u32(&mut data_sec, payload.len() as u32);
    data_sec.extend_from_slice(payload);
    wasm.extend_from_slice(&wasm_section(11, &data_sec));

    // Section 0: Custom "name" section (subsection 1: func 0 -> "check_flag")
    let mut name_sub = vec![1u8]; // 1 func name
    push_leb_u32(&mut name_sub, 0); // func idx 0
    push_leb_u32(&mut name_sub, 10);
    name_sub.extend_from_slice(b"check_flag");
    let mut custom_name = Vec::new();
    push_leb_u32(&mut custom_name, 4);
    custom_name.extend_from_slice(b"name");
    custom_name.push(1); // subsection 1 = function names
    push_leb_u32(&mut custom_name, name_sub.len() as u32);
    custom_name.extend_from_slice(&name_sub);
    wasm.extend_from_slice(&wasm_section(0, &custom_name));

    // Legacy parser still works
    let legacy = parse_wasm(&wasm);
    assert_eq!(legacy.format.kind, "WASM");
    assert_eq!(legacy.format.exports, vec!["check".to_string()]);

    // Rich WASM parser
    let rich = parse_wasm_rich(&wasm).expect("parse wasm rich");
    assert_eq!(rich.func_count, 1);
    assert_eq!(
        rich.exports,
        vec![("check".to_string(), "func".to_string(), 0)]
    );
    assert_eq!(rich.func_names, vec![(0, "check_flag".to_string())]);
    assert_eq!(rich.data_strings, vec![(1026, "hello_wasm".to_string())]);
}

#[test]
fn test_pe_rich_header_pdb_tls_and_go_pclntab() {
    // Also check Go .gopclntab v1.20 (0xfffffff1), Rich header, PDB path, TLS callbacks, Fat64
    let mut pe = vec![0u8; 0xa00];
    pe[0..2].copy_from_slice(b"MZ");
    // Place Rich header at 0x80..0xb0 with xor_key = 0x11223344, e_lfanew = 0xc0
    let xor_key = 0x1122_3344u32;
    let mut rich = Vec::new();
    push_u32_le(&mut rich, 0x536e_6144 ^ xor_key); // "DanS"
    push_u32_le(&mut rich, xor_key);
    push_u32_le(&mut rich, xor_key);
    push_u32_le(&mut rich, xor_key);
    // Entry: comp_id=0x0104, build_id=0x7332 -> combined (0x0104 << 16) | 0x7332, count=5
    push_u32_le(&mut rich, ((0x0104u32 << 16) | 0x7332u32) ^ xor_key);
    push_u32_le(&mut rich, 5u32 ^ xor_key);
    rich.extend_from_slice(b"Rich");
    push_u32_le(&mut rich, xor_key);
    pe[0x80..0x80 + rich.len()].copy_from_slice(&rich);

    let nt = 0xc0usize;
    pe[0x3c..0x40].copy_from_slice(&(nt as u32).to_le_bytes());
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // .text, .rdata
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    // DataDirectory[6] Debug -> RVA 0x2000, size 28
    let dd = opt + 112;
    pe[dd + 6 * 8..dd + 6 * 8 + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[dd + 6 * 8 + 4..dd + 6 * 8 + 8].copy_from_slice(&28u32.to_le_bytes());
    // DataDirectory[9] TLS -> RVA 0x2080, size 40
    pe[dd + 9 * 8..dd + 9 * 8 + 4].copy_from_slice(&0x2080u32.to_le_bytes());
    pe[dd + 9 * 8 + 4..dd + 9 * 8 + 8].copy_from_slice(&40u32.to_le_bytes());

    let sec0 = opt + 240;
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let sec1 = sec0 + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    // Debug dir at 0x600 (RVA 0x2000): IMAGE_DEBUG_TYPE_CODEVIEW = 2, SizeOfData = 36, PointerToRawData = 0x640
    pe[0x600 + 12..0x600 + 16].copy_from_slice(&2u32.to_le_bytes());
    pe[0x600 + 16..0x600 + 20].copy_from_slice(&36u32.to_le_bytes());
    pe[0x600 + 20..0x600 + 24].copy_from_slice(&0x2040u32.to_le_bytes());
    pe[0x600 + 24..0x600 + 28].copy_from_slice(&0x640u32.to_le_bytes());
    // RSDS CodeView at 0x640
    pe[0x640..0x644].copy_from_slice(b"RSDS");
    pe[0x658..0x664].copy_from_slice(b"C:\\a.pdb\0\0\0\0");

    // TLS dir at 0x680 (RVA 0x2080): AddressOfCallBacks (VA) at offset +24 -> 0x1_4000_20b0
    pe[0x680 + 24..0x680 + 32].copy_from_slice(&0x1_4000_20b0u64.to_le_bytes());
    // Callback list at 0x6b0 (RVA 0x20b0): [0x1_4000_1040, 0]
    pe[0x6b0..0x6b8].copy_from_slice(&0x1_4000_1040u64.to_le_bytes());

    let info = parse_native_rich(&pe).expect("parse PE with rich+pdb+tls");
    assert_eq!(info.subsystem.as_deref(), Some("gui"));
    assert_eq!(info.rich_header, vec![(0x0104, 0x7332, 5)]);
    assert_eq!(info.pdb_path.as_deref(), Some("C:\\a.pdb"));
    assert_eq!(info.tls_callbacks, vec![0x1_4000_1040]);
    assert!(info.overlay.is_none());

    // Appending real trailing bytes should be detected as overlay
    let mut pe_with_overlay = pe.clone();
    let expected_off = pe_with_overlay.len() as u64;
    pe_with_overlay.extend_from_slice(b"REAL_OVERLAY_DATA_12345");
    let info_ov = parse_native_rich(&pe_with_overlay).expect("parse PE with overlay");
    assert_eq!(info_ov.overlay, Some((expected_off, 23)));
}

#[test]
fn test_elf64_go_pclntab_and_buildinfo_and_fat64() {
    // Minimal stripped ELF64 with .gopclntab (Go 1.20+ magic 0xfffffff1) and .go.buildinfo
    let mut elf = vec![0u8; 0x500];

    // .go.buildinfo at 0x100: "\xff Go buildinf:" + ptrSize=8 + flags=2 (inline) + 16 zero bytes + uvarint(8) + "go1.22.1"
    let bi = 0x100usize;
    elf[bi..bi + 14].copy_from_slice(b"\xff Go buildinf:");
    elf[bi + 14] = 8;
    elf[bi + 15] = 0x02;
    elf[bi + 32] = 8;
    elf[bi + 33..bi + 41].copy_from_slice(b"go1.22.1");

    // .gopclntab at 0x180: Go 1.20+ header (8 bytes + 8 * 8 = 72 bytes = 0x48)
    let pc = 0x180usize;
    elf[pc..pc + 4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
    elf[pc + 6] = 1; // minLC
    elf[pc + 7] = 8; // ptrSize
    let nfunc_off = pc + 8;
    let mut tab_hdr = Vec::new();
    push_u64_le(&mut tab_hdr, 2); // nfunc = 2
    push_u64_le(&mut tab_hdr, 0); // nfiles
    push_u64_le(&mut tab_hdr, 0x401000); // textStart
    push_u64_le(&mut tab_hdr, 0x48); // funcnameOffset (relative to .gopclntab start)
    push_u64_le(&mut tab_hdr, 0x48); // cuOffset
    push_u64_le(&mut tab_hdr, 0x48); // filetabOffset
    push_u64_le(&mut tab_hdr, 0x48); // pctabOffset
    push_u64_le(&mut tab_hdr, 0x70); // pclnOffset (ftab start at 0x70)
    elf[nfunc_off..nfunc_off + tab_hdr.len()].copy_from_slice(&tab_hdr);

    // funcname table at pc + 0x48: "main.checkFlag\0runtime.main\0"
    let fnames = b"main.checkFlag\0runtime.main\0";
    elf[pc + 0x48..pc + 0x48 + fnames.len()].copy_from_slice(fnames);

    // functab at pc + 0x70: 3 entries * 8 bytes = 24 bytes (entries 0, 1, sentinel), followed by _func structs
    let ftab = pc + 0x70;
    // entry 0: entryoff=0x100 (VA 0x401100), funcoff=24 -> _func at ftab+24
    elf[ftab..ftab + 4].copy_from_slice(&0x100u32.to_le_bytes());
    elf[ftab + 4..ftab + 8].copy_from_slice(&24u32.to_le_bytes());
    // entry 1: entryoff=0x180 (VA 0x401180), funcoff=32 -> _func at ftab+32
    elf[ftab + 8..ftab + 12].copy_from_slice(&0x180u32.to_le_bytes());
    elf[ftab + 12..ftab + 16].copy_from_slice(&32u32.to_le_bytes());
    // sentinel: entryoff=0x1c0
    elf[ftab + 16..ftab + 20].copy_from_slice(&0x1c0u32.to_le_bytes());
    // _func 0 (at ftab + 24): entryOff=0x100, nameOff=0 ("main.checkFlag")
    elf[ftab + 24..ftab + 28].copy_from_slice(&0x100u32.to_le_bytes());
    elf[ftab + 28..ftab + 32].copy_from_slice(&0i32.to_le_bytes());
    // _func 1 (at ftab + 32): entryOff=0x180, nameOff=15 ("runtime.main")
    elf[ftab + 32..ftab + 36].copy_from_slice(&0x180u32.to_le_bytes());
    elf[ftab + 36..ftab + 40].copy_from_slice(&15i32.to_le_bytes());

    let shstr = b"\0.shstrtab\0.text\0.go.buildinfo\0.gopclntab\0";
    elf[0x280..0x280 + shstr.len()].copy_from_slice(shstr);
    let shoff = 0x300usize;

    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&5u16.to_le_bytes());
    elf[62..64].copy_from_slice(&1u16.to_le_bytes());

    let write_sh = |buf: &mut [u8], idx: usize, name_off: u32, sh_type: u32, flags: u64, addr: u64, off: u64, size: u64| {
        let o = shoff + idx * 64;
        buf[o..o + 4].copy_from_slice(&name_off.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
    };
    write_sh(&mut elf, 1, 1, 3, 0, 0, 0x280, shstr.len() as u64);
    write_sh(&mut elf, 2, 11, 1, 6, 0x401000, 0x240, 0x40);
    write_sh(&mut elf, 3, 17, 1, 2, 0x402000, 0x100, 0x60);
    write_sh(&mut elf, 4, 31, 1, 2, 0x403000, 0x180, 0xe0);

    let info = parse_native_rich(&elf).expect("parse stripped Go ELF64");
    assert!(info.stripped);
    assert_eq!(info.go_version.as_deref(), Some("go1.22.1"));
    let user_fn = info
        .symbols
        .iter()
        .find(|s| s.name == "main.checkFlag")
        .expect("recovered Go main.checkFlag");
    assert_eq!(user_fn.va, 0x401100);
    assert_eq!(user_fn.size, 0x80);
    assert!(user_fn.is_user);
    let rt_fn = info
        .symbols
        .iter()
        .find(|s| s.name == "runtime.main")
        .expect("recovered Go runtime.main");
    assert!(!rt_fn.is_user);

    // Also test Mach-O Fat64 header detection & slice listing
    let thin_arm64 = build_minimal_macho64(0x0100_000c, "/usr/lib/libSystem.B.dylib");
    let mut fat64 = Vec::new();
    push_u32_be(&mut fat64, 0xCAFE_BABF);
    push_u32_be(&mut fat64, 1);
    push_u32_be(&mut fat64, 0x0100_000c);
    push_u32_be(&mut fat64, 0);
    push_u64_be(&mut fat64, 0x1000);
    push_u64_be(&mut fat64, thin_arm64.len() as u64);
    push_u32_be(&mut fat64, 14);
    push_u32_be(&mut fat64, 0);
    fat64.resize(0x1000, 0);
    fat64.extend_from_slice(&thin_arm64);

    assert!(is_fat_macho(&fat64));
    let slices64 = list_fat_slices(&fat64);
    assert_eq!(slices64.len(), 1);
    assert_eq!(slices64[0].arch, "aarch64");
    assert_eq!(slices64[0].offset, 0x1000);
    let fat64_info = parse_native_rich(&fat64).expect("parse Fat64 Mach-O");
    assert_eq!(fat64_info.arch, "aarch64");
    assert_eq!(fat64_info.entry_off, Some(0x1400));
}

#[test]
fn test_pe_cross_section_import_thunks_and_macho_crt_classify() {
    // PE32+ where import directory is in .idata (RVA 0x2000) while ILT/IAT/hint-names reside in .rdata (RVA 0x3000)
    let mut pe = vec![0u8; 0x800];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let nt = 0x80usize;
    pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let coff = nt + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes()); // .text, .idata, .rdata
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    // DataDirectory[1] Import Table -> .idata at RVA 0x2000, size 40
    let dd = opt + 112;
    pe[dd + 8..dd + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());

    let sec0 = opt + 240;
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let sec1 = sec0 + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b".idata\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0xc000_0040u32.to_le_bytes());

    let sec2 = sec0 + 80;
    pe[sec2..sec2 + 8].copy_from_slice(b".rdata\0\0");
    pe[sec2 + 8..sec2 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    pe[sec2 + 12..sec2 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[sec2 + 16..sec2 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec2 + 20..sec2 + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[sec2 + 36..sec2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    // .idata (0x400, RVA 0x2000): Import descriptor pointing ILT/IAT into .rdata (0x3000/0x3020)
    pe[0x400..0x404].copy_from_slice(&0x3000u32.to_le_bytes()); // OriginalFirstThunk (in .rdata)
    pe[0x40c..0x410].copy_from_slice(&0x2040u32.to_le_bytes()); // Name (in .idata)
    pe[0x410..0x414].copy_from_slice(&0x3020u32.to_le_bytes()); // FirstThunk (in .rdata)
    pe[0x440..0x44d].copy_from_slice(b"KERNEL32.dll\0");

    // .rdata (0x600, RVA 0x3000): ILT entries -> GetProcAddress (RVA 0x3040) and ordinal #42
    pe[0x600..0x608].copy_from_slice(&0x3040u64.to_le_bytes());
    pe[0x608..0x610].copy_from_slice(&((1u64 << 63) | 42u64).to_le_bytes());
    pe[0x642..0x651].copy_from_slice(b"GetProcAddress\0");

    let info = parse_native_rich(&pe).expect("parse PE with cross-section thunks");
    let gpa = info
        .imports
        .iter()
        .find(|i| i.symbol == "GetProcAddress")
        .expect("cross-section GetProcAddress resolved");
    assert_eq!(gpa.library, "KERNEL32.dll");
    assert_eq!(gpa.category, "dynamic_load");
    assert_eq!(gpa.iat_va, Some(0x1_4000_3020));

    let ord = info
        .imports
        .iter()
        .find(|i| i.symbol == "ordinal#42")
        .expect("cross-section ordinal#42 resolved");
    assert_eq!(ord.iat_va, Some(0x1_4000_3028));

    assert!(info
        .plt_stubs
        .contains(&(0x1_4000_3020, "GetProcAddress".to_string())));

    // Mach-O leading-underscore CRT symbols should classify via matches_any
    assert_eq!(
        classify_import("/usr/lib/libSystem.B.dylib", "_abort", true),
        ("crt_runtime".to_string(), true)
    );
    assert_eq!(
        classify_import("/usr/lib/libSystem.B.dylib", "_signal", true),
        ("crt_runtime".to_string(), true)
    );
    assert_eq!(
        classify_import("/usr/lib/libSystem.B.dylib", "_main", true),
        ("other".to_string(), false)
    );
}

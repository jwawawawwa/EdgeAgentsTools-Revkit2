//! `object`-powered rich native binary parsers for PE32/PE32+, ELF32/ELF64, and Mach-O (thin & Fat).

use std::collections::{BTreeMap, BTreeSet};

use object::read::elf::{Dyn, ElfFile, FileHeader as ElfFileHeader, ProgramHeader, Rel, Rela, SectionHeader};
use object::read::macho::{
    FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64, MachOFile, Nlist,
};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, ImageThunkData, Import, PeFile};
use object::{
    elf, macho, pe, Architecture, Endian, Endianness, FileKind, Object, ObjectSection,
    ObjectSegment, ObjectSymbol, SectionFlags, SectionKind, SegmentFlags, SymbolIndex, SymbolKind,
};

use crate::engine::model::{RichImport, RichSection, RichSymbol};
use crate::entropy::shannon_entropy;

const MAX_DOTNET_USER_STRINGS: usize = 256;
const MAX_TLS_CALLBACKS: usize = 64;
const MAX_PDATA_FUNCTIONS: usize = 100_000;
const MAX_GO_RUNTIME_SYMBOLS: usize = 1024;
const MAX_GO_SCAN_FUNCS: usize = 200_000;

/// Single architecture slice inside a Mach-O universal ("Fat") binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachoFatSlice {
    pub arch: String,
    pub offset: u64,
    pub size: u64,
}

/// Extracted .NET CLR header and CLI metadata strings (`BSJB`, `#Strings`, `#US`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetInfo {
    pub runtime_version: String,
    pub assembly_name: Option<String>,
    pub user_strings: Vec<String>,
}

/// Unified rich structural metadata across PE, ELF, and Mach-O native binaries.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeRichInfo {
    pub format: String,
    pub arch: String,
    pub bitness: u8,
    pub little_endian: bool,
    pub subsystem: Option<String>,
    pub image_base: u64,
    pub entry_va: u64,
    pub entry_rva: u64,
    pub entry_off: Option<u64>,
    pub sections: Vec<RichSection>,
    pub symbols: Vec<RichSymbol>,
    pub pdata_functions: Vec<(u64, u64)>,
    pub plt_stubs: Vec<(u64, String)>,
    pub imports: Vec<RichImport>,
    pub exports: Vec<RichSymbol>,
    pub pdb_path: Option<String>,
    pub rich_header: Vec<(u16, u16, u32)>,
    pub tls_callbacks: Vec<u64>,
    pub dot_net: Option<DotNetInfo>,
    pub go_version: Option<String>,
    pub interp: Option<String>,
    pub soname: Option<String>,
    pub has_dwarf: bool,
    pub stripped: bool,
    pub overlay: Option<(u64, u64)>,
    pub mitigations: Vec<(String, bool)>,
    pub warnings: Vec<String>,
}

/// Distinguish Mach-O Fat (`0xCAFEBABE`/`0xCAFEBABF`) from Java `.class` (`0xCAFEBABE` with JDK major >= 45).
pub fn is_fat_macho(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic != macho::FAT_MAGIC && magic != macho::FAT_MAGIC_64 {
        return false;
    }
    let nfat_arch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    // Java .class puts minor_version: u16 at [4..6] and major_version: u16 (>= 45 for JDK 1.1+) at [6..8].
    if !(1..=32).contains(&nfat_arch) {
        return false;
    }
    let entry_size = if magic == macho::FAT_MAGIC { 20usize } else { 32usize };
    data.len() >= 8 + (nfat_arch as usize) * entry_size
}

/// Enumerate architecture slices inside a Mach-O universal binary.
pub fn list_fat_slices(data: &[u8]) -> Vec<MachoFatSlice> {
    if !is_fat_macho(data) {
        return Vec::new();
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic == macho::FAT_MAGIC {
        let Ok(fat) = MachOFatFile32::parse(data) else {
            return Vec::new();
        };
        fat.arches()
            .iter()
            .map(|a| MachoFatSlice {
                arch: macho_cputype_to_str(a.cputype()),
                offset: u64::from(a.offset()),
                size: u64::from(a.size()),
            })
            .collect()
    } else {
        let Ok(fat) = MachOFatFile64::parse(data) else {
            return Vec::new();
        };
        fat.arches()
            .iter()
            .map(|a| MachoFatSlice {
                arch: macho_cputype_to_str(a.cputype()),
                offset: a.offset(),
                size: a.size(),
            })
            .collect()
    }
}

/// Parse a native PE, ELF, or Mach-O (thin or Fat universal) binary into rich structured metadata.
pub fn parse_native_rich(data: &[u8]) -> Option<NativeRichInfo> {
    if data.len() >= 4 {
        let be_magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if be_magic == macho::FAT_MAGIC || be_magic == macho::FAT_MAGIC_64 {
            if !is_fat_macho(data) {
                return None;
            }
            return parse_fat_macho_preferred(data);
        }
    }

    match FileKind::parse(data).ok()? {
        FileKind::Pe32 => parse_pe_rich::<pe::ImageNtHeaders32>(data),
        FileKind::Pe64 => parse_pe_rich::<pe::ImageNtHeaders64>(data),
        FileKind::Elf32 => parse_elf_rich::<elf::FileHeader32<Endianness>>(data),
        FileKind::Elf64 => parse_elf_rich::<elf::FileHeader64<Endianness>>(data),
        FileKind::MachO32 => parse_macho_rich::<macho::MachHeader32<Endianness>>(data, 0),
        FileKind::MachO64 => parse_macho_rich::<macho::MachHeader64<Endianness>>(data, 0),
        _ => None,
    }
}

/// Map a virtual address to a raw file offset using parsed native section mappings.
pub fn va_to_offset(info: &NativeRichInfo, va: u64) -> Option<u64> {
    va_to_offset_in_sections(&info.sections, va)
}

/// Map a raw file offset to a virtual address using parsed native section mappings.
pub fn offset_to_va(info: &NativeRichInfo, off: u64) -> Option<u64> {
    for s in &info.sections {
        if s.size == 0 || s.va == 0 {
            continue;
        }
        if off >= s.offset && off < s.offset.saturating_add(s.size) {
            let delta = off - s.offset;
            let span = s.virtual_size.max(s.size);
            if delta < span {
                return Some(s.va.saturating_add(delta));
            }
        }
    }
    None
}

/// Classify an imported API into a capability category and whether it is likely CRT/runtime boilerplate.
pub fn classify_import(library: &str, symbol: &str, is_mingw_or_crt: bool) -> (String, bool) {
    let lib_low = library.to_ascii_lowercase();
    let trimmed = symbol.strip_prefix("__imp_").unwrap_or(symbol);
    let no_ver = trimmed.split('@').next().unwrap_or(trimmed);
    let sym_low = no_ver.to_ascii_lowercase();
    let stripped_under = sym_low
        .strip_prefix('_')
        .filter(|s| !s.starts_with('_'))
        .unwrap_or(sym_low.as_str());

    let matches_any = |list: &[&str]| -> bool {
        list.iter()
            .any(|&cand| sym_low == cand || stripped_under == cand)
    };

    const ANTI_DEBUG: &[&str] = &[
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "zwqueryinformationprocess",
        "ntsetinformationthread",
        "outputdebugstringa",
        "outputdebugstringw",
        "dbgbreakpoint",
        "dbguiremotebreakin",
        "ptrace",
    ];
    if matches_any(ANTI_DEBUG) {
        return ("anti_debug".to_string(), false);
    }

    const NETWORK_SYMS: &[&str] = &[
        "wsastartup",
        "wsacleanup",
        "wsasocketa",
        "wsasocketw",
        "wsaconnect",
        "wsasend",
        "wsarecv",
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "send",
        "sendto",
        "recv",
        "recvfrom",
        "setsockopt",
        "getsockopt",
        "getaddrinfo",
        "gethostbyname",
        "inet_addr",
        "inet_ntoa",
        "inet_pton",
        "htons",
        "htonl",
        "ntohs",
        "ntohl",
        "internetopena",
        "internetopenw",
        "internetopenurla",
        "internetopenurlw",
        "internetconnecta",
        "internetconnectw",
        "httpopenrequesta",
        "httpopenrequestw",
        "httpsendrequesta",
        "httpsendrequestw",
        "internetreadfile",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "winhttpopen",
        "winhttpconnect",
        "winhttpopenrequest",
        "winhttpsendrequest",
        "winhttpreceiveresponse",
        "winhttpreaddata",
        "curl_easy_init",
        "curl_easy_perform",
    ];
    if matches_any(NETWORK_SYMS)
        || lib_low.contains("ws2_32")
        || lib_low.contains("wsock32")
        || lib_low.contains("wininet")
        || lib_low.contains("winhttp")
    {
        return ("network".to_string(), false);
    }

    const CRYPTO_SYMS: &[&str] = &[
        "cryptacquirecontexta",
        "cryptacquirecontextw",
        "cryptcreatehash",
        "crypthashdata",
        "cryptderivekey",
        "cryptencrypt",
        "cryptdecrypt",
        "cryptgenrandom",
        "cryptimportkey",
        "cryptdestroykey",
        "cryptbinarytostringa",
        "cryptstringtobinarya",
        "bcryptopenalgorithmprovider",
        "bcryptencrypt",
        "bcryptdecrypt",
        "bcryptgeneratesymmetrickey",
        "bcrypthashdata",
        "bcryptgenrandom",
        "evp_encryptinit",
        "evp_encryptinit_ex",
        "evp_decryptinit",
        "evp_decryptinit_ex",
        "evp_cipherinit",
        "evp_digestinit",
        "aes_encrypt",
        "aes_decrypt",
        "sha256_init",
        "md5_init",
        "rtlgenrandom",
        "getrandom",
        "cc_sha256",
        "cccrypt",
    ];
    if matches_any(CRYPTO_SYMS)
        || lib_low.starts_with("bcrypt")
        || lib_low.starts_with("ncrypt")
        || lib_low.contains("libcrypto")
    {
        return ("crypto".to_string(), false);
    }

    // MinGW pseudo-reloc.c unconditionally imports VirtualProtect + VirtualQuery.
    const MINGW_CRT_MEM_SYMS: &[&str] = &["virtualprotect", "virtualquery"];
    if matches_any(MINGW_CRT_MEM_SYMS) {
        return ("process_mem".to_string(), is_mingw_or_crt);
    }

    const PROCESS_MEM_SYMS: &[&str] = &[
        "virtualalloc",
        "virtualallocex",
        "virtualfree",
        "virtualprotectex",
        "virtualqueryex",
        "writeprocessmemory",
        "readprocessmemory",
        "createremotethread",
        "createremotethreadex",
        "openprocess",
        "createprocessa",
        "createprocessw",
        "createprocessasusera",
        "createprocessasuserw",
        "shellexecutea",
        "shellexecutew",
        "shellexecuteexa",
        "shellexecuteexw",
        "winexec",
        "ntunmapviewofsection",
        "ntallocatevirtualmemory",
        "ntwritevirtualmemory",
        "ntprotectvirtualmemory",
        "ntcreatethreadex",
        "queueuserapc",
        "setthreadcontext",
        "getthreadcontext",
        "resumethread",
        "suspendthread",
        "mmap",
        "mprotect",
        "munmap",
        "fork",
        "vfork",
        "execve",
        "execv",
        "execl",
        "execvp",
        "system",
        "popen",
        "createthread",
        "waitforsingleobject",
    ];
    if matches_any(PROCESS_MEM_SYMS) {
        return ("process_mem".to_string(), false);
    }

    const DYNAMIC_LOAD_SYMS: &[&str] = &[
        "loadlibrarya",
        "loadlibraryw",
        "loadlibraryexa",
        "loadlibraryexw",
        "getprocaddress",
        "freelibrary",
        "getmodulehandlea",
        "getmodulehandlew",
        "getmodulehandleexa",
        "getmodulehandleexw",
        "ldrloaddll",
        "ldrgetprocedureaddress",
        "dlopen",
        "dlsym",
        "dlclose",
        "dlerror",
    ];
    if matches_any(DYNAMIC_LOAD_SYMS) {
        return ("dynamic_load".to_string(), false);
    }

    const CONSOLE_IO_CRT_INTERNAL: &[&str] = &[
        "__stdio_common_vfprintf",
        "__stdio_common_vfscanf",
        "__stdio_common_vsprintf",
        "__acrt_iob_func",
        "__iob_func",
    ];
    if CONSOLE_IO_CRT_INTERNAL.iter().any(|&c| sym_low == c) {
        return ("console_io".to_string(), true);
    }

    const CONSOLE_IO_SYMS: &[&str] = &[
        "printf",
        "fprintf",
        "vprintf",
        "vfprintf",
        "puts",
        "putchar",
        "getchar",
        "scanf",
        "__isoc99_scanf",
        "fscanf",
        "gets",
        "fgets",
        "fputs",
        "getline",
        "wprintf",
        "wscanf",
        "writeconsolea",
        "writeconsolew",
        "readconsolea",
        "readconsolew",
        "getstdhandle",
        "setconsolemode",
    ];
    if matches_any(CONSOLE_IO_SYMS) {
        return ("console_io".to_string(), false);
    }

    const FILE_IO_SYMS: &[&str] = &[
        "fopen",
        "fclose",
        "fread",
        "fwrite",
        "fseek",
        "ftell",
        "fflush",
        "feof",
        "ferror",
        "open",
        "open64",
        "openat",
        "close",
        "read",
        "write",
        "lseek",
        "stat",
        "fstat",
        "lstat",
        "access",
        "unlink",
        "remove",
        "rename",
        "mkdir",
        "rmdir",
        "createfilea",
        "createfilew",
        "readfile",
        "writefile",
        "closehandle",
        "setfilepointer",
        "setfilepointerex",
        "getfilesize",
        "getfilesizeex",
        "deletefilea",
        "deletefilew",
        "copyfilea",
        "copyfilew",
        "movefilea",
        "movefilew",
        "findfirstfilea",
        "findfirstfilew",
        "findnextfilea",
        "findnextfilew",
        "findclose",
        "gettemppatha",
        "gettemppathw",
    ];
    if matches_any(FILE_IO_SYMS) {
        return ("file_io".to_string(), false);
    }

    const STRING_MEM_SYMS: &[&str] = &[
        "malloc",
        "calloc",
        "realloc",
        "free",
        "memcpy",
        "memmove",
        "memset",
        "memcmp",
        "memchr",
        "strlen",
        "strnlen",
        "strcmp",
        "strncmp",
        "strcasecmp",
        "strncasecmp",
        "stricmp",
        "strnicmp",
        "strcpy",
        "strncpy",
        "strcat",
        "strncat",
        "strchr",
        "strrchr",
        "strstr",
        "strtok",
        "strdup",
        "sprintf",
        "snprintf",
        "vsnprintf",
        "vsprintf",
        "sscanf",
        "__isoc99_sscanf",
        "atoi",
        "atol",
        "atoll",
        "strtol",
        "strtoul",
        "strtoll",
        "strtoull",
        "wcslen",
        "wcscmp",
        "wcscpy",
        "wcsncpy",
        "lstrlena",
        "lstrlenw",
        "lstrcmpa",
        "lstrcmpw",
        "rtlcopymemory",
        "rtlmovememory",
        "rtlzeromemory",
        "heapalloc",
        "heapfree",
        "heaprealloc",
        "localalloc",
        "localfree",
        "globalalloc",
        "globalfree",
        "bzero",
    ];
    if matches_any(STRING_MEM_SYMS) {
        return ("string_mem".to_string(), false);
    }

    const CRT_RUNTIME_SYMS: &[&str] = &[
        "__libc_start_main",
        "__cxa_atexit",
        "__cxa_finalize",
        "__gmon_start__",
        "_itm_deregistertmclonetable",
        "_itm_registertmclonetable",
        "__register_frame_info",
        "__deregister_frame_info",
        "dyld_stub_binder",
        "__getmainargs",
        "__wgetmainargs",
        "__p__acmdln",
        "__p__wcmdln",
        "__p__fmode",
        "__p__commode",
        "__p__environ",
        "__set_app_type",
        "__setusermatherr",
        "_initterm",
        "_initterm_e",
        "_cexit",
        "_c_exit",
        "_exit",
        "exit",
        "abort",
        "_amsg_exit",
        "_onexit",
        "__dllonexit",
        "atexit",
        "exitprocess",
        "terminateprocess",
        "_lock",
        "_unlock",
        "__c_specific_handler",
        "__gshandlercheck",
        "__security_init_cookie",
        "__report_gsfailure",
        "_crt_atexit",
        "_configure_narrow_argv",
        "_configure_wide_argv",
        "_initialize_narrow_environment",
        "_initialize_wide_environment",
        "_get_initial_narrow_environment",
        "_get_initial_wide_environment",
        "_set_fmode",
        "_controlfp",
        "_controlfp_s",
        "__set_invalid_parameter_handler",
        "_set_app_type",
        "__p___argc",
        "__p___argv",
        "__p___wargv",
        "signal",
        "__errno_location",
        "_errno",
        "strerror",
        "rtlvirtualunwind",
        "rtllookupfunctionentry",
        "rtlcapturecontext",
        "rtladdfunctiontable",
        "unhandledexceptionfilter",
        "setunhandledexceptionfilter",
        "raiseexception",
        "entercriticalsection",
        "leavecriticalsection",
        "initializecriticalsection",
        "initializecriticalsectionandspincount",
        "initializecriticalsectionex",
        "deletecriticalsection",
        "tlsalloc",
        "tlsfree",
        "tlsgetvalue",
        "tlssetvalue",
        "getlasterror",
        "setlasterror",
        "getcurrentprocess",
        "getcurrentprocessid",
        "getcurrentthread",
        "getcurrentthreadid",
        "getsystemtimeasfiletime",
        "queryperformancecounter",
        "gettickcount",
        "gettickcount64",
        "sleep",
        "getstartupinfoa",
        "getstartupinfow",
        "getcommandlinea",
        "getcommandlinew",
        "getenvironmentstrings",
        "getenvironmentstringsw",
        "freeenvironmentstringsa",
        "freeenvironmentstringsw",
        "encodepointer",
        "decodepointer",
        "isprocessorfeaturepresent",
        "__stack_chk_fail",
    ];
    let is_crt_prefix = sym_low.starts_with("_crt")
        || sym_low.starts_with("__crt")
        || sym_low.starts_with("__acrt_")
        || sym_low.starts_with("__scrt_")
        || sym_low.starts_with("__vcrt_")
        || sym_low.starts_with("__mingw")
        || sym_low.starts_with("_mingw")
        || sym_low.starts_with("__gnu_")
        || sym_low.starts_with("__cxa_")
        || sym_low.starts_with("__cxx");

    if is_crt_prefix || matches_any(CRT_RUNTIME_SYMS) {
        return ("crt_runtime".to_string(), true);
    }

    if lib_low.starts_with("api-ms-win-crt-") && sym_low.starts_with('_') {
        return ("crt_runtime".to_string(), true);
    }

    ("other".to_string(), false)
}

fn macho_cputype_to_str(cputype: u32) -> String {
    match cputype {
        macho::CPU_TYPE_X86_64 => "x86_64".to_string(),
        macho::CPU_TYPE_ARM64 => "aarch64".to_string(),
        macho::CPU_TYPE_ARM64_32 => "aarch64_ilp32".to_string(),
        macho::CPU_TYPE_X86 => "x86".to_string(),
        macho::CPU_TYPE_ARM => "arm".to_string(),
        macho::CPU_TYPE_POWERPC => "powerpc".to_string(),
        macho::CPU_TYPE_POWERPC64 => "powerpc64".to_string(),
        macho::CPU_TYPE_MIPS => "mips".to_string(),
        other => format!("cputype_0x{:x}", other),
    }
}

fn arch_to_string(arch: Architecture) -> String {
    match arch {
        Architecture::X86_64 | Architecture::X86_64_X32 => "x86_64".to_string(),
        Architecture::I386 => "x86".to_string(),
        Architecture::Aarch64 | Architecture::Aarch64_Ilp32 => "aarch64".to_string(),
        Architecture::Arm => "arm".to_string(),
        Architecture::Riscv64 => "riscv64".to_string(),
        Architecture::Riscv32 => "riscv32".to_string(),
        Architecture::Mips => "mips".to_string(),
        Architecture::Mips64 | Architecture::Mips64_N32 => "mips64".to_string(),
        Architecture::PowerPc => "powerpc".to_string(),
        Architecture::PowerPc64 => "powerpc64".to_string(),
        Architecture::S390x => "s390x".to_string(),
        Architecture::LoongArch64 => "loongarch64".to_string(),
        Architecture::Sparc | Architecture::Sparc32Plus => "sparc".to_string(),
        Architecture::Sparc64 => "sparc64".to_string(),
        Architecture::Bpf => "bpf".to_string(),
        _ => "unknown".to_string(),
    }
}

fn is_debug_section_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with(".debug")
        || low.starts_with(".zdebug")
        || low.starts_with("__debug")
        || low.starts_with("__zdebug")
        || low == ".stab"
        || low == ".stabstr"
}

fn is_user_symbol(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') || name.starts_with('$') {
        return false;
    }
    const EXACT_BOILERPLATE: &[&str] = &[
        "_start",
        "__start",
        "start",
        "_init",
        "_fini",
        "__main",
        "___main",
        "frame_dummy",
        "register_tm_clones",
        "deregister_tm_clones",
        "mainCRTStartup",
        "WinMainCRTStartup",
        "wmainCRTStartup",
        "wWinMainCRTStartup",
        "DllMainCRTStartup",
        "_DllMainCRTStartup",
        "__tmainCRTStartup",
        "__wmainCRTStartup",
        "pre_c_init",
        "pre_cpp_init",
        "managedapp",
        "has_cctor",
        "atexit",
        "_atexit",
        "dyld_stub_binder",
        "__mh_execute_header",
        "_pei386_runtime_relocator",
        "_gnu_exception_handler",
        "_fpreset",
        "__report_gsfailure",
        "_setargv",
        "rust_eh_personality",
        "rust_begin_unwind",
        "rust_oom",
    ];
    if EXACT_BOILERPLATE.contains(&name) {
        return false;
    }

    const PREFIX_BOILERPLATE: &[&str] = &[
        "__mingw",
        "___mingw",
        "_mingw",
        "mingw_",
        "_CRT",
        "__CRT",
        "__crt",
        "__acrt_",
        "__scrt_",
        "__vcrt_",
        "__do_global_",
        "__frame_dummy",
        "__init_array_",
        "__fini_array_",
        "__libc_",
        "_dl_",
        "__cxa_",
        "__gxx_",
        "__cxxabiv1",
        "__gnu_",
        "__gcc_",
        "__stack_chk_",
        "___stack_chk_",
        "__security_",
        "__chkstk",
        "___chkstk",
        "__alloca",
        "_alloca",
        "__dyn_tls_",
        "___dyn_tls_",
        "__tlregdtor",
        "___tlregdtor",
        "__CTOR_LIST__",
        "__DTOR_LIST__",
        "__xi_",
        "__xc_",
        "__xp_",
        "__xt_",
        "__imp_",
        "imp.",
        "__getmainargs",
        "__wgetmainargs",
        "__ImageBase",
        "__RUNTIME_PSEUDO_RELOC",
        "__GSHandlerCheck",
        "_RTC_",
        "__rust_",
        // Go stdlib/runtime namespaces (`main.*` remains user!)
        "runtime.",
        "internal/",
        "reflect.",
        "fmt.",
        "os.",
        "io.",
        "sync.",
        "syscall.",
        "strconv.",
        "strings.",
        "bytes.",
        "sort.",
        "math.",
        "unicode.",
        "time.",
        "path/",
        "crypto/",
        "encoding/",
        "net/",
        "http.",
        "bufio.",
        "errors.",
        "context.",
        "flag.",
        "log.",
        "testing.",
        "type:.",
        "go:",
        // Rust core/alloc/std internals
        "core::",
        "alloc::",
        "std::rt::",
        "std::panicking::",
        "std::sys::",
        "std::io::",
        "std::thread::",
        "panic_unwind::",
    ];
    !PREFIX_BOILERPLATE
        .iter()
        .any(|&prefix| name.starts_with(prefix))
}

fn symbol_kind_str(kind: SymbolKind, name: &str, section_is_code: bool, is_global: bool) -> &'static str {
    match kind {
        SymbolKind::Text => "func",
        SymbolKind::Data => {
            if section_is_code && is_global && !name.starts_with('.') && !name.starts_with('$') {
                "func"
            } else {
                "data"
            }
        }
        _ => "other",
    }
}

fn section_name_for_va(sections: &[RichSection], va: u64) -> Option<String> {
    if va == 0 {
        return None;
    }
    for s in sections {
        if s.va == 0 {
            continue;
        }
        let span = s.virtual_size.max(s.size);
        if span > 0 && va >= s.va && va < s.va.saturating_add(span) {
            return Some(s.name.clone());
        }
    }
    None
}

fn va_to_offset_in_sections(sections: &[RichSection], va: u64) -> Option<u64> {
    if va == 0 {
        return None;
    }
    for s in sections {
        if s.size == 0 || s.va == 0 {
            continue;
        }
        let span = s.virtual_size.max(s.size);
        if va >= s.va && va < s.va.saturating_add(span) {
            let delta = va - s.va;
            if delta < s.size {
                return Some(s.offset.saturating_add(delta));
            }
        }
    }
    None
}

fn compute_overlay(data: &[u8], expected_end: u64) -> Option<(u64, u64)> {
    let file_len = data.len() as u64;
    if expected_end == 0 || file_len <= expected_end {
        return None;
    }
    let trailing_size = file_len - expected_end;
    let start = expected_end as usize;
    if trailing_size <= 16 && data[start..].iter().all(|&b| b == 0) {
        return None;
    }
    Some((expected_end, trailing_size))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut pos = 0usize;
    while pos <= limit {
        let Some(rel) = haystack[pos..=limit].iter().position(|&b| b == first) else {
            return false;
        };
        let idx = pos + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut pos = 0usize;
    while pos <= limit {
        let rel = haystack[pos..=limit].iter().position(|&b| b == first)?;
        let idx = pos + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

fn read_u32_endian(data: &[u8], off: usize, little_endian: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_i32_endian(data: &[u8], off: usize, little_endian: bool) -> Option<i32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if little_endian {
        i32::from_le_bytes(bytes)
    } else {
        i32::from_be_bytes(bytes)
    })
}

fn read_u64_endian(data: &[u8], off: usize, little_endian: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(if little_endian {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn read_ptr_endian(data: &[u8], off: usize, ptr_size: usize, little_endian: bool) -> Option<u64> {
    match ptr_size {
        4 => read_u32_endian(data, off, little_endian).map(u64::from),
        8 => read_u64_endian(data, off, little_endian),
        _ => None,
    }
}

fn read_uvarint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = data.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_cstr_slice(data: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = data.get(off..data.len().min(off.saturating_add(max_len)))?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn parse_go_version_token(slice: &[u8]) -> Option<String> {
    let pos = find_bytes(slice, b"go1.")?;
    let rest = &slice[pos..];
    let mut end = 4usize;
    let mut digits = 0usize;
    while end < rest.len() && end < 24 {
        let b = rest[end];
        if b.is_ascii_alphanumeric() || b == b'.' {
            if b.is_ascii_digit() {
                digits += 1;
            }
            end += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        return None;
    }
    let ver = std::str::from_utf8(&rest[..end]).ok()?;
    Some(ver.to_string())
}

fn extract_go_version(data: &[u8], sections: &[RichSection]) -> Option<String> {
    let magic = b"\xff Go buildinf:";
    let search_in = |slice: &[u8]| -> Option<String> {
        let idx = find_bytes(slice, magic)?;
        let header = slice.get(idx..)?;
        if header.len() >= 34 {
            let ptr_size = header[14];
            let flags = header[15];
            if (ptr_size == 4 || ptr_size == 8) && (flags & 0x02) != 0 {
                // Go 1.18+ inline uvarint length + version string at offset 32
                let mut pos = 32usize;
                if let Some(len) = read_uvarint(header, &mut pos) {
                    let len = len as usize;
                    if (3..=64).contains(&len) {
                        if let Some(ver_bytes) = header.get(pos..pos + len) {
                            let ver = String::from_utf8_lossy(ver_bytes).into_owned();
                            if ver.starts_with("go1.") {
                                return Some(ver);
                            }
                        }
                    }
                }
            }
        }
        parse_go_version_token(&slice[idx..slice.len().min(idx + 256)])
    };

    for s in sections {
        let low = s.name.to_ascii_lowercase();
        if low == ".go.buildinfo" || low == "__go_buildinfo" {
            let start = s.offset as usize;
            let end = start.saturating_add(s.size as usize).min(data.len());
            if start < end {
                if let Some(ver) = search_in(&data[start..end]) {
                    return Some(ver);
                }
            }
        }
    }

    search_in(data)
}

fn parse_gopclntab_slice(
    tab: &[u8],
    sections: &[RichSection],
    image_base: u64,
    little_endian: bool,
) -> Vec<RichSymbol> {
    if tab.len() < 16 {
        return Vec::new();
    }
    let Some(magic) = read_u32_endian(tab, 0, little_endian) else {
        return Vec::new();
    };
    if tab[4] != 0 || tab[5] != 0 {
        return Vec::new();
    }
    let min_lc = tab[6];
    let ptr_size = tab[7] as usize;
    if !matches!(min_lc, 1 | 2 | 4) || !matches!(ptr_size, 4 | 8) {
        return Vec::new();
    }

    let is_118_plus = matches!(magic, 0xffff_fff0 | 0xffff_fff1);
    let is_116 = magic == 0xffff_fffa;
    if !is_118_plus && !is_116 {
        return Vec::new();
    }

    let Some(nfunc) = read_ptr_endian(tab, 8, ptr_size, little_endian) else {
        return Vec::new();
    };
    if nfunc == 0 || nfunc as usize > MAX_GO_SCAN_FUNCS {
        return Vec::new();
    }

    let (text_start, funcname_off, pcln_off) = if is_118_plus {
        let Some(text_start) = read_ptr_endian(tab, 8 + 2 * ptr_size, ptr_size, little_endian)
        else {
            return Vec::new();
        };
        let Some(funcname_off) = read_ptr_endian(tab, 8 + 3 * ptr_size, ptr_size, little_endian)
        else {
            return Vec::new();
        };
        let Some(pcln_off) = read_ptr_endian(tab, 8 + 7 * ptr_size, ptr_size, little_endian)
        else {
            return Vec::new();
        };
        (text_start, funcname_off as usize, pcln_off as usize)
    } else {
        let Some(funcname_off) = read_ptr_endian(tab, 8 + 2 * ptr_size, ptr_size, little_endian)
        else {
            return Vec::new();
        };
        let Some(pcln_off) = read_ptr_endian(tab, 8 + 6 * ptr_size, ptr_size, little_endian)
        else {
            return Vec::new();
        };
        (0u64, funcname_off as usize, pcln_off as usize)
    };

    if funcname_off >= tab.len() || pcln_off >= tab.len() {
        return Vec::new();
    }
    let funcnames = &tab[funcname_off..];
    let ftab = &tab[pcln_off..];

    let mut out = Vec::new();
    let count = nfunc as usize;
    if is_118_plus {
        let entry_bytes = 8usize;
        for i in 0..count {
            let e_off = i.saturating_mul(entry_bytes);
            if e_off + entry_bytes > ftab.len() {
                break;
            }
            let Some(entry_rel) = read_u32_endian(ftab, e_off, little_endian) else {
                break;
            };
            let Some(func_off) = read_u32_endian(ftab, e_off + 4, little_endian) else {
                break;
            };
            let func_off = func_off as usize;
            let Some(func_end) = func_off.checked_add(8) else {
                continue;
            };
            if func_end > ftab.len() {
                continue;
            }
            let Some(name_off) = read_i32_endian(ftab, func_off + 4, little_endian) else {
                continue;
            };
            if name_off < 0 {
                continue;
            }
            let Some(name) = read_cstr_slice(funcnames, name_off as usize, 256) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let va = text_start.saturating_add(u64::from(entry_rel));
            let next_va = ftab
                .get(e_off + entry_bytes..e_off + entry_bytes + 4)
                .and_then(|_| read_u32_endian(ftab, e_off + entry_bytes, little_endian))
                .map(|n| text_start.saturating_add(u64::from(n)))
                .unwrap_or(va);
            let size = next_va.saturating_sub(va);
            out.push(RichSymbol {
                is_user: is_user_symbol(&name),
                name,
                va,
                rva: va.saturating_sub(image_base),
                offset: va_to_offset_in_sections(sections, va),
                size,
                kind: "func".to_string(),
                section: section_name_for_va(sections, va),
            });
        }
    } else {
        let entry_bytes = ptr_size * 2;
        for i in 0..count {
            let e_off = i.saturating_mul(entry_bytes);
            if e_off + entry_bytes > ftab.len() {
                break;
            }
            let Some(va) = read_ptr_endian(ftab, e_off, ptr_size, little_endian) else {
                break;
            };
            let Some(func_off) = read_ptr_endian(ftab, e_off + ptr_size, ptr_size, little_endian)
            else {
                break;
            };
            let func_off = func_off as usize;
            let Some(func_end) = func_off.checked_add(ptr_size + 4) else {
                continue;
            };
            if func_end > ftab.len() {
                continue;
            }
            let Some(name_off) = read_i32_endian(ftab, func_off + ptr_size, little_endian) else {
                continue;
            };
            if name_off < 0 {
                continue;
            }
            let Some(name) = read_cstr_slice(funcnames, name_off as usize, 256) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let next_va = read_ptr_endian(ftab, e_off + entry_bytes, ptr_size, little_endian)
                .unwrap_or(va);
            let size = next_va.saturating_sub(va);
            out.push(RichSymbol {
                is_user: is_user_symbol(&name),
                name,
                va,
                rva: va.saturating_sub(image_base),
                offset: va_to_offset_in_sections(sections, va),
                size,
                kind: "func".to_string(),
                section: section_name_for_va(sections, va),
            });
        }
    }
    out
}

fn extract_go_pclntab_symbols(
    data: &[u8],
    sections: &[RichSection],
    image_base: u64,
    little_endian: bool,
) -> Vec<RichSymbol> {
    for s in sections {
        let low = s.name.to_ascii_lowercase();
        if low == ".gopclntab" || low == "__gopclntab" {
            let start = s.offset as usize;
            let end = start.saturating_add(s.size as usize).min(data.len());
            if start < end {
                let syms = parse_gopclntab_slice(&data[start..end], sections, image_base, little_endian);
                if !syms.is_empty() {
                    return syms;
                }
            }
        }
    }

    // Stripped ELF/PE fallback: scan for Go 1.18/1.20+ pclntab magic header.
    let magics: &[[u8; 4]] = if little_endian {
        &[
            0xffff_fff1u32.to_le_bytes(),
            0xffff_fff0u32.to_le_bytes(),
            0xffff_fffau32.to_le_bytes(),
        ]
    } else {
        &[
            0xffff_fff1u32.to_be_bytes(),
            0xffff_fff0u32.to_be_bytes(),
            0xffff_fffau32.to_be_bytes(),
        ]
    };

    for m in magics {
        let mut pos = 0usize;
        while pos + 16 <= data.len() {
            let Some(rel) = find_bytes(&data[pos..], m) else {
                break;
            };
            let idx = pos + rel;
            if idx + 16 <= data.len() && data[idx + 4] == 0 && data[idx + 5] == 0 {
                let syms =
                    parse_gopclntab_slice(&data[idx..], sections, image_base, little_endian);
                if !syms.is_empty() {
                    return syms;
                }
            }
            pos = idx + 4;
        }
    }

    Vec::new()
}

fn merge_go_symbols(symbols: &mut Vec<RichSymbol>, go_syms: Vec<RichSymbol>) {
    if go_syms.is_empty() {
        return;
    }
    let mut seen: BTreeSet<(u64, String)> =
        symbols.iter().map(|s| (s.va, s.name.clone())).collect();
    let mut runtime_added = 0usize;
    for sym in go_syms {
        if !sym.is_user {
            if runtime_added >= MAX_GO_RUNTIME_SYMBOLS {
                continue;
            }
            runtime_added += 1;
        }
        if seen.insert((sym.va, sym.name.clone())) {
            symbols.push(sym);
        }
    }
}

fn pe_subsystem_name(subsystem: u16) -> Option<String> {
    let s = match subsystem {
        0 => return None,
        pe::IMAGE_SUBSYSTEM_NATIVE => "native",
        pe::IMAGE_SUBSYSTEM_WINDOWS_GUI => "gui",
        pe::IMAGE_SUBSYSTEM_WINDOWS_CUI => "console",
        pe::IMAGE_SUBSYSTEM_OS2_CUI => "os2_cui",
        pe::IMAGE_SUBSYSTEM_POSIX_CUI => "posix_cui",
        pe::IMAGE_SUBSYSTEM_NATIVE_WINDOWS => "native_windows",
        pe::IMAGE_SUBSYSTEM_WINDOWS_CE_GUI => "wince_gui",
        pe::IMAGE_SUBSYSTEM_EFI_APPLICATION => "efi_application",
        pe::IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => "efi_boot_driver",
        pe::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER => "efi_runtime_driver",
        pe::IMAGE_SUBSYSTEM_EFI_ROM => "efi_rom",
        pe::IMAGE_SUBSYSTEM_XBOX => "xbox",
        pe::IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION => "boot_application",
        other => return Some(format!("subsystem_{}", other)),
    };
    Some(s.to_string())
}

fn read_pe_cstr_at_rva(
    data: &[u8],
    sections: &object::read::pe::SectionTable<'_>,
    rva: u32,
) -> Option<String> {
    let slice = sections.pe_data_at(data, rva)?;
    let end = slice
        .iter()
        .take(256)
        .position(|&b| b == 0)
        .unwrap_or_else(|| slice.len().min(256));
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn read_pe_hint_name_at_rva(
    data: &[u8],
    sections: &object::read::pe::SectionTable<'_>,
    rva: u32,
) -> Option<String> {
    let slice = sections.pe_data_at(data, rva)?;
    let rest = slice.get(2..)?;
    let end = rest
        .iter()
        .take(256)
        .position(|&b| b == 0)
        .unwrap_or_else(|| rest.len().min(256));
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn read_compressed_us_len(stream: &[u8], pos: &mut usize) -> Option<usize> {
    let &b0 = stream.get(*pos)?;
    if (b0 & 0x80) == 0 {
        *pos += 1;
        Some(usize::from(b0))
    } else if (b0 & 0xc0) == 0x80 {
        let &b1 = stream.get(*pos + 1)?;
        *pos += 2;
        Some((usize::from(b0 & 0x3f) << 8) | usize::from(b1))
    } else if (b0 & 0xe0) == 0xc0 {
        let &b1 = stream.get(*pos + 1)?;
        let &b2 = stream.get(*pos + 2)?;
        let &b3 = stream.get(*pos + 3)?;
        *pos += 4;
        Some(
            (usize::from(b0 & 0x1f) << 24)
                | (usize::from(b1) << 16)
                | (usize::from(b2) << 8)
                | usize::from(b3),
        )
    } else {
        *pos += 1;
        None
    }
}

fn decode_utf16le_bytes(bytes: &[u8]) -> Option<String> {
    let even_len = bytes.len() & !1;
    if even_len == 0 {
        return None;
    }
    let units: Vec<u16> = bytes[..even_len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn parse_dotnet_assembly_hint(strings_stream: &[u8], tables_stream: Option<&[u8]>) -> Option<String> {
    if let Some(tilde) = tables_stream {
        if tilde.len() >= 24 {
            let heap_sizes = tilde[6];
            let str_idx_size = if (heap_sizes & 0x01) != 0 { 4usize } else { 2usize };
            let valid = u64::from_le_bytes(tilde[8..16].try_into().ok()?);
            let num_tables = valid.count_ones() as usize;
            let rows_start = 24usize.checked_add(num_tables.checked_mul(4)?)?;
            // Table 0 is Module: Generation (u16) followed by Name (#Strings index).
            if (valid & 1) != 0 && tilde.len() >= rows_start + 2 + str_idx_size {
                let name_idx = if str_idx_size == 4 {
                    u32::from_le_bytes(tilde[rows_start + 2..rows_start + 6].try_into().ok()?)
                        as usize
                } else {
                    u16::from_le_bytes(tilde[rows_start + 2..rows_start + 4].try_into().ok()?)
                        as usize
                };
                if let Some(name) = read_cstr_slice(strings_stream, name_idx, 256) {
                    if !name.is_empty() && name != "<Module>" {
                        return Some(name);
                    }
                }
            }
        }
    }

    // Fallback: walk #Strings heap skipping leading empty entry and "<Module>".
    let mut pos = 0usize;
    while pos < strings_stream.len() {
        let slice = &strings_stream[pos..];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let candidate = String::from_utf8_lossy(&slice[..end]).into_owned();
        if !candidate.is_empty() && candidate != "<Module>" {
            return Some(candidate);
        }
        pos = pos.saturating_add(end + 1);
    }
    None
}

fn parse_dotnet_info(
    data: &[u8],
    sections: &object::read::pe::SectionTable<'_>,
    com_dir: &pe::ImageDataDirectory,
) -> Option<DotNetInfo> {
    let cor_rva = com_dir.virtual_address.get(object::LittleEndian);
    if cor_rva == 0 {
        return None;
    }
    let cor_slice = sections.pe_data_at(data, cor_rva)?;
    let (cor_hdr, _) = object::pod::from_bytes::<pe::ImageCor20Header>(cor_slice).ok()?;
    let meta_rva = cor_hdr.meta_data.virtual_address.get(object::LittleEndian);
    let meta_size = cor_hdr.meta_data.size.get(object::LittleEndian) as usize;
    if meta_rva == 0 {
        return None;
    }

    let raw_meta = sections.pe_data_at(data, meta_rva)?;
    let meta = if meta_size > 0 && meta_size <= raw_meta.len() {
        &raw_meta[..meta_size]
    } else {
        raw_meta
    };
    if meta.len() < 20 || &meta[0..4] != b"BSJB" {
        return None;
    }

    let ver_len = u32::from_le_bytes(meta[12..16].try_into().ok()?) as usize;
    let ver_end = 16usize.checked_add(ver_len)?;
    if ver_end > meta.len() {
        return None;
    }
    let ver_raw = &meta[16..ver_end];
    let ver_nul = ver_raw.iter().position(|&b| b == 0).unwrap_or(ver_raw.len());
    let runtime_version = String::from_utf8_lossy(&ver_raw[..ver_nul]).into_owned();

    let mut pos = ver_len
        .checked_add(3)
        .and_then(|v| (v & !3).checked_add(16))?;
    if pos + 4 > meta.len() {
        return Some(DotNetInfo {
            runtime_version,
            assembly_name: None,
            user_strings: Vec::new(),
        });
    }
    let num_streams = u16::from_le_bytes([meta[pos + 2], meta[pos + 3]]) as usize;
    pos += 4;

    let mut strings_stream: Option<&[u8]> = None;
    let mut us_stream: Option<&[u8]> = None;
    let mut tilde_stream: Option<&[u8]> = None;

    for _ in 0..num_streams.min(32) {
        if pos + 8 > meta.len() {
            break;
        }
        let s_off = u32::from_le_bytes(meta[pos..pos + 4].try_into().ok()?) as usize;
        let s_size = u32::from_le_bytes(meta[pos + 4..pos + 8].try_into().ok()?) as usize;
        pos += 8;

        let name_slice = &meta[pos..meta.len().min(pos + 64)];
        let Some(nul) = name_slice.iter().position(|&b| b == 0) else {
            break;
        };
        let stream_name = String::from_utf8_lossy(&name_slice[..nul]).into_owned();
        let padded_name_len = ((nul + 1) + 3) & !3;
        pos = pos.saturating_add(padded_name_len);

        if let Some(s_end) = s_off.checked_add(s_size) {
            if let Some(stream_bytes) = meta.get(s_off..s_end) {
                match stream_name.as_str() {
                    "#Strings" => strings_stream = Some(stream_bytes),
                    "#US" => us_stream = Some(stream_bytes),
                    "#~" | "#-" => tilde_stream = Some(stream_bytes),
                    _ => {}
                }
            }
        }
    }

    let assembly_name = strings_stream.and_then(|s| parse_dotnet_assembly_hint(s, tilde_stream));
    let mut user_strings = Vec::new();
    if let Some(us) = us_stream {
        let mut upos = if us.first() == Some(&0) { 1usize } else { 0usize };
        while upos < us.len() && user_strings.len() < MAX_DOTNET_USER_STRINGS {
            let Some(blob_len) = read_compressed_us_len(us, &mut upos) else {
                break;
            };
            if blob_len == 0 {
                continue;
            }
            let Some(blob_end) = upos.checked_add(blob_len) else {
                break;
            };
            let Some(blob) = us.get(upos..blob_end) else {
                break;
            };
            upos = blob_end;

            let utf16_slice = if blob_len % 2 == 1 {
                &blob[..blob_len - 1]
            } else {
                blob
            };
            if let Some(s) = decode_utf16le_bytes(utf16_slice) {
                user_strings.push(s);
            }
        }
    }

    Some(DotNetInfo {
        runtime_version,
        assembly_name,
        user_strings,
    })
}

fn parse_pe_rich<Pe: ImageNtHeaders>(data: &[u8]) -> Option<NativeRichInfo> {
    let pe = PeFile::<Pe>::parse(data).ok()?;
    let le = object::LittleEndian;
    let is_64 = pe.is_64();
    let format = if is_64 { "PE32+" } else { "PE32" }.to_string();
    let bitness = if is_64 { 64 } else { 32 };

    let machine = pe.nt_headers().file_header().machine.get(le);
    let arch = match pe.architecture() {
        Architecture::Unknown => match machine {
            pe::IMAGE_FILE_MACHINE_RISCV32 => "riscv32".to_string(),
            pe::IMAGE_FILE_MACHINE_RISCV64 => "riscv64".to_string(),
            pe::IMAGE_FILE_MACHINE_THUMB => "arm".to_string(),
            _ => "unknown".to_string(),
        },
        other => arch_to_string(other),
    };

    let opt = pe.nt_headers().optional_header();
    let image_base = opt.image_base();
    let entry_rva = u64::from(opt.address_of_entry_point());
    let entry_va = if entry_rva != 0 {
        image_base.wrapping_add(entry_rva)
    } else {
        0
    };
    let subsystem = pe_subsystem_name(opt.subsystem());
    let mut warnings = Vec::new();

    let mut sections = Vec::new();
    let mut max_sec_raw_end = u64::from(opt.size_of_headers());
    for sec in pe.sections() {
        let hdr = sec.pe_section();
        let name = match sec.name_bytes() {
            Ok(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Err(_) => {
                let raw = hdr.raw_name();
                if raw.is_empty() {
                    format!("sec_{}", sec.index().0)
                } else {
                    warnings.push("Failed to resolve COFF long section name".to_string());
                    String::from_utf8_lossy(raw).into_owned()
                }
            }
        };
        let va = sec.address();
        let rva = va.saturating_sub(image_base);
        let raw_ptr = u64::from(hdr.pointer_to_raw_data.get(le));
        let raw_size = u64::from(hdr.size_of_raw_data.get(le));
        let virtual_size = u64::from(hdr.virtual_size.get(le));
        let chars = hdr.characteristics.get(le);

        if raw_ptr > 0 && raw_size > 0 {
            max_sec_raw_end = max_sec_raw_end.max(raw_ptr.saturating_add(raw_size));
        }

        let r = if (chars & pe::IMAGE_SCN_MEM_READ) != 0 { 'r' } else { '-' };
        let w = if (chars & pe::IMAGE_SCN_MEM_WRITE) != 0 { 'w' } else { '-' };
        let x = if (chars & pe::IMAGE_SCN_MEM_EXECUTE) != 0 { 'x' } else { '-' };
        let permissions = format!("{}{}{}", r, w, x);

        let is_code = permissions.contains('x')
            || (chars & pe::IMAGE_SCN_CNT_CODE) != 0
            || sec.kind() == SectionKind::Text;
        let is_debug = sec.kind() == SectionKind::Debug || is_debug_section_name(&name);

        let start = raw_ptr as usize;
        let end = start.saturating_add(raw_size as usize).min(data.len());
        let entropy = if raw_ptr > 0 && start < end {
            shannon_entropy(&data[start..end])
        } else {
            0.0
        };

        sections.push(RichSection {
            name,
            va,
            rva,
            offset: raw_ptr,
            size: raw_size,
            virtual_size,
            permissions,
            entropy,
            is_code,
            is_debug,
        });
    }

    let entry_off = va_to_offset_in_sections(&sections, entry_va);

    // .pdata RUNTIME_FUNCTION (x64 PE32+)
    let mut pdata_functions = Vec::new();
    if is_64 && arch != "aarch64" {
        let exc_slice = pe
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
            .and_then(|dd| dd.data(data, &pe.section_table()).ok())
            .filter(|b| !b.is_empty())
            .or_else(|| {
                pe.section_by_name(".pdata")
                    .and_then(|s| s.data().ok())
            });
        if let Some(bytes) = exc_slice {
            for chunk in bytes.chunks_exact(12).take(MAX_PDATA_FUNCTIONS) {
                let begin = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
                let end = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
                if begin != 0 && end > begin {
                    pdata_functions.push((
                        image_base.wrapping_add(u64::from(begin)),
                        image_base.wrapping_add(u64::from(end)),
                    ));
                }
            }
            pdata_functions.sort_unstable();
            pdata_functions.dedup();
        }
    }
    let pdata_size_map: BTreeMap<u64, u64> = pdata_functions
        .iter()
        .map(|&(b, e)| (b, e.saturating_sub(b)))
        .collect();

    // COFF Symbols + CRT/MinGW detection
    let mut symbols = Vec::new();
    let mut seen_syms = BTreeSet::new();
    let mut saw_coff_symbols = false;
    let mut has_mingw_or_crt = contains_bytes(data, b"__mingw")
        || contains_bytes(data, b"_pei386_runtime_relocator")
        || contains_bytes(data, b"__security_cookie")
        || contains_bytes(data, b"__scrt_");

    for sym in pe.symbols() {
        if !sym.is_definition() {
            continue;
        }
        saw_coff_symbols = true;
        if matches!(sym.kind(), SymbolKind::File | SymbolKind::Section) {
            continue;
        }
        let Ok(name_bytes) = sym.name_bytes() else {
            continue;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name.is_empty() {
            continue;
        }
        if name.starts_with("__mingw") || name.starts_with("___mingw") || name == "_pei386_runtime_relocator" {
            has_mingw_or_crt = true;
        }
        let va = sym.address();
        if !seen_syms.insert((va, name.clone())) {
            continue;
        }
        let rva = va.saturating_sub(image_base);
        let offset = va_to_offset_in_sections(&sections, va);
        let sec_idx = sym.section_index().map(|i| i.0.saturating_sub(1));
        let sec_ref = sec_idx.and_then(|idx| sections.get(idx));
        let section_name = sec_ref
            .map(|s| s.name.clone())
            .or_else(|| section_name_for_va(&sections, va));
        let sec_is_code = sec_ref.map_or(false, |s| s.is_code);
        let kind = symbol_kind_str(sym.kind(), &name, sec_is_code, sym.is_global()).to_string();
        let mut size = sym.size();
        if size == 0 {
            if let Some(&pdata_sz) = pdata_size_map.get(&va) {
                size = pdata_sz;
            }
        }
        let is_user = is_user_symbol(&name);
        symbols.push(RichSymbol {
            name,
            va,
            rva,
            offset,
            size,
            kind,
            section: section_name,
            is_user,
        });
    }

    // Collect raw imports first so we know if msvcrt/ucrt is present before classifying VirtualProtect.
    struct RawImport {
        library: String,
        symbol: String,
        iat_va: Option<u64>,
    }
    let collect_cross_section_thunks = |library: &str,
                                        lookup_rva: u32,
                                        iat_rva: u32,
                                        out: &mut Vec<RawImport>| {
        if lookup_rva == 0 {
            return;
        }
        let Some(slice) = pe.section_table().pe_data_at(data, lookup_rva) else {
            return;
        };
        let step = if is_64 { 8usize } else { 4usize };
        let ptr_step = step as u64;
        for (idx, chunk) in slice
            .chunks_exact(step)
            .take(crate::formats::MAX_IMPORTS)
            .enumerate()
        {
            let val = if is_64 {
                u64::from_le_bytes(chunk.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
            };
            if val == 0 {
                break;
            }
            let is_ordinal = if is_64 {
                (val & (1u64 << 63)) != 0
            } else {
                (val & (1u64 << 31)) != 0
            };
            let sym_name = if is_ordinal {
                Some(format!("ordinal#{}", (val & 0xffff) as u16))
            } else {
                let hint_rva = (val & 0x7fff_ffff) as u32;
                read_pe_hint_name_at_rva(data, &pe.section_table(), hint_rva)
            };
            if let Some(sym) = sym_name {
                if !sym.is_empty() {
                    let thunk_iat_va = if iat_rva != 0 {
                        Some(
                            image_base
                                .wrapping_add(u64::from(iat_rva).saturating_add((idx as u64) * ptr_step)),
                        )
                    } else {
                        None
                    };
                    out.push(RawImport {
                        library: library.to_string(),
                        symbol: sym,
                        iat_va: thunk_iat_va,
                    });
                }
            }
        }
    };
    let mut raw_imports = Vec::new();
    let ptr_bytes = if is_64 { 8u64 } else { 4u64 };

    if let Ok(Some(import_table)) = pe.import_table() {
        if let Ok(mut descs) = import_table.descriptors() {
            let mut desc_count = 0usize;
            while let Ok(Some(desc)) = descs.next() {
                desc_count += 1;
                if desc_count > 512 {
                    break;
                }
                let dll_rva = desc.name.get(le);
                let library = import_table
                    .name(dll_rva)
                    .ok()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .or_else(|| read_pe_cstr_at_rva(data, &pe.section_table(), dll_rva))
                    .unwrap_or_default();

                let lib_low = library.to_ascii_lowercase();
                if lib_low == "msvcrt.dll"
                    || lib_low.starts_with("api-ms-win-crt-")
                    || lib_low.starts_with("vcruntime")
                    || lib_low == "ucrtbase.dll"
                {
                    has_mingw_or_crt = true;
                }

                let ilt_rva = desc.original_first_thunk.get(le);
                let iat_rva = desc.first_thunk.get(le);
                let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };

                let before_len = raw_imports.len();
                if let Ok(mut thunks) = import_table.thunks(lookup_rva) {
                    let mut idx = 0u64;
                    while let Ok(Some(thunk)) = thunks.next::<Pe>() {
                        if idx >= 4096 {
                            break;
                        }
                        let thunk_iat_va = if iat_rva != 0 {
                            Some(image_base.wrapping_add(u64::from(iat_rva).saturating_add(idx * ptr_bytes)))
                        } else {
                            None
                        };
                        let sym_name = if thunk.is_ordinal() {
                            Some(format!("ordinal#{}", thunk.ordinal()))
                        } else {
                            let hint_rva = thunk.address();
                            import_table
                                .hint_name(hint_rva)
                                .ok()
                                .map(|(_, n)| String::from_utf8_lossy(n).into_owned())
                                .or_else(|| read_pe_hint_name_at_rva(data, &pe.section_table(), hint_rva))
                        };
                        if let Some(sym) = sym_name {
                            if !sym.is_empty() {
                                raw_imports.push(RawImport {
                                    library: library.clone(),
                                    symbol: sym,
                                    iat_va: thunk_iat_va,
                                });
                            }
                        }
                        idx += 1;
                    }
                }
                if raw_imports.len() == before_len && lookup_rva != 0 {
                    collect_cross_section_thunks(&library, lookup_rva, iat_rva, &mut raw_imports);
                }
            }
        }
    }

    // Delay-load imports
    if let Ok(Some(delay_table)) = pe
        .data_directories()
        .delay_load_import_table(data, &pe.section_table())
    {
        if let Ok(mut descs) = delay_table.descriptors() {
            let mut dcount = 0usize;
            while let Ok(Some(desc)) = descs.next() {
                dcount += 1;
                if dcount > 256 {
                    break;
                }
                let dll_rva = desc.dll_name_rva.get(le);
                let library = delay_table
                    .name(dll_rva)
                    .ok()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .or_else(|| read_pe_cstr_at_rva(data, &pe.section_table(), dll_rva))
                    .unwrap_or_default();
                let int_rva = desc.import_name_table_rva.get(le);
                let iat_rva = desc.import_address_table_rva.get(le);
                let before_len = raw_imports.len();
                if let Ok(mut thunks) = delay_table.thunks(int_rva) {
                    let mut idx = 0u64;
                    while let Ok(Some(thunk)) = thunks.next::<Pe>() {
                        if idx >= 4096 {
                            break;
                        }
                        let thunk_iat_va = if iat_rva != 0 {
                            Some(image_base.wrapping_add(u64::from(iat_rva).saturating_add(idx * ptr_bytes)))
                        } else {
                            None
                        };
                        let sym_name = match delay_table.import::<Pe>(thunk) {
                            Ok(Import::Ordinal(ord)) => Some(format!("ordinal#{}", ord)),
                            Ok(Import::Name(_, n)) => Some(String::from_utf8_lossy(n).into_owned()),
                            Err(_) if !thunk.is_ordinal() => {
                                read_pe_hint_name_at_rva(data, &pe.section_table(), thunk.address())
                            }
                            Err(_) => None,
                        };
                        if let Some(sym) = sym_name {
                            if !sym.is_empty() {
                                raw_imports.push(RawImport {
                                    library: library.clone(),
                                    symbol: sym,
                                    iat_va: thunk_iat_va,
                                });
                            }
                        }
                        idx += 1;
                    }
                }
                if raw_imports.len() == before_len && int_rva != 0 {
                    collect_cross_section_thunks(&library, int_rva, iat_rva, &mut raw_imports);
                }
            }
        }
    }

    let mut imports = Vec::with_capacity(raw_imports.len());
    let mut plt_stubs = Vec::new();
    for imp in raw_imports {
        let (category, likely_crt) = classify_import(&imp.library, &imp.symbol, has_mingw_or_crt);
        if let Some(iat_va) = imp.iat_va {
            plt_stubs.push((iat_va, imp.symbol.clone()));
        }
        imports.push(RichImport {
            library: imp.library,
            symbol: imp.symbol,
            category,
            likely_crt,
            iat_va: imp.iat_va,
        });
    }

    // Exports
    let mut exports = Vec::new();
    if let Ok(Some(export_table)) = pe.export_table() {
        for (name_ptr, addr_idx) in export_table.name_iter() {
            let Ok(name_bytes) = export_table.name_from_pointer(name_ptr) else {
                continue;
            };
            let Ok(target_rva) = export_table.address_by_index(u32::from(addr_idx)) else {
                continue;
            };
            if export_table.is_forward(target_rva) {
                continue;
            }
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            if name.is_empty() {
                continue;
            }
            let rva = u64::from(target_rva);
            let va = image_base.wrapping_add(rva);
            let offset = va_to_offset_in_sections(&sections, va);
            let section = section_name_for_va(&sections, va);
            let sec_is_code = section
                .as_ref()
                .and_then(|sn| sections.iter().find(|s| &s.name == sn))
                .map_or(false, |s| s.is_code);
            let is_user = is_user_symbol(&name);
            exports.push(RichSymbol {
                name,
                va,
                rva,
                offset,
                size: pdata_size_map.get(&va).copied().unwrap_or(0),
                kind: if sec_is_code { "func" } else { "data" }.to_string(),
                section,
                is_user,
            });
        }
    }

    // Rich Header
    let rich_header = pe
        .rich_header_info()
        .map(|rh| {
            rh.unmasked_entries()
                .map(|e| {
                    let comp_id = ((e.comp_id >> 16) & 0xffff) as u16;
                    let build_id = (e.comp_id & 0xffff) as u16;
                    (comp_id, build_id, e.count)
                })
                .collect()
        })
        .unwrap_or_default();

    // PDB CodeView RSDS path
    let pdb_path = pe
        .pdb_info()
        .ok()
        .flatten()
        .map(|cv| {
            let s = String::from_utf8_lossy(cv.path());
            s.trim_end_matches('\0').to_string()
        })
        .filter(|s| !s.is_empty());

    // TLS callbacks
    let mut tls_callbacks = Vec::new();
    if let Some(tls_dir) = pe.data_directory(pe::IMAGE_DIRECTORY_ENTRY_TLS) {
        if let Some(tls_bytes) = pe
            .section_table()
            .pe_data_at(data, tls_dir.virtual_address.get(le))
        {
            let cb_va = if is_64 {
                object::pod::from_bytes::<pe::ImageTlsDirectory64>(tls_bytes)
                    .ok()
                    .map(|(t, _)| t.address_of_call_backs.get(le))
            } else {
                object::pod::from_bytes::<pe::ImageTlsDirectory32>(tls_bytes)
                    .ok()
                    .map(|(t, _)| u64::from(t.address_of_call_backs.get(le)))
            };
            if let Some(va) = cb_va.filter(|&v| v != 0) {
                if let Some(cb_rva) = va.checked_sub(image_base).and_then(|r| u32::try_from(r).ok()) {
                    if let Some(cb_slice) = pe.section_table().pe_data_at(data, cb_rva) {
                        let step = if is_64 { 8 } else { 4 };
                        for chunk in cb_slice.chunks_exact(step).take(MAX_TLS_CALLBACKS) {
                            let val = if is_64 {
                                u64::from_le_bytes(chunk.try_into().unwrap())
                            } else {
                                u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
                            };
                            if val == 0 {
                                break;
                            }
                            tls_callbacks.push(val);
                        }
                    }
                }
            }
        }
    }

    // .NET CLR Header + Metadata
    let dot_net = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        .and_then(|dd| parse_dotnet_info(data, &pe.section_table(), dd));

    // Go version & .gopclntab
    let go_version = extract_go_version(data, &sections);
    let go_syms = extract_go_pclntab_symbols(data, &sections, image_base, true);
    merge_go_symbols(&mut symbols, go_syms);

    // Overlay calculation: max(max_section_raw_end, coff_symtab_and_strtab_end, pe_cert_table_end)
    let file_hdr = pe.nt_headers().file_header();
    let sym_ptr = u64::from(file_hdr.pointer_to_symbol_table.get(le));
    let sym_cnt = u64::from(file_hdr.number_of_symbols.get(le));
    let mut coff_end = 0u64;
    if sym_ptr != 0 && sym_ptr < data.len() as u64 {
        let symtab_end = sym_ptr.saturating_add(sym_cnt.saturating_mul(18));
        coff_end = symtab_end.min(data.len() as u64);
        if symtab_end + 4 <= data.len() as u64 {
            let str_len = u64::from(
                u32::from_le_bytes(data[symtab_end as usize..symtab_end as usize + 4].try_into().unwrap()),
            );
            if str_len >= 4 {
                coff_end = symtab_end.saturating_add(str_len).min(data.len() as u64);
            }
        }
    }
    let cert_end = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .map(|dd| {
            // IMAGE_DIRECTORY_ENTRY_SECURITY uses virtual_address as a raw file offset.
            let off = u64::from(dd.virtual_address.get(le));
            let sz = u64::from(dd.size.get(le));
            if off > 0 && sz > 0 {
                off.saturating_add(sz).min(data.len() as u64)
            } else {
                0
            }
        })
        .unwrap_or(0);
    let expected_end = max_sec_raw_end.max(coff_end).max(cert_end);
    let overlay = compute_overlay(data, expected_end);

    // Mitigations
    let dll_chars = opt.dll_characteristics();
    let has_load_cfg_cookie = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        .and_then(|dd| pe.section_table().pe_data_at(data, dd.virtual_address.get(le)))
        .map_or(false, |bytes| {
            if is_64 {
                object::pod::from_bytes::<pe::ImageLoadConfigDirectory64>(bytes)
                    .ok()
                    .map_or(false, |(lc, _)| lc.security_cookie.get(le) != 0)
            } else {
                object::pod::from_bytes::<pe::ImageLoadConfigDirectory32>(bytes)
                    .ok()
                    .map_or(false, |(lc, _)| lc.security_cookie.get(le) != 0)
            }
        });
    let has_canary = has_load_cfg_cookie
        || contains_bytes(data, b"__security_cookie")
        || contains_bytes(data, b"__security_check_cookie")
        || contains_bytes(data, b"__stack_chk_fail")
        || symbols.iter().any(|s| s.name.contains("security_cookie"))
        || imports
            .iter()
            .any(|i| i.symbol == "__stack_chk_fail" || i.symbol == "__stack_chk_guard");

    let mitigations = vec![
        (
            "aslr".to_string(),
            (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
        ),
        (
            "dep".to_string(),
            (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
        ),
        (
            "cfg".to_string(),
            (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
        ),
        (
            "no_seh".to_string(),
            (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0,
        ),
        ("canary".to_string(), has_canary),
    ];

    let has_dwarf = sections.iter().any(|s| s.is_debug);
    let stripped = !saw_coff_symbols;

    Some(NativeRichInfo {
        format,
        arch,
        bitness,
        little_endian: true,
        subsystem,
        image_base,
        entry_va,
        entry_rva,
        entry_off,
        sections,
        symbols,
        pdata_functions,
        plt_stubs,
        imports,
        exports,
        pdb_path,
        rich_header,
        tls_callbacks,
        dot_net,
        go_version,
        interp: None,
        soname: None,
        has_dwarf,
        stripped,
        overlay,
        mitigations,
        warnings,
    })
}

fn match_plt_stub_for_got(
    plt_bytes: &[u8],
    plt_va: u64,
    got_va: u64,
    arch: &str,
    little_endian: bool,
) -> Option<u64> {
    if !little_endian {
        return None;
    }
    match arch {
        "x86_64" => {
            // Scan 16-byte PLT slots (handles standard `ff 25 disp32` and CET `endbr64` + `ff 25 disp32`).
            for (idx, chunk) in plt_bytes.chunks_exact(16).enumerate() {
                let stub_va = plt_va.saturating_add((idx as u64) * 16);
                for off in 0..=10usize {
                    if chunk.get(off..off + 2) == Some(&[0xff, 0x25]) {
                        if let Some(disp) = chunk
                            .get(off + 2..off + 6)
                            .and_then(|b| b.try_into().ok())
                            .map(i32::from_le_bytes)
                        {
                            let next_rip = stub_va.wrapping_add((off + 6) as u64);
                            let target = next_rip.wrapping_add(i64::from(disp) as u64);
                            if target == got_va {
                                return Some(stub_va);
                            }
                        }
                    }
                }
            }
            None
        }
        "x86" => {
            for (idx, chunk) in plt_bytes.chunks_exact(16).enumerate() {
                let stub_va = plt_va.saturating_add((idx as u64) * 16);
                if chunk.get(0..2) == Some(&[0xff, 0x25]) {
                    if let Some(addr) = chunk
                        .get(2..6)
                        .and_then(|b| b.try_into().ok())
                        .map(u32::from_le_bytes)
                    {
                        if u64::from(addr) == got_va {
                            return Some(stub_va);
                        }
                    }
                }
            }
            None
        }
        "aarch64" => {
            for (idx, chunk) in plt_bytes.chunks_exact(16).enumerate() {
                let stub_va = plt_va.saturating_add((idx as u64) * 16);
                let i0 = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
                let i1 = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
                if (i0 & 0x9f00_001f) == 0x9000_0010 && (i1 & 0xffc0_03ff) == 0xf940_0211 {
                    let immlo = i64::from((i0 >> 29) & 0x3);
                    let immhi = i64::from((i0 >> 5) & 0x7_ffff);
                    let imm21 = ((immhi << 2) | immlo) << 43 >> 43;
                    let page_va = (stub_va & !0xfff).wrapping_add((imm21 << 12) as u64);
                    let imm12 = u64::from((i1 >> 10) & 0xfff) << 3;
                    if page_va.wrapping_add(imm12) == got_va {
                        return Some(stub_va);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn parse_elf_plt_stubs<Elf: ElfFileHeader<Endian = Endianness>>(
    elf: &ElfFile<'_, Elf>,
    endian: Endianness,
    data: &[u8],
    arch: &str,
) -> Vec<(u64, String)> {
    let hdr = elf.elf_header();
    let is_mips64el = hdr.e_machine(endian) == elf::EM_MIPS
        && hdr.is_class_64()
        && endian.is_little_endian();

    let sec_table = elf.elf_section_table();
    let dyn_syms = elf.elf_dynamic_symbol_table();

    let mut jmprel_addr = None;
    if let Ok(Some((dyn_entries, _))) = sec_table.dynamic(endian, data) {
        for entry in dyn_entries {
            if entry.tag32(endian) == Some(elf::DT_JMPREL) {
                jmprel_addr = Some(entry.d_val(endian).into());
                break;
            }
        }
    }

    // Locate .rela.plt / .rel.plt (or section matching DT_JMPREL)
    let mut plt_relocs: Vec<(u64, String)> = Vec::new();
    for sec in sec_table.iter() {
        let sh_type = sec.sh_type(endian);
        if sh_type != elf::SHT_RELA && sh_type != elf::SHT_REL {
            continue;
        }
        let sec_name = sec_table
            .section_name(endian, sec)
            .ok()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("");
        let matches_jmprel = jmprel_addr.map_or(false, |a| a != 0 && a == sec.sh_addr(endian).into());
        if sec_name != ".rela.plt" && sec_name != ".rel.plt" && !matches_jmprel {
            continue;
        }

        let linked_syms = sec_table
            .symbol_table_by_index(endian, data, sec.link(endian))
            .ok();
        let sym_tab = linked_syms.as_ref().unwrap_or(dyn_syms);

        let push_reloc = |r_offset: u64, sym_idx: u32, out: &mut Vec<(u64, String)>| {
            if sym_idx == 0 {
                return;
            }
            if let Ok(sym) = sym_tab.symbol(SymbolIndex(sym_idx as usize)) {
                if let Ok(nb) = sym_tab.symbol_name(endian, sym) {
                    let name = String::from_utf8_lossy(nb).into_owned();
                    if !name.is_empty() {
                        out.push((r_offset, name));
                    }
                }
            }
        };

        if sh_type == elf::SHT_RELA {
            if let Ok(relas) = sec.data_as_array::<Elf::Rela, _>(endian, data) {
                for r in relas {
                    push_reloc(
                        r.r_offset(endian).into(),
                        r.r_sym(endian, is_mips64el),
                        &mut plt_relocs,
                    );
                }
            }
        } else if let Ok(rels) = sec.data_as_array::<Elf::Rel, _>(endian, data) {
            for r in rels {
                push_reloc(r.r_offset(endian).into(), r.r_sym(endian), &mut plt_relocs);
            }
        }
        break;
    }

    if plt_relocs.is_empty() {
        return Vec::new();
    }

    let plt_sec = elf.section_by_name(".plt.sec");
    let plt_main = elf.section_by_name(".plt");
    let plt_sec_data = plt_sec.as_ref().and_then(|s| s.data().ok());
    let plt_main_data = plt_main.as_ref().and_then(|s| s.data().ok());
    let little_endian = endian.is_little_endian();

    let mut stubs = Vec::with_capacity(plt_relocs.len());
    for (idx, (got_va, name)) in plt_relocs.iter().enumerate() {
        let mut resolved = None;
        if let (Some(sec), Some(bytes)) = (&plt_sec, plt_sec_data) {
            resolved = match_plt_stub_for_got(bytes, sec.address(), *got_va, arch, little_endian);
        }
        if resolved.is_none() {
            if let (Some(sec), Some(bytes)) = (&plt_main, plt_main_data) {
                resolved = match_plt_stub_for_got(bytes, sec.address(), *got_va, arch, little_endian);
            }
        }
        if resolved.is_none() {
            if let Some(sec) = &plt_sec {
                let addr = sec.address().saturating_add((idx as u64) * 16);
                if addr < sec.address().saturating_add(sec.size()) {
                    resolved = Some(addr);
                }
            } else if let Some(sec) = &plt_main {
                let header_sz = if arch == "aarch64" { 32u64 } else { 16u64 };
                let needed_with_hdr = header_sz + (plt_relocs.len() as u64) * 16;
                let base_skip = if sec.size() >= needed_with_hdr {
                    header_sz
                } else {
                    0
                };
                let addr = sec.address().saturating_add(base_skip + (idx as u64) * 16);
                if addr < sec.address().saturating_add(sec.size()) {
                    resolved = Some(addr);
                }
            }
        }
        if let Some(va) = resolved {
            stubs.push((va, name.clone()));
        }
    }
    stubs
}

fn parse_elf_rich<Elf: ElfFileHeader<Endian = Endianness>>(data: &[u8]) -> Option<NativeRichInfo> {
    let elf = ElfFile::<Elf>::parse(data).ok()?;
    let endian = elf.endian();
    let little_endian = endian.is_little_endian();
    let is_64 = elf.is_64();
    let format = if is_64 { "ELF64" } else { "ELF32" }.to_string();
    let bitness = if is_64 { 64 } else { 32 };
    let arch = arch_to_string(elf.architecture());

    let hdr = elf.elf_header();
    let e_type = hdr.e_type(endian);
    let entry_va = elf.entry();

    // Base VA from lowest PT_LOAD segment with p_offset == 0 (0 for ET_DYN/PIE or section-only ELFs).
    let mut image_base = 0u64;
    let mut has_base_load = false;
    let mut interp = None;
    let mut nx_enabled = true;
    let mut has_relro = false;
    let mut max_seg_raw_end = 0u64;

    for ph in elf.elf_program_headers() {
        let p_type = ph.p_type(endian);
        let p_flags = ph.p_flags(endian);
        let p_offset: u64 = ph.p_offset(endian).into();
        let p_vaddr: u64 = ph.p_vaddr(endian).into();
        let p_filesz: u64 = ph.p_filesz(endian).into();

        if p_filesz > 0 {
            max_seg_raw_end = max_seg_raw_end.max(p_offset.saturating_add(p_filesz));
        }
        match p_type {
            elf::PT_LOAD => {
                if p_offset == 0 && (!has_base_load || p_vaddr < image_base) {
                    image_base = p_vaddr;
                    has_base_load = true;
                }
            }
            elf::PT_INTERP => {
                if let Ok(bytes) = ph.data(endian, data) {
                    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                    let s = String::from_utf8_lossy(&bytes[..nul]).into_owned();
                    if !s.is_empty() {
                        interp = Some(s);
                    }
                }
            }
            elf::PT_GNU_STACK => {
                nx_enabled = (p_flags & elf::PF_X) == 0;
            }
            elf::PT_GNU_RELRO => {
                has_relro = true;
            }
            _ => {}
        }
    }

    if e_type == elf::ET_DYN {
        image_base = 0;
    }
    let entry_rva = entry_va.saturating_sub(image_base);

    // Sections
    let mut sections = Vec::new();
    let mut max_sec_raw_end = 0u64;
    for sec in elf.sections() {
        let name = sec
            .name_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|_| format!("sec_{}", sec.index().0));
        if sec.index().0 == 0 && name.is_empty() {
            continue;
        }
        let va = sec.address();
        let rva = va.saturating_sub(image_base);
        let virtual_size = sec.size();
        let (offset, size) = match sec.file_range() {
            Some((o, s)) => (o, s),
            None => (sec.elf_section_header().sh_offset(endian).into(), 0),
        };
        if size > 0 {
            max_sec_raw_end = max_sec_raw_end.max(offset.saturating_add(size));
        }
        let sh_flags = match sec.flags() {
            SectionFlags::Elf { sh_flags } => sh_flags,
            _ => 0,
        };
        let r = if (sh_flags & u64::from(elf::SHF_ALLOC)) != 0 { 'r' } else { '-' };
        let w = if (sh_flags & u64::from(elf::SHF_WRITE)) != 0 { 'w' } else { '-' };
        let x = if (sh_flags & u64::from(elf::SHF_EXECINSTR)) != 0 { 'x' } else { '-' };
        let permissions = format!("{}{}{}", r, w, x);
        let is_code = permissions.contains('x') || sec.kind() == SectionKind::Text;
        let is_debug = sec.kind() == SectionKind::Debug || is_debug_section_name(&name);

        let start = offset as usize;
        let end = start.saturating_add(size as usize).min(data.len());
        let entropy = if size > 0 && start < end {
            shannon_entropy(&data[start..end])
        } else {
            0.0
        };

        sections.push(RichSection {
            name,
            va,
            rva,
            offset,
            size,
            virtual_size,
            permissions,
            entropy,
            is_code,
            is_debug,
        });
    }

    let entry_off = va_to_offset_in_sections(&sections, entry_va);

    // Dynamic section: DT_SONAME, DT_NEEDED, DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW
    let mut soname = None;
    let mut dt_needed = Vec::new();
    let mut bind_now = false;
    let sec_table = elf.elf_section_table();
    if let Ok(Some((dyn_entries, str_sec_idx))) = sec_table.dynamic(endian, data) {
        let dyn_strs = sec_table
            .strings(endian, data, str_sec_idx)
            .unwrap_or_default();
        for entry in dyn_entries {
            let Some(tag) = entry.tag32(endian) else {
                continue;
            };
            let val: u64 = entry.d_val(endian).into();
            match tag {
                elf::DT_NULL => break,
                elf::DT_NEEDED => {
                    if let Ok(s) = entry.string(endian, dyn_strs) {
                        let lib = String::from_utf8_lossy(s).into_owned();
                        if !lib.is_empty() {
                            dt_needed.push(lib);
                        }
                    }
                }
                elf::DT_SONAME => {
                    if let Ok(s) = entry.string(endian, dyn_strs) {
                        let so = String::from_utf8_lossy(s).into_owned();
                        if !so.is_empty() {
                            soname = Some(so);
                        }
                    }
                }
                elf::DT_BIND_NOW => bind_now = true,
                elf::DT_FLAGS if (val & u64::from(elf::DF_BIND_NOW)) != 0 => bind_now = true,
                elf::DT_FLAGS_1 if (val & u64::from(elf::DF_1_NOW)) != 0 => bind_now = true,
                _ => {}
            }
        }
    }

    // Symbols from .symtab first, then .dynsym definitions
    let mut symbols = Vec::new();
    let mut seen_syms = BTreeSet::new();
    let mut has_symtab_defs = false;
    let mut dyn_size_by_name: BTreeMap<String, u64> = BTreeMap::new();

    for (from_symtab, sym) in elf
        .symbols()
        .map(|s| (true, s))
        .chain(elf.dynamic_symbols().map(|s| (false, s)))
    {
        if sym.is_undefined() || matches!(sym.kind(), SymbolKind::File | SymbolKind::Section) {
            continue;
        }
        let Ok(name_bytes) = sym.name_bytes() else {
            continue;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name.is_empty() {
            continue;
        }
        let va = sym.address();
        if va == 0 {
            continue;
        }
        if from_symtab {
            has_symtab_defs = true;
        } else {
            dyn_size_by_name.insert(name.clone(), sym.size());
        }
        if !seen_syms.insert((va, name.clone())) {
            continue;
        }
        let sec_idx = sym.section_index().map(|i| i.0.saturating_sub(1));
        let sec_ref = sec_idx.and_then(|idx| sections.get(idx));
        let section = sec_ref
            .map(|s| s.name.clone())
            .or_else(|| section_name_for_va(&sections, va));
        let sec_is_code = sec_ref.map_or(false, |s| s.is_code);
        let kind = symbol_kind_str(sym.kind(), &name, sec_is_code, sym.is_global()).to_string();

        symbols.push(RichSymbol {
            is_user: is_user_symbol(&name),
            name,
            va,
            rva: va.saturating_sub(image_base),
            offset: va_to_offset_in_sections(&sections, va),
            size: sym.size(),
            kind,
            section,
        });
    }

    // PLT stubs
    let plt_stubs = parse_elf_plt_stubs(&elf, endian, data, &arch);
    let plt_by_sym: BTreeMap<String, u64> = plt_stubs
        .iter()
        .map(|(va, name)| (name.clone(), *va))
        .collect();

    let is_glibc_crt = contains_bytes(data, b"__libc_start_main")
        || contains_bytes(data, b"GLIBC_")
        || symbols.iter().any(|s| s.name == "__libc_start_main");

    // Imports
    let mut imports = Vec::new();
    let mut seen_import_libs = BTreeSet::new();
    if let Ok(raw_imps) = elf.imports() {
        for imp in raw_imps {
            let sym_name = String::from_utf8_lossy(imp.name()).into_owned();
            if sym_name.is_empty() {
                continue;
            }
            let raw_lib = String::from_utf8_lossy(imp.library()).into_owned();
            let library = if !raw_lib.is_empty() {
                raw_lib
            } else if dt_needed.len() == 1 {
                dt_needed[0].clone()
            } else {
                "dynamic".to_string()
            };
            seen_import_libs.insert(library.clone());
            let iat_va = plt_by_sym.get(&sym_name).copied();
            let (category, likely_crt) = classify_import(&library, &sym_name, is_glibc_crt);
            imports.push(RichImport {
                library,
                symbol: sym_name,
                category,
                likely_crt,
                iat_va,
            });
        }
    }
    for lib in dt_needed {
        if !seen_import_libs.contains(&lib) {
            let (category, likely_crt) = classify_import(&lib, "*", is_glibc_crt);
            imports.push(RichImport {
                library: lib,
                symbol: "*".to_string(),
                category,
                likely_crt,
                iat_va: None,
            });
        }
    }

    // Exports
    let mut exports = Vec::new();
    if let Ok(raw_exps) = elf.exports() {
        for exp in raw_exps {
            let name = String::from_utf8_lossy(exp.name()).into_owned();
            if name.is_empty() {
                continue;
            }
            let va = exp.address();
            let section = section_name_for_va(&sections, va);
            let sec_is_code = section
                .as_ref()
                .and_then(|sn| sections.iter().find(|s| &s.name == sn))
                .map_or(false, |s| s.is_code);
            let is_user = is_user_symbol(&name);
            let size = dyn_size_by_name.get(&name).copied().unwrap_or(0);
            exports.push(RichSymbol {
                name,
                va,
                rva: va.saturating_sub(image_base),
                offset: va_to_offset_in_sections(&sections, va),
                size,
                kind: if sec_is_code { "func" } else { "data" }.to_string(),
                section,
                is_user,
            });
        }
    }

    // Go version & .gopclntab
    let go_version = extract_go_version(data, &sections);
    let go_syms = extract_go_pclntab_symbols(data, &sections, image_base, little_endian);
    merge_go_symbols(&mut symbols, go_syms);

    // Overlay calculation
    let sh_end = {
        let shoff: u64 = hdr.e_shoff(endian).into();
        if shoff > 0 {
            shoff.saturating_add(
                u64::from(hdr.e_shentsize(endian)).saturating_mul(u64::from(hdr.e_shnum(endian))),
            )
        } else {
            0
        }
    };
    let ph_end = {
        let phoff: u64 = hdr.e_phoff(endian).into();
        if phoff > 0 {
            phoff.saturating_add(
                u64::from(hdr.e_phentsize(endian)).saturating_mul(u64::from(hdr.e_phnum(endian))),
            )
        } else {
            0
        }
    };
    let expected_end = max_sec_raw_end
        .max(max_seg_raw_end)
        .max(sh_end)
        .max(ph_end);
    let overlay = compute_overlay(data, expected_end);

    let has_canary = imports
        .iter()
        .any(|i| i.symbol == "__stack_chk_fail" || i.symbol == "__stack_chk_guard")
        || symbols
            .iter()
            .any(|s| s.name == "__stack_chk_fail" || s.name == "__stack_chk_guard")
        || contains_bytes(data, b"__stack_chk_fail");

    let mitigations = vec![
        ("nx".to_string(), nx_enabled),
        ("pie".to_string(), e_type == elf::ET_DYN),
        ("relro".to_string(), has_relro),
        ("full_relro".to_string(), has_relro && bind_now),
        ("canary".to_string(), has_canary),
    ];

    let has_dwarf = sections.iter().any(|s| s.is_debug);
    let stripped = !has_symtab_defs;

    Some(NativeRichInfo {
        format,
        arch,
        bitness,
        little_endian,
        subsystem: None,
        image_base,
        entry_va,
        entry_rva,
        entry_off,
        sections,
        symbols,
        pdata_functions: Vec::new(),
        plt_stubs,
        imports,
        exports,
        pdb_path: None,
        rich_header: Vec::new(),
        tls_callbacks: Vec::new(),
        dot_net: None,
        go_version,
        interp,
        soname,
        has_dwarf,
        stripped,
        overlay,
        mitigations,
        warnings: Vec::new(),
    })
}

fn parse_fat_macho_preferred(data: &[u8]) -> Option<NativeRichInfo> {
    let slices = list_fat_slices(data);
    let valid_slices: Vec<&MachoFatSlice> = slices
        .iter()
        .filter(|s| {
            s.size >= 28
                && s.offset
                    .checked_add(s.size)
                    .map_or(false, |end| end <= data.len() as u64)
        })
        .collect();

    let chosen = valid_slices
        .iter()
        .find(|s| s.arch == "x86_64")
        .or_else(|| valid_slices.iter().find(|s| s.arch == "aarch64"))
        .or_else(|| valid_slices.first())?;

    let slice_bytes = data.get(chosen.offset as usize..(chosen.offset + chosen.size) as usize)?;
    let mut info = match FileKind::parse(slice_bytes).ok()? {
        FileKind::MachO32 => {
            parse_macho_rich::<macho::MachHeader32<Endianness>>(slice_bytes, chosen.offset)?
        }
        FileKind::MachO64 => {
            parse_macho_rich::<macho::MachHeader64<Endianness>>(slice_bytes, chosen.offset)?
        }
        _ => return None,
    };

    let fat_end = slices
        .iter()
        .filter_map(|s| s.offset.checked_add(s.size))
        .max()
        .unwrap_or(0);
    info.overlay = compute_overlay(data, fat_end);
    Some(info)
}

fn parse_macho_rich<Mach: MachHeader<Endian = Endianness>>(
    data: &[u8],
    slice_base_offset: u64,
) -> Option<NativeRichInfo> {
    let macho = MachOFile::<Mach>::parse(data).ok()?;
    let endian = macho.endian();
    let little_endian = macho.is_little_endian();
    let is_64 = macho.is_64();
    let format = if is_64 { "Mach-O 64" } else { "Mach-O 32" }.to_string();
    let bitness = if is_64 { 64 } else { 32 };
    let arch = arch_to_string(macho.architecture());

    // Segment protections & image_base & raw end
    let mut seg_prot_by_name: BTreeMap<String, u32> = BTreeMap::new();
    let mut seg_ranges: Vec<(u64, u64, u64)> = Vec::new(); // (fileoff, filesize, vmaddr)
    let mut image_base: Option<u64> = None;
    let mut max_raw_end = 0u64;

    for seg in macho.segments() {
        let (fileoff, filesize) = seg.file_range();
        let vmaddr = seg.address();
        if filesize > 0 {
            max_raw_end = max_raw_end.max(fileoff.saturating_add(filesize));
            seg_ranges.push((fileoff, filesize, vmaddr));
        }
        if let Ok(Some(seg_name)) = seg.name() {
            if let SegmentFlags::MachO { initprot, .. } = seg.flags() {
                seg_prot_by_name.insert(seg_name.to_string(), initprot);
            }
            if seg_name == "__TEXT" && filesize > 0 {
                image_base = Some(vmaddr);
            }
        }
    }
    let image_base = image_base.unwrap_or_else(|| {
        seg_ranges
            .iter()
            .filter(|(foff, fsz, _)| *foff == 0 && *fsz > 0)
            .map(|(_, _, vm)| *vm)
            .min()
            .unwrap_or(0)
    });

    // Walk load commands for LC_MAIN, LC_LOAD_DYLIB, LC_CODE_SIGNATURE, LC_SYMTAB
    let mut entry_fileoff: Option<u64> = None;
    let mut dylibs = Vec::new();
    let mut code_signed = false;
    if let Ok(mut commands) = macho.macho_load_commands() {
        while let Ok(Some(cmd)) = commands.next() {
            match cmd.cmd() {
                macho::LC_CODE_SIGNATURE => {
                    code_signed = true;
                    if let Ok(LoadCommandVariant::LinkeditData(ld)) = cmd.variant() {
                        let end = u64::from(ld.dataoff.get(endian))
                            .saturating_add(u64::from(ld.datasize.get(endian)));
                        max_raw_end = max_raw_end.max(end);
                    }
                }
                macho::LC_MAIN => {
                    if let Ok(Some(ep)) = cmd.entry_point() {
                        let off = ep.entryoff.get(endian);
                        if off > 0 {
                            entry_fileoff = Some(off);
                        }
                    }
                }
                macho::LC_SYMTAB => {
                    if let Ok(Some(st)) = cmd.symtab() {
                        let str_end = u64::from(st.stroff.get(endian))
                            .saturating_add(u64::from(st.strsize.get(endian)));
                        max_raw_end = max_raw_end.max(str_end);
                    }
                }
                _ => {
                    if let Ok(Some(dylib)) = cmd.dylib() {
                        if let Ok(name_bytes) = cmd.string(endian, dylib.dylib.name) {
                            let path = String::from_utf8_lossy(name_bytes).into_owned();
                            if !path.is_empty() {
                                dylibs.push(path);
                            }
                        }
                    }
                }
            }
        }
    }

    // Sections (compute entropy on slice-relative bytes first, then apply slice_base_offset)
    let mut sections = Vec::new();
    for sec in macho.sections() {
        let name = sec
            .name_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|_| format!("sec_{}", sec.index().0));
        let seg_name = sec
            .segment_name_bytes()
            .ok()
            .flatten()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();

        let va = sec.address();
        let rva = va.saturating_sub(image_base);
        let virtual_size = sec.size();
        let (local_off, size) = sec.file_range().unwrap_or((0, 0));
        if size > 0 {
            max_raw_end = max_raw_end.max(local_off.saturating_add(size));
        }

        let initprot = seg_prot_by_name.get(&seg_name).copied().unwrap_or(0);
        let r = if (initprot & macho::VM_PROT_READ) != 0 { 'r' } else { '-' };
        let w = if (initprot & macho::VM_PROT_WRITE) != 0 { 'w' } else { '-' };
        let x = if (initprot & macho::VM_PROT_EXECUTE) != 0 { 'x' } else { '-' };
        let permissions = format!("{}{}{}", r, w, x);

        let sec_flags = match sec.flags() {
            SectionFlags::MachO { flags } => flags,
            _ => 0,
        };
        let is_code = (sec_flags & (macho::S_ATTR_PURE_INSTRUCTIONS | macho::S_ATTR_SOME_INSTRUCTIONS))
            != 0
            || sec.kind() == SectionKind::Text
            || matches!(name.as_str(), "__text" | "__stubs" | "__stub_helper");
        let is_debug = sec.kind() == SectionKind::Debug
            || seg_name == "__DWARF"
            || is_debug_section_name(&name);

        let start = local_off as usize;
        let end = start.saturating_add(size as usize).min(data.len());
        let entropy = if size > 0 && start < end {
            shannon_entropy(&data[start..end])
        } else {
            0.0
        };

        sections.push(RichSection {
            name,
            va,
            rva,
            offset: slice_base_offset.saturating_add(local_off),
            size,
            virtual_size,
            permissions,
            entropy,
            is_code,
            is_debug,
        });
    }

    let (entry_va, entry_rva, entry_off) = if let Some(foff) = entry_fileoff {
        let va = seg_ranges
            .iter()
            .find(|(so, sz, _)| foff >= *so && foff < so.saturating_add(*sz))
            .map(|(so, _, vm)| vm.saturating_add(foff - *so))
            .unwrap_or_else(|| image_base.saturating_add(foff));
        (
            va,
            va.saturating_sub(image_base),
            Some(slice_base_offset.saturating_add(foff)),
        )
    } else {
        (0, 0, None)
    };

    // Symbols from LC_SYMTAB
    let mut symbols = Vec::new();
    let mut has_defined_syms = false;
    let mut undf_sym_names = Vec::new();
    let symtab = macho.macho_symbol_table();
    for nlist in symtab.iter() {
        if nlist.is_stab() {
            continue;
        }
        let Ok(nb) = nlist.name(endian, symtab.strings()) else {
            continue;
        };
        let name = String::from_utf8_lossy(nb).into_owned();
        if name.is_empty() {
            continue;
        }
        if nlist.is_undefined() {
            undf_sym_names.push(name);
            continue;
        }
        if !nlist.is_definition() {
            continue;
        }
        let va: u64 = nlist.n_value(endian).into();
        if va == 0 {
            continue;
        }
        has_defined_syms = true;
        let n_sect = nlist.n_sect() as usize;
        let sec_ref = n_sect.checked_sub(1).and_then(|idx| sections.get(idx));
        let section = sec_ref
            .map(|s| s.name.clone())
            .or_else(|| section_name_for_va(&sections, va));
        let sec_is_code = sec_ref.map_or(false, |s| s.is_code);
        let kind = if sec_is_code { "func" } else { "data" }.to_string();
        symbols.push(RichSymbol {
            is_user: is_user_symbol(&name),
            name,
            va,
            rva: va.saturating_sub(image_base),
            offset: va_to_offset_in_sections(&sections, va),
            size: 0,
            kind,
            section,
        });
    }

    // Imports: LC_DYSYMTAB symbols + fallback undefined symtab symbols + LC_LOAD_DYLIB libs
    let is_macho_crt = dylibs.iter().any(|d| d.contains("libSystem"));
    let mut imports = Vec::new();
    let mut seen_dylibs = BTreeSet::new();
    let mut seen_sym_imports = BTreeSet::new();

    if let Ok(raw_imps) = macho.imports() {
        for imp in raw_imps {
            let sym_name = String::from_utf8_lossy(imp.name()).into_owned();
            if sym_name.is_empty() {
                continue;
            }
            let raw_lib = String::from_utf8_lossy(imp.library()).into_owned();
            let library = if raw_lib.is_empty() {
                "dynamic".to_string()
            } else {
                raw_lib
            };
            seen_dylibs.insert(library.clone());
            seen_sym_imports.insert(sym_name.clone());
            let (category, likely_crt) = classify_import(&library, &sym_name, is_macho_crt);
            imports.push(RichImport {
                library,
                symbol: sym_name,
                category,
                likely_crt,
                iat_va: None,
            });
        }
    }
    if imports.is_empty() && !undf_sym_names.is_empty() {
        let default_lib = if dylibs.len() == 1 {
            dylibs[0].clone()
        } else {
            "dynamic".to_string()
        };
        for sym_name in undf_sym_names {
            if seen_sym_imports.insert(sym_name.clone()) {
                let (category, likely_crt) = classify_import(&default_lib, &sym_name, is_macho_crt);
                imports.push(RichImport {
                    library: default_lib.clone(),
                    symbol: sym_name,
                    category,
                    likely_crt,
                    iat_va: None,
                });
            }
        }
        if dylibs.len() == 1 {
            seen_dylibs.insert(default_lib);
        }
    }
    for dylib in dylibs {
        if !seen_dylibs.contains(&dylib) {
            let (category, likely_crt) = classify_import(&dylib, "*", is_macho_crt);
            imports.push(RichImport {
                library: dylib,
                symbol: "*".to_string(),
                category,
                likely_crt,
                iat_va: None,
            });
        }
    }

    // Exports
    let mut exports = Vec::new();
    if let Ok(raw_exps) = macho.exports() {
        for exp in raw_exps {
            let name = String::from_utf8_lossy(exp.name()).into_owned();
            if name.is_empty() {
                continue;
            }
            let va = exp.address();
            let section = section_name_for_va(&sections, va);
            let sec_is_code = section
                .as_ref()
                .and_then(|sn| sections.iter().find(|s| &s.name == sn))
                .map_or(false, |s| s.is_code);
            let is_user = is_user_symbol(&name);
            exports.push(RichSymbol {
                name,
                va,
                rva: va.saturating_sub(image_base),
                offset: va_to_offset_in_sections(&sections, va),
                size: 0,
                kind: if sec_is_code { "func" } else { "data" }.to_string(),
                section,
                is_user,
            });
        }
    }

    // Go version & .gopclntab (Note: section offsets already include slice_base_offset; pass slice-local sections for Go parsing)
    let go_version = extract_go_version(data, &sections_with_zero_base(&sections, slice_base_offset));
    let local_sections = sections_with_zero_base(&sections, slice_base_offset);
    let mut go_syms = extract_go_pclntab_symbols(data, &local_sections, image_base, little_endian);
    if slice_base_offset > 0 {
        for gs in &mut go_syms {
            if let Some(off) = gs.offset {
                gs.offset = Some(off.saturating_add(slice_base_offset));
            }
        }
    }
    merge_go_symbols(&mut symbols, go_syms);

    let mh_flags = macho.macho_header().flags(endian);
    let mitigations = vec![
        ("pie".to_string(), (mh_flags & macho::MH_PIE) != 0),
        ("code_signed".to_string(), code_signed),
    ];
    let has_dwarf = sections.iter().any(|s| s.is_debug);
    let stripped = !has_defined_syms;
    let overlay = if slice_base_offset == 0 {
        compute_overlay(data, max_raw_end)
    } else {
        None
    };

    Some(NativeRichInfo {
        format,
        arch,
        bitness,
        little_endian,
        subsystem: None,
        image_base,
        entry_va,
        entry_rva,
        entry_off,
        sections,
        symbols,
        pdata_functions: Vec::new(),
        plt_stubs: Vec::new(),
        imports,
        exports,
        pdb_path: None,
        rich_header: Vec::new(),
        tls_callbacks: Vec::new(),
        dot_net: None,
        go_version,
        interp: None,
        soname: None,
        has_dwarf,
        stripped,
        overlay,
        mitigations,
        warnings: Vec::new(),
    })
}

fn sections_with_zero_base(sections: &[RichSection], slice_base_offset: u64) -> Vec<RichSection> {
    if slice_base_offset == 0 {
        return sections.to_vec();
    }
    sections
        .iter()
        .map(|s| {
            let mut copy = s.clone();
            copy.offset = s.offset.saturating_sub(slice_base_offset);
            copy
        })
        .collect()
}

//! Multi-VM bytecode disassemblers: Python 3.8–3.13 (exact `INLINE_CACHE_ENTRIES` + 3.14 fallback),
//! JVM `.class` bytecode (`0x00..=0xc9` + `tableswitch`/`lookupswitch`/`wide`), and Android Dalvik `.dex`.

use std::collections::BTreeSet;

use crate::engine::disasm_x86::format_string_preview;
use crate::engine::model::{CfgSummary, DisasmResult};
use crate::engine::request::MAX_DISASM_INSNS;
use crate::formats::classfile::{ClassRichInfo, JavaMethodInfo};
use crate::formats::pyc::{PyCodeObject, PyConstSummary};

#[derive(Debug, Clone)]
struct VmStep {
    pc: u64,
    next_pc: u64,
    ends_block: bool,
    branch_targets: Vec<u64>,
}

fn compute_cfg_summary(
    steps: &[VmStep],
    callees: BTreeSet<String>,
    refs_strings: BTreeSet<String>,
    has_loop: bool,
) -> CfgSummary {
    let valid_pcs: BTreeSet<u64> = steps.iter().map(|s| s.pc).collect();
    let mut leaders = BTreeSet::new();
    if let Some(first) = steps.first() {
        leaders.insert(first.pc);
    }
    for s in steps {
        for &target in &s.branch_targets {
            if valid_pcs.contains(&target) {
                leaders.insert(target);
            }
        }
        if s.ends_block && valid_pcs.contains(&s.next_pc) {
            leaders.insert(s.next_pc);
        }
    }

    CfgSummary {
        blocks: leaders.len(),
        callees: callees.into_iter().collect(),
        refs_strings: refs_strings.into_iter().collect(),
        has_loop,
    }
}

// ============================================================================
// Python 3.8 – 3.13 Disassembler (with exact INLINE_CACHE_ENTRIES)
// ============================================================================

const PY_CMP_OP_38: [&str; 12] = [
    "<",
    "<=",
    "==",
    "!=",
    ">",
    ">=",
    "in",
    "not in",
    "is",
    "is not",
    "exception match",
    "BAD",
];

const PY_CMP_OP: [&str; 6] = ["<", "<=", "==", "!=", ">", ">="];

const PY_NB_OPS: [&str; 26] = [
    "+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^", "+=", "&=", "//=",
    "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=", "/=", "^=",
];

fn py_have_argument(minor: u8) -> u8 {
    if minor >= 13 {
        45
    } else {
        90
    }
}

fn py_inline_cache_entries(minor: u8, op: u8) -> usize {
    match minor {
        11 => match op {
            25 => 4,  // BINARY_SUBSCR
            60 => 1,  // STORE_SUBSCR
            92 => 1,  // UNPACK_SEQUENCE
            95 => 4,  // STORE_ATTR
            106 => 4, // LOAD_ATTR
            107 => 2, // COMPARE_OP
            116 => 5, // LOAD_GLOBAL
            122 => 1, // BINARY_OP
            160 => 10, // LOAD_METHOD
            166 => 1, // PRECALL
            171 => 4, // CALL
            _ => 0,
        },
        12 => match op {
            25 => 1,  // BINARY_SUBSCR
            60 => 1,  // STORE_SUBSCR
            92 => 1,  // UNPACK_SEQUENCE
            93 => 1,  // FOR_ITER
            95 => 4,  // STORE_ATTR
            106 => 9, // LOAD_ATTR
            107 => 1, // COMPARE_OP
            116 => 4, // LOAD_GLOBAL
            122 => 1, // BINARY_OP
            123 => 1, // SEND
            141 => 1, // LOAD_SUPER_ATTR
            171 => 3, // CALL
            _ => 0,
        },
        13 => match op {
            5 => 1,   // BINARY_SUBSCR
            39 => 1,  // STORE_SUBSCR
            40 => 3,  // TO_BOOL
            45 => 1,  // BINARY_OP
            53 => 3,  // CALL
            58 => 1,  // COMPARE_OP
            59 => 1,  // CONTAINS_OP
            72 => 1,  // FOR_ITER
            77 => 1,  // JUMP_BACKWARD
            82 => 9,  // LOAD_ATTR
            91 => 4,  // LOAD_GLOBAL
            93 => 1,  // LOAD_SUPER_ATTR
            97 => 1,  // POP_JUMP_IF_FALSE
            98 => 1,  // POP_JUMP_IF_NONE
            99 => 1,  // POP_JUMP_IF_NOT_NONE
            100 => 1, // POP_JUMP_IF_TRUE
            104 => 1, // SEND
            108 => 4, // STORE_ATTR
            117 => 1, // UNPACK_SEQUENCE
            _ => 0,
        },
        _ => 0,
    }
}

fn py_opname_38_310(minor: u8, op: u8) -> Option<&'static str> {
    let s = match op {
        1 => "POP_TOP",
        2 => "ROT_TWO",
        3 => "ROT_THREE",
        4 => "DUP_TOP",
        5 => "DUP_TOP_TWO",
        6 => "ROT_FOUR",
        9 => "NOP",
        10 => "UNARY_POSITIVE",
        11 => "UNARY_NEGATIVE",
        12 => "UNARY_NOT",
        15 => "UNARY_INVERT",
        16 => "BINARY_MATRIX_MULTIPLY",
        17 => "INPLACE_MATRIX_MULTIPLY",
        19 => "BINARY_POWER",
        20 => "BINARY_MULTIPLY",
        22 => "BINARY_MODULO",
        23 => "BINARY_ADD",
        24 => "BINARY_SUBTRACT",
        25 => "BINARY_SUBSCR",
        26 => "BINARY_FLOOR_DIVIDE",
        27 => "BINARY_TRUE_DIVIDE",
        28 => "INPLACE_FLOOR_DIVIDE",
        29 => "INPLACE_TRUE_DIVIDE",
        30 if minor == 10 => "GET_LEN",
        31 if minor == 10 => "MATCH_MAPPING",
        32 if minor == 10 => "MATCH_SEQUENCE",
        33 if minor == 10 => "MATCH_KEYS",
        34 if minor == 10 => "COPY_DICT_WITHOUT_KEYS",
        48 if minor == 9 => "RERAISE",
        49 if minor >= 9 => "WITH_EXCEPT_START",
        50 => "GET_AITER",
        51 => "GET_ANEXT",
        52 => "BEFORE_ASYNC_WITH",
        53 if minor == 8 => "BEGIN_FINALLY",
        54 => "END_ASYNC_FOR",
        55 => "INPLACE_ADD",
        56 => "INPLACE_SUBTRACT",
        57 => "INPLACE_MULTIPLY",
        59 => "INPLACE_MODULO",
        60 => "STORE_SUBSCR",
        61 => "DELETE_SUBSCR",
        62 => "BINARY_LSHIFT",
        63 => "BINARY_RSHIFT",
        64 => "BINARY_AND",
        65 => "BINARY_XOR",
        66 => "BINARY_OR",
        67 => "INPLACE_POWER",
        68 => "GET_ITER",
        69 => "GET_YIELD_FROM_ITER",
        70 => "PRINT_EXPR",
        71 => "LOAD_BUILD_CLASS",
        72 => "YIELD_FROM",
        73 => "GET_AWAITABLE",
        74 if minor >= 9 => "LOAD_ASSERTION_ERROR",
        75 => "INPLACE_LSHIFT",
        76 => "INPLACE_RSHIFT",
        77 => "INPLACE_AND",
        78 => "INPLACE_XOR",
        79 => "INPLACE_OR",
        81 if minor == 8 => "WITH_CLEANUP_START",
        82 => {
            if minor == 8 {
                "WITH_CLEANUP_FINISH"
            } else {
                "LIST_TO_TUPLE"
            }
        }
        83 => "RETURN_VALUE",
        84 => "IMPORT_STAR",
        85 => "SETUP_ANNOTATIONS",
        86 => "YIELD_VALUE",
        87 => "POP_BLOCK",
        88 if minor == 8 => "END_FINALLY",
        89 => "POP_EXCEPT",
        90 => "STORE_NAME",
        91 => "DELETE_NAME",
        92 => "UNPACK_SEQUENCE",
        93 => "FOR_ITER",
        94 => "UNPACK_EX",
        95 => "STORE_ATTR",
        96 => "DELETE_ATTR",
        97 => "STORE_GLOBAL",
        98 => "DELETE_GLOBAL",
        99 if minor == 10 => "ROT_N",
        100 => "LOAD_CONST",
        101 => "LOAD_NAME",
        102 => "BUILD_TUPLE",
        103 => "BUILD_LIST",
        104 => "BUILD_SET",
        105 => "BUILD_MAP",
        106 => "LOAD_ATTR",
        107 => "COMPARE_OP",
        108 => "IMPORT_NAME",
        109 => "IMPORT_FROM",
        110 => "JUMP_FORWARD",
        111 => "JUMP_IF_FALSE_OR_POP",
        112 => "JUMP_IF_TRUE_OR_POP",
        113 => "JUMP_ABSOLUTE",
        114 => "POP_JUMP_IF_FALSE",
        115 => "POP_JUMP_IF_TRUE",
        116 => "LOAD_GLOBAL",
        117 if minor >= 9 => "IS_OP",
        118 if minor >= 9 => "CONTAINS_OP",
        119 if minor == 10 => "RERAISE",
        121 if minor >= 9 => "JUMP_IF_NOT_EXC_MATCH",
        122 => "SETUP_FINALLY",
        124 => "LOAD_FAST",
        125 => "STORE_FAST",
        126 => "DELETE_FAST",
        129 if minor == 10 => "GEN_START",
        130 => "RAISE_VARARGS",
        131 => "CALL_FUNCTION",
        132 => "MAKE_FUNCTION",
        133 => "BUILD_SLICE",
        135 => "LOAD_CLOSURE",
        136 => "LOAD_DEREF",
        137 => "STORE_DEREF",
        138 => "DELETE_DEREF",
        141 => "CALL_FUNCTION_KW",
        142 => "CALL_FUNCTION_EX",
        143 => "SETUP_WITH",
        144 => "EXTENDED_ARG",
        145 => "LIST_APPEND",
        146 => "SET_ADD",
        147 => "MAP_ADD",
        148 => "LOAD_CLASSDEREF",
        149 if minor == 8 => "BUILD_LIST_UNPACK",
        150 if minor == 8 => "BUILD_MAP_UNPACK",
        151 if minor == 8 => "BUILD_MAP_UNPACK_WITH_CALL",
        152 => {
            if minor == 8 {
                "BUILD_TUPLE_UNPACK"
            } else if minor == 10 {
                "MATCH_CLASS"
            } else {
                return None;
            }
        }
        153 if minor == 8 => "BUILD_SET_UNPACK",
        154 => "SETUP_ASYNC_WITH",
        155 => "FORMAT_VALUE",
        156 => "BUILD_CONST_KEY_MAP",
        157 => "BUILD_STRING",
        158 if minor == 8 => "BUILD_TUPLE_UNPACK_WITH_CALL",
        160 => "LOAD_METHOD",
        161 => "CALL_METHOD",
        162 if minor >= 9 => "LIST_EXTEND",
        163 if minor >= 9 => "SET_UPDATE",
        164 if minor >= 9 => "DICT_MERGE",
        165 if minor >= 9 => "DICT_UPDATE",
        _ => return None,
    };
    Some(s)
}

fn py_opname_311(op: u8) -> Option<&'static str> {
    let s = match op {
        0 => "CACHE",
        1 => "POP_TOP",
        2 => "PUSH_NULL",
        9 => "NOP",
        10 => "UNARY_POSITIVE",
        11 => "UNARY_NEGATIVE",
        12 => "UNARY_NOT",
        15 => "UNARY_INVERT",
        25 => "BINARY_SUBSCR",
        30 => "GET_LEN",
        31 => "MATCH_MAPPING",
        32 => "MATCH_SEQUENCE",
        33 => "MATCH_KEYS",
        35 => "PUSH_EXC_INFO",
        36 => "CHECK_EXC_MATCH",
        37 => "CHECK_EG_MATCH",
        49 => "WITH_EXCEPT_START",
        50 => "GET_AITER",
        51 => "GET_ANEXT",
        52 => "BEFORE_ASYNC_WITH",
        53 => "BEFORE_WITH",
        54 => "END_ASYNC_FOR",
        60 => "STORE_SUBSCR",
        61 => "DELETE_SUBSCR",
        68 => "GET_ITER",
        69 => "GET_YIELD_FROM_ITER",
        70 => "PRINT_EXPR",
        71 => "LOAD_BUILD_CLASS",
        74 => "LOAD_ASSERTION_ERROR",
        75 => "RETURN_GENERATOR",
        82 => "LIST_TO_TUPLE",
        83 => "RETURN_VALUE",
        84 => "IMPORT_STAR",
        85 => "SETUP_ANNOTATIONS",
        86 => "YIELD_VALUE",
        87 => "ASYNC_GEN_WRAP",
        88 => "PREP_RERAISE_STAR",
        89 => "POP_EXCEPT",
        90 => "STORE_NAME",
        91 => "DELETE_NAME",
        92 => "UNPACK_SEQUENCE",
        93 => "FOR_ITER",
        94 => "UNPACK_EX",
        95 => "STORE_ATTR",
        96 => "DELETE_ATTR",
        97 => "STORE_GLOBAL",
        98 => "DELETE_GLOBAL",
        99 => "SWAP",
        100 => "LOAD_CONST",
        101 => "LOAD_NAME",
        102 => "BUILD_TUPLE",
        103 => "BUILD_LIST",
        104 => "BUILD_SET",
        105 => "BUILD_MAP",
        106 => "LOAD_ATTR",
        107 => "COMPARE_OP",
        108 => "IMPORT_NAME",
        109 => "IMPORT_FROM",
        110 => "JUMP_FORWARD",
        111 => "JUMP_IF_FALSE_OR_POP",
        112 => "JUMP_IF_TRUE_OR_POP",
        114 => "POP_JUMP_FORWARD_IF_FALSE",
        115 => "POP_JUMP_FORWARD_IF_TRUE",
        116 => "LOAD_GLOBAL",
        117 => "IS_OP",
        118 => "CONTAINS_OP",
        119 => "RERAISE",
        120 => "COPY",
        122 => "BINARY_OP",
        123 => "SEND",
        124 => "LOAD_FAST",
        125 => "STORE_FAST",
        126 => "DELETE_FAST",
        128 => "POP_JUMP_FORWARD_IF_NOT_NONE",
        129 => "POP_JUMP_FORWARD_IF_NONE",
        130 => "RAISE_VARARGS",
        131 => "GET_AWAITABLE",
        132 => "MAKE_FUNCTION",
        133 => "BUILD_SLICE",
        134 => "JUMP_BACKWARD_NO_INTERRUPT",
        135 => "MAKE_CELL",
        136 => "LOAD_CLOSURE",
        137 => "LOAD_DEREF",
        138 => "STORE_DEREF",
        139 => "DELETE_DEREF",
        140 => "JUMP_BACKWARD",
        142 => "CALL_FUNCTION_EX",
        144 => "EXTENDED_ARG",
        145 => "LIST_APPEND",
        146 => "SET_ADD",
        147 => "MAP_ADD",
        148 => "LOAD_CLASSDEREF",
        149 => "COPY_FREE_VARS",
        151 => "RESUME",
        152 => "MATCH_CLASS",
        155 => "FORMAT_VALUE",
        156 => "BUILD_CONST_KEY_MAP",
        157 => "BUILD_STRING",
        160 => "LOAD_METHOD",
        162 => "LIST_EXTEND",
        163 => "SET_UPDATE",
        164 => "DICT_MERGE",
        165 => "DICT_UPDATE",
        166 => "PRECALL",
        171 => "CALL",
        172 => "KW_NAMES",
        173 => "POP_JUMP_BACKWARD_IF_NOT_NONE",
        174 => "POP_JUMP_BACKWARD_IF_NONE",
        175 => "POP_JUMP_BACKWARD_IF_FALSE",
        176 => "POP_JUMP_BACKWARD_IF_TRUE",
        _ => return None,
    };
    Some(s)
}

fn py_opname_312(op: u8) -> Option<&'static str> {
    let s = match op {
        0 => "CACHE",
        1 => "POP_TOP",
        2 => "PUSH_NULL",
        3 => "INTERPRETER_EXIT",
        4 => "END_FOR",
        5 => "END_SEND",
        9 => "NOP",
        11 => "UNARY_NEGATIVE",
        12 => "UNARY_NOT",
        15 => "UNARY_INVERT",
        17 => "RESERVED",
        25 => "BINARY_SUBSCR",
        26 => "BINARY_SLICE",
        27 => "STORE_SLICE",
        30 => "GET_LEN",
        31 => "MATCH_MAPPING",
        32 => "MATCH_SEQUENCE",
        33 => "MATCH_KEYS",
        35 => "PUSH_EXC_INFO",
        36 => "CHECK_EXC_MATCH",
        37 => "CHECK_EG_MATCH",
        49 => "WITH_EXCEPT_START",
        50 => "GET_AITER",
        51 => "GET_ANEXT",
        52 => "BEFORE_ASYNC_WITH",
        53 => "BEFORE_WITH",
        54 => "END_ASYNC_FOR",
        55 => "CLEANUP_THROW",
        60 => "STORE_SUBSCR",
        61 => "DELETE_SUBSCR",
        68 => "GET_ITER",
        69 => "GET_YIELD_FROM_ITER",
        71 => "LOAD_BUILD_CLASS",
        74 => "LOAD_ASSERTION_ERROR",
        75 => "RETURN_GENERATOR",
        83 => "RETURN_VALUE",
        85 => "SETUP_ANNOTATIONS",
        87 => "LOAD_LOCALS",
        89 => "POP_EXCEPT",
        90 => "STORE_NAME",
        91 => "DELETE_NAME",
        92 => "UNPACK_SEQUENCE",
        93 => "FOR_ITER",
        94 => "UNPACK_EX",
        95 => "STORE_ATTR",
        96 => "DELETE_ATTR",
        97 => "STORE_GLOBAL",
        98 => "DELETE_GLOBAL",
        99 => "SWAP",
        100 => "LOAD_CONST",
        101 => "LOAD_NAME",
        102 => "BUILD_TUPLE",
        103 => "BUILD_LIST",
        104 => "BUILD_SET",
        105 => "BUILD_MAP",
        106 => "LOAD_ATTR",
        107 => "COMPARE_OP",
        108 => "IMPORT_NAME",
        109 => "IMPORT_FROM",
        110 => "JUMP_FORWARD",
        114 => "POP_JUMP_IF_FALSE",
        115 => "POP_JUMP_IF_TRUE",
        116 => "LOAD_GLOBAL",
        117 => "IS_OP",
        118 => "CONTAINS_OP",
        119 => "RERAISE",
        120 => "COPY",
        121 => "RETURN_CONST",
        122 => "BINARY_OP",
        123 => "SEND",
        124 => "LOAD_FAST",
        125 => "STORE_FAST",
        126 => "DELETE_FAST",
        127 => "LOAD_FAST_CHECK",
        128 => "POP_JUMP_IF_NOT_NONE",
        129 => "POP_JUMP_IF_NONE",
        130 => "RAISE_VARARGS",
        131 => "GET_AWAITABLE",
        132 => "MAKE_FUNCTION",
        133 => "BUILD_SLICE",
        134 => "JUMP_BACKWARD_NO_INTERRUPT",
        135 => "MAKE_CELL",
        136 => "LOAD_CLOSURE",
        137 => "LOAD_DEREF",
        138 => "STORE_DEREF",
        139 => "DELETE_DEREF",
        140 => "JUMP_BACKWARD",
        141 => "LOAD_SUPER_ATTR",
        142 => "CALL_FUNCTION_EX",
        143 => "LOAD_FAST_AND_CLEAR",
        144 => "EXTENDED_ARG",
        145 => "LIST_APPEND",
        146 => "SET_ADD",
        147 => "MAP_ADD",
        149 => "COPY_FREE_VARS",
        151 => "RESUME",
        152 => "MATCH_CLASS",
        155 => "FORMAT_VALUE",
        156 => "BUILD_CONST_KEY_MAP",
        157 => "BUILD_STRING",
        162 => "LIST_EXTEND",
        163 => "SET_UPDATE",
        164 => "DICT_MERGE",
        165 => "DICT_UPDATE",
        171 => "CALL",
        172 => "KW_NAMES",
        173 => "CALL_INTRINSIC_1",
        174 => "CALL_INTRINSIC_2",
        175 => "LOAD_FROM_DICT_OR_GLOBALS",
        176 => "LOAD_FROM_DICT_OR_DEREF",
        _ => return None,
    };
    Some(s)
}

fn py_opname_313(op: u8) -> Option<&'static str> {
    let s = match op {
        0 => "CACHE",
        1 => "BEFORE_ASYNC_WITH",
        2 => "BEFORE_WITH",
        4 => "BINARY_SLICE",
        5 => "BINARY_SUBSCR",
        6 => "CHECK_EG_MATCH",
        7 => "CHECK_EXC_MATCH",
        8 => "CLEANUP_THROW",
        9 => "DELETE_SUBSCR",
        10 => "END_ASYNC_FOR",
        11 => "END_FOR",
        12 => "END_SEND",
        13 => "EXIT_INIT_CHECK",
        14 => "FORMAT_SIMPLE",
        15 => "FORMAT_WITH_SPEC",
        16 => "GET_AITER",
        17 => "RESERVED",
        18 => "GET_ANEXT",
        19 => "GET_ITER",
        20 => "GET_LEN",
        21 => "GET_YIELD_FROM_ITER",
        22 => "INTERPRETER_EXIT",
        23 => "LOAD_ASSERTION_ERROR",
        24 => "LOAD_BUILD_CLASS",
        25 => "LOAD_LOCALS",
        26 => "MAKE_FUNCTION",
        27 => "MATCH_KEYS",
        28 => "MATCH_MAPPING",
        29 => "MATCH_SEQUENCE",
        30 => "NOP",
        31 => "POP_EXCEPT",
        32 => "POP_TOP",
        33 => "PUSH_EXC_INFO",
        34 => "PUSH_NULL",
        35 => "RETURN_GENERATOR",
        36 => "RETURN_VALUE",
        37 => "SETUP_ANNOTATIONS",
        38 => "STORE_SLICE",
        39 => "STORE_SUBSCR",
        40 => "TO_BOOL",
        41 => "UNARY_INVERT",
        42 => "UNARY_NEGATIVE",
        43 => "UNARY_NOT",
        44 => "WITH_EXCEPT_START",
        45 => "BINARY_OP",
        46 => "BUILD_CONST_KEY_MAP",
        47 => "BUILD_LIST",
        48 => "BUILD_MAP",
        49 => "BUILD_SET",
        50 => "BUILD_SLICE",
        51 => "BUILD_STRING",
        52 => "BUILD_TUPLE",
        53 => "CALL",
        54 => "CALL_FUNCTION_EX",
        55 => "CALL_INTRINSIC_1",
        56 => "CALL_INTRINSIC_2",
        57 => "CALL_KW",
        58 => "COMPARE_OP",
        59 => "CONTAINS_OP",
        60 => "CONVERT_VALUE",
        61 => "COPY",
        62 => "COPY_FREE_VARS",
        63 => "DELETE_ATTR",
        64 => "DELETE_DEREF",
        65 => "DELETE_FAST",
        66 => "DELETE_GLOBAL",
        67 => "DELETE_NAME",
        68 => "DICT_MERGE",
        69 => "DICT_UPDATE",
        70 => "ENTER_EXECUTOR",
        71 => "EXTENDED_ARG",
        72 => "FOR_ITER",
        73 => "GET_AWAITABLE",
        74 => "IMPORT_FROM",
        75 => "IMPORT_NAME",
        76 => "IS_OP",
        77 => "JUMP_BACKWARD",
        78 => "JUMP_BACKWARD_NO_INTERRUPT",
        79 => "JUMP_FORWARD",
        80 => "LIST_APPEND",
        81 => "LIST_EXTEND",
        82 => "LOAD_ATTR",
        83 => "LOAD_CONST",
        84 => "LOAD_DEREF",
        85 => "LOAD_FAST",
        86 => "LOAD_FAST_AND_CLEAR",
        87 => "LOAD_FAST_CHECK",
        88 => "LOAD_FAST_LOAD_FAST",
        89 => "LOAD_FROM_DICT_OR_DEREF",
        90 => "LOAD_FROM_DICT_OR_GLOBALS",
        91 => "LOAD_GLOBAL",
        92 => "LOAD_NAME",
        93 => "LOAD_SUPER_ATTR",
        94 => "MAKE_CELL",
        95 => "MAP_ADD",
        96 => "MATCH_CLASS",
        97 => "POP_JUMP_IF_FALSE",
        98 => "POP_JUMP_IF_NONE",
        99 => "POP_JUMP_IF_NOT_NONE",
        100 => "POP_JUMP_IF_TRUE",
        101 => "RAISE_VARARGS",
        102 => "RERAISE",
        103 => "RETURN_CONST",
        104 => "SEND",
        105 => "SET_ADD",
        106 => "SET_FUNCTION_ATTRIBUTE",
        107 => "SET_UPDATE",
        108 => "STORE_ATTR",
        109 => "STORE_DEREF",
        110 => "STORE_FAST",
        111 => "STORE_FAST_LOAD_FAST",
        112 => "STORE_FAST_STORE_FAST",
        113 => "STORE_GLOBAL",
        114 => "STORE_NAME",
        115 => "SWAP",
        116 => "UNPACK_EX",
        117 => "UNPACK_SEQUENCE",
        118 => "YIELD_VALUE",
        149 => "RESUME",
        _ => return None,
    };
    Some(s)
}

fn py_opname_37(op: u8) -> Option<&'static str> {
    match op {
        80 => Some("BREAK_LOOP"),
        81 => Some("WITH_CLEANUP_START"),
        82 => Some("WITH_CLEANUP_FINISH"),
        83 => Some("RETURN_VALUE"),
        84 => Some("IMPORT_STAR"),
        85 => Some("SETUP_ANNOTATIONS"),
        86 => Some("YIELD_VALUE"),
        87 => Some("POP_BLOCK"),
        88 => Some("END_FINALLY"),
        89 => Some("POP_EXCEPT"),
        119 => Some("CONTINUE_LOOP"),
        120 => Some("SETUP_LOOP"),
        121 => Some("SETUP_EXCEPT"),
        122 => Some("SETUP_FINALLY"),
        149 => Some("BUILD_LIST_UNPACK"),
        150 => Some("BUILD_MAP_UNPACK"),
        151 => Some("BUILD_MAP_UNPACK_WITH_CALL"),
        152 => Some("BUILD_TUPLE_UNPACK"),
        153 => Some("BUILD_SET_UNPACK"),
        158 => Some("BUILD_TUPLE_UNPACK_WITH_CALL"),
        _ => py_opname_38_310(8, op),
    }
}

fn py_opname(minor: u8, op: u8) -> Option<&'static str> {
    match minor {
        7 => py_opname_37(op),
        8..=10 => py_opname_38_310(minor, op),
        11 => py_opname_311(op),
        12 => py_opname_312(op),
        13 => py_opname_313(op),
        _ => None,
    }
}

fn format_py_const(
    c: &PyConstSummary,
    refs_strings: &mut BTreeSet<String>,
) -> String {
    match c {
        PyConstSummary::NoneVal => "None".to_string(),
        PyConstSummary::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        PyConstSummary::Int(v) => v.to_string(),
        PyConstSummary::Float(f) => f.to_string(),
        PyConstSummary::Str(s) => {
            refs_strings.insert(s.clone());
            format_string_preview(s)
        }
        PyConstSummary::Bytes(b) => {
            if b.len() <= 32 && b.iter().all(|&x| (0x20..=0x7e).contains(&x)) {
                format!("b{}", format_string_preview(&String::from_utf8_lossy(b)))
            } else {
                format!("bytes({}B)", b.len())
            }
        }
        PyConstSummary::Code(name) => format!("<code {}>", name),
        PyConstSummary::Tuple(items) => {
            let preview: Vec<&str> = items.iter().take(48).map(String::as_str).collect();
            if items.len() > 48 {
                format!("({}, ...)", preview.join(", "))
            } else {
                format!("({})", preview.join(", "))
            }
        }
        PyConstSummary::Other(s) => s.clone(),
    }
}

fn build_py_localsplus(code: &PyCodeObject) -> Vec<String> {
    let mut out = code.varnames.clone();
    for c in &code.cellvars {
        if !out.contains(c) {
            out.push(c.clone());
        }
    }
    for f in &code.freevars {
        out.push(f.clone());
    }
    out
}

fn build_py_free_table(code: &PyCodeObject) -> Vec<String> {
    let mut out = code.cellvars.clone();
    out.extend(code.freevars.iter().cloned());
    out
}

pub fn disasm_python_code(
    code: &PyCodeObject,
    python_minor: Option<u8>,
    max_insns: usize,
) -> DisasmResult {
    let cap = max_insns.min(MAX_DISASM_INSNS);
    let symbol = if !code.qualname.is_empty() {
        Some(code.qualname.clone())
    } else if !code.name.is_empty() {
        Some(code.name.clone())
    } else {
        None
    };

    let minor = match python_minor {
        Some(m @ 7..=13) => m,
        other => {
            let arch = match other {
                Some(m) => format!("cpython-3.{}", m),
                None => "cpython-vm".to_string(),
            };
            return DisasmResult {
                arch,
                start_va: Some(0),
                symbol,
                lines: Vec::new(),
                cfg: CfgSummary::default(),
                truncated: false,
                note: Some(
                    "Python 3.14/unknown bytecode table unsupported; inspect Marshal consts/names/varnames directly"
                        .to_string(),
                ),
            };
        }
    };

    let arch = format!("cpython-3.{}", minor);
    let bytecode = &code.bytecode;
    if bytecode.len() < 2 || cap == 0 {
        return DisasmResult {
            arch,
            start_va: Some(0),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: bytecode.len() >= 2 && cap == 0,
            note: None,
        };
    }

    let have_arg = py_have_argument(minor);
    let localsplus = build_py_localsplus(code);
    let free_table = build_py_free_table(code);

    let mut lines = Vec::with_capacity(cap.min(128));
    let mut steps = Vec::with_capacity(cap.min(128));
    let mut callees = BTreeSet::new();
    let mut refs_strings = BTreeSet::new();
    let mut has_loop = false;

    let mut callable_stack: Vec<Option<String>> = Vec::new();
    let mut last_callable: Option<String> = None;

    let mut pc = 0usize;
    let mut extended_arg = 0usize;

    while pc + 2 <= bytecode.len() && lines.len() < cap {
        let op = bytecode[pc];
        let raw_arg = bytecode[pc + 1] as usize;
        let has_arg = op >= have_arg;
        let arg = if has_arg { extended_arg | raw_arg } else { 0 };
        let cache_entries = if minor >= 11 {
            py_inline_cache_entries(minor, op)
        } else {
            0
        };
        let next_pc = (pc + 2 + cache_entries * 2).min(bytecode.len());
        let opname = py_opname(minor, op);

        if opname == Some("EXTENDED_ARG") {
            lines.push(format!("0x{:04x}: EXTENDED_ARG {}", pc, raw_arg));
            steps.push(VmStep {
                pc: pc as u64,
                next_pc: next_pc as u64,
                ends_block: false,
                branch_targets: Vec::new(),
            });
            extended_arg = arg << 8;
            pc = next_pc;
            continue;
        }
        extended_arg = 0;

        let name_str = opname.unwrap_or("<UNKNOWN>");
        let mut comment: Option<String> = None;
        let mut ends_block = false;
        let mut branch_targets = Vec::new();

        match name_str {
            "LOAD_CONST" | "RETURN_CONST" | "KW_NAMES" => {
                if let Some(c) = code.consts.get(arg) {
                    comment = Some(format_py_const(c, &mut refs_strings));
                }
                if name_str == "LOAD_CONST" {
                    callable_stack.push(None);
                } else if name_str == "RETURN_CONST" {
                    ends_block = true;
                }
            }
            "LOAD_GLOBAL" => {
                let idx = if minor >= 11 { arg >> 1 } else { arg };
                if let Some(n) = code.names.get(idx) {
                    comment = Some(n.clone());
                    last_callable = Some(n.clone());
                    callable_stack.push(Some(n.clone()));
                } else {
                    callable_stack.push(None);
                }
            }
            "LOAD_ATTR" => {
                let idx = if minor >= 12 { arg >> 1 } else { arg };
                if let Some(n) = code.names.get(idx) {
                    comment = Some(n.clone());
                    last_callable = Some(n.clone());
                    callable_stack.push(Some(n.clone()));
                } else {
                    callable_stack.push(None);
                }
            }
            "LOAD_SUPER_ATTR" => {
                let idx = arg >> 2;
                if let Some(n) = code.names.get(idx) {
                    comment = Some(n.clone());
                    last_callable = Some(n.clone());
                    callable_stack.push(Some(n.clone()));
                } else {
                    callable_stack.push(None);
                }
            }
            "LOAD_NAME" | "LOAD_METHOD" | "LOAD_FROM_DICT_OR_GLOBALS" => {
                if let Some(n) = code.names.get(arg) {
                    comment = Some(n.clone());
                    last_callable = Some(n.clone());
                    callable_stack.push(Some(n.clone()));
                } else {
                    callable_stack.push(None);
                }
            }
            "STORE_NAME" | "DELETE_NAME" | "STORE_ATTR" | "DELETE_ATTR" | "STORE_GLOBAL"
            | "DELETE_GLOBAL" | "IMPORT_NAME" | "IMPORT_FROM" => {
                if let Some(n) = code.names.get(arg) {
                    comment = Some(n.clone());
                }
            }
            "LOAD_FAST" | "STORE_FAST" | "DELETE_FAST" | "LOAD_FAST_CHECK"
            | "LOAD_FAST_AND_CLEAR" => {
                let table = if minor >= 11 { &localsplus } else { &code.varnames };
                if let Some(v) = table.get(arg) {
                    comment = Some(v.clone());
                }
                if matches!(name_str, "LOAD_FAST" | "LOAD_FAST_CHECK" | "LOAD_FAST_AND_CLEAR") {
                    callable_stack.push(None);
                }
            }
            "LOAD_FAST_LOAD_FAST" | "STORE_FAST_LOAD_FAST" | "STORE_FAST_STORE_FAST" => {
                let v1 = localsplus.get(arg >> 4).map(String::as_str).unwrap_or("?");
                let v2 = localsplus.get(arg & 15).map(String::as_str).unwrap_or("?");
                comment = Some(format!("{}, {}", v1, v2));
                if name_str == "LOAD_FAST_LOAD_FAST" {
                    callable_stack.push(None);
                    callable_stack.push(None);
                }
            }
            "MAKE_CELL" | "LOAD_CLOSURE" | "LOAD_DEREF" | "STORE_DEREF" | "DELETE_DEREF"
            | "LOAD_CLASSDEREF" | "LOAD_FROM_DICT_OR_DEREF" => {
                let table = if minor >= 11 { &localsplus } else { &free_table };
                if let Some(v) = table.get(arg) {
                    comment = Some(v.clone());
                }
                if matches!(name_str, "LOAD_CLOSURE" | "LOAD_DEREF" | "LOAD_CLASSDEREF" | "LOAD_FROM_DICT_OR_DEREF") {
                    callable_stack.push(None);
                }
            }
            "COMPARE_OP" => {
                let (idx, wrap_bool) = match minor {
                    7..=11 => (arg, false),
                    _ => (arg >> 5, (arg & 16) != 0),
                };
                let table: &[&str] = if minor <= 8 { &PY_CMP_OP_38 } else { &PY_CMP_OP };
                if let Some(&cmp_s) = table.get(idx) {
                    comment = Some(if wrap_bool {
                        format!("bool({})", cmp_s)
                    } else {
                        cmp_s.to_string()
                    });
                }
                if !callable_stack.is_empty() {
                    callable_stack.pop();
                }
                if let Some(last) = callable_stack.last_mut() {
                    *last = None;
                }
            }
            "BINARY_OP" => {
                if let Some(&op_s) = PY_NB_OPS.get(arg) {
                    comment = Some(op_s.to_string());
                }
                if !callable_stack.is_empty() {
                    callable_stack.pop();
                }
                if let Some(last) = callable_stack.last_mut() {
                    *last = None;
                }
            }
            "BINARY_ADD" | "BINARY_SUBTRACT" | "BINARY_MULTIPLY" | "BINARY_MODULO"
            | "BINARY_POWER" | "BINARY_FLOOR_DIVIDE" | "BINARY_TRUE_DIVIDE"
            | "BINARY_LSHIFT" | "BINARY_RSHIFT" | "BINARY_AND" | "BINARY_XOR"
            | "BINARY_OR" | "BINARY_SUBSCR" | "BINARY_MATRIX_MULTIPLY"
            | "IS_OP" | "CONTAINS_OP" => {
                if !callable_stack.is_empty() {
                    callable_stack.pop();
                }
                if let Some(last) = callable_stack.last_mut() {
                    *last = None;
                }
            }
            "PUSH_NULL" => {
                // In Python 3.11+, `PUSH_NULL` precedes a callable or follows LOAD_GLOBAL.
            }
            "CALL" | "CALL_FUNCTION" | "CALL_METHOD" | "CALL_KW" | "CALL_FUNCTION_KW"
            | "CALL_FUNCTION_EX" => {
                let argc = if name_str == "CALL_FUNCTION_EX" {
                    usize::from((arg & 1) + 1)
                } else {
                    arg
                };
                let picked = if callable_stack.len() > argc {
                    let slot = callable_stack.len() - 1 - argc;
                    callable_stack[slot].clone().or_else(|| last_callable.clone())
                } else {
                    last_callable.clone()
                };
                let pop_count = (argc + 1).min(callable_stack.len());
                callable_stack.truncate(callable_stack.len() - pop_count);
                callable_stack.push(None);
                if let Some(callee) = picked {
                    callees.insert(callee.clone());
                    comment = Some(callee);
                }
            }
            "RETURN_VALUE" | "RAISE_VARARGS" | "RERAISE" | "INTERPRETER_EXIT" => {
                ends_block = true;
            }
            _ => {}
        }

        // Branch target resolution across Python 3.8–3.13
        let target_opt: Option<usize> = match name_str {
            "JUMP_ABSOLUTE" => {
                ends_block = true;
                Some(if minor == 10 { arg * 2 } else { arg })
            }
            "JUMP_FORWARD" => {
                ends_block = true;
                let delta = if minor <= 9 { arg } else { arg * 2 };
                Some(next_pc.saturating_add(delta))
            }
            "JUMP_BACKWARD" | "JUMP_BACKWARD_NO_INTERRUPT" => {
                ends_block = true;
                Some(next_pc.saturating_sub(arg * 2))
            }
            "POP_JUMP_BACKWARD_IF_FALSE"
            | "POP_JUMP_BACKWARD_IF_TRUE"
            | "POP_JUMP_BACKWARD_IF_NONE"
            | "POP_JUMP_BACKWARD_IF_NOT_NONE" => {
                ends_block = true;
                Some(next_pc.saturating_sub(arg * 2))
            }
            "POP_JUMP_IF_FALSE"
            | "POP_JUMP_IF_TRUE"
            | "JUMP_IF_FALSE_OR_POP"
            | "JUMP_IF_TRUE_OR_POP"
            | "JUMP_IF_NOT_EXC_MATCH" => {
                ends_block = true;
                if minor <= 9 {
                    Some(arg)
                } else if minor == 10 {
                    Some(arg * 2)
                } else {
                    Some(next_pc.saturating_add(arg * 2))
                }
            }
            "FOR_ITER"
            | "SEND"
            | "SETUP_FINALLY"
            | "SETUP_WITH"
            | "SETUP_ASYNC_WITH"
            | "POP_JUMP_FORWARD_IF_FALSE"
            | "POP_JUMP_FORWARD_IF_TRUE"
            | "POP_JUMP_FORWARD_IF_NONE"
            | "POP_JUMP_FORWARD_IF_NOT_NONE"
            | "POP_JUMP_IF_NONE"
            | "POP_JUMP_IF_NOT_NONE" => {
                ends_block = true;
                let delta = if minor <= 9 { arg } else { arg * 2 };
                Some(next_pc.saturating_add(delta))
            }
            _ => None,
        };

        if let Some(target) = target_opt {
            if target <= pc {
                has_loop = true;
            }
            branch_targets.push(target as u64);
            let target_comment = format!("to 0x{:04x}", target);
            comment = Some(match comment {
                Some(c) => format!("{}, {}", c, target_comment),
                None => target_comment,
            });
        }

        let mnemonic_part = if opname.is_none() {
            format!(".op 0x{:02x} {}", op, raw_arg)
        } else if has_arg {
            format!("{} {}", name_str, arg)
        } else {
            name_str.to_string()
        };

        if let Some(c) = comment {
            lines.push(format!("0x{:04x}: {} ; {}", pc, mnemonic_part, c));
        } else {
            lines.push(format!("0x{:04x}: {}", pc, mnemonic_part));
        }

        steps.push(VmStep {
            pc: pc as u64,
            next_pc: next_pc as u64,
            ends_block,
            branch_targets,
        });

        pc = next_pc;
    }

    let truncated = lines.len() >= cap && pc + 2 <= bytecode.len();
    let cfg = compute_cfg_summary(&steps, callees, refs_strings, has_loop);

    DisasmResult {
        arch,
        start_va: Some(0),
        symbol,
        lines,
        cfg,
        truncated,
        note: None,
    }
}

// ============================================================================
// JVM Bytecode Disassembler
// ============================================================================

fn jvm_simple_op(op: u8) -> Option<&'static str> {
    let s = match op {
        0x00 => "nop",
        0x01 => "aconst_null",
        0x02 => "iconst_m1",
        0x03 => "iconst_0",
        0x04 => "iconst_1",
        0x05 => "iconst_2",
        0x06 => "iconst_3",
        0x07 => "iconst_4",
        0x08 => "iconst_5",
        0x09 => "lconst_0",
        0x0a => "lconst_1",
        0x0b => "fconst_0",
        0x0c => "fconst_1",
        0x0d => "fconst_2",
        0x0e => "dconst_0",
        0x0f => "dconst_1",
        0x1a => "iload_0",
        0x1b => "iload_1",
        0x1c => "iload_2",
        0x1d => "iload_3",
        0x1e => "lload_0",
        0x1f => "lload_1",
        0x20 => "lload_2",
        0x21 => "lload_3",
        0x22 => "fload_0",
        0x23 => "fload_1",
        0x24 => "fload_2",
        0x25 => "fload_3",
        0x26 => "dload_0",
        0x27 => "dload_1",
        0x28 => "dload_2",
        0x29 => "dload_3",
        0x2a => "aload_0",
        0x2b => "aload_1",
        0x2c => "aload_2",
        0x2d => "aload_3",
        0x2e => "iaload",
        0x2f => "laload",
        0x30 => "faload",
        0x31 => "daload",
        0x32 => "aaload",
        0x33 => "baload",
        0x34 => "caload",
        0x35 => "saload",
        0x3b => "istore_0",
        0x3c => "istore_1",
        0x3d => "istore_2",
        0x3e => "istore_3",
        0x3f => "lstore_0",
        0x40 => "lstore_1",
        0x41 => "lstore_2",
        0x42 => "lstore_3",
        0x43 => "fstore_0",
        0x44 => "fstore_1",
        0x45 => "fstore_2",
        0x46 => "fstore_3",
        0x47 => "dstore_0",
        0x48 => "dstore_1",
        0x49 => "dstore_2",
        0x4a => "dstore_3",
        0x4b => "astore_0",
        0x4c => "astore_1",
        0x4d => "astore_2",
        0x4e => "astore_3",
        0x4f => "iastore",
        0x50 => "lastore",
        0x51 => "fastore",
        0x52 => "dastore",
        0x53 => "aastore",
        0x54 => "bastore",
        0x55 => "castore",
        0x56 => "sastore",
        0x57 => "pop",
        0x58 => "pop2",
        0x59 => "dup",
        0x5a => "dup_x1",
        0x5b => "dup_x2",
        0x5c => "dup2",
        0x5d => "dup2_x1",
        0x5e => "dup2_x2",
        0x5f => "swap",
        0x60 => "iadd",
        0x61 => "ladd",
        0x62 => "fadd",
        0x63 => "dadd",
        0x64 => "isub",
        0x65 => "lsub",
        0x66 => "fsub",
        0x67 => "dsub",
        0x68 => "imul",
        0x69 => "lmul",
        0x6a => "fmul",
        0x6b => "dmul",
        0x6c => "idiv",
        0x6d => "ldiv",
        0x6e => "fdiv",
        0x6f => "ddiv",
        0x70 => "irem",
        0x71 => "lrem",
        0x72 => "frem",
        0x73 => "drem",
        0x74 => "ineg",
        0x75 => "lneg",
        0x76 => "fneg",
        0x77 => "dneg",
        0x78 => "ishl",
        0x79 => "lshl",
        0x7a => "ishr",
        0x7b => "lshr",
        0x7c => "iushr",
        0x7d => "lushr",
        0x7e => "iand",
        0x7f => "land",
        0x80 => "ior",
        0x81 => "lor",
        0x82 => "ixor",
        0x83 => "lxor",
        0x85 => "i2l",
        0x86 => "i2f",
        0x87 => "i2d",
        0x88 => "l2i",
        0x89 => "l2f",
        0x8a => "l2d",
        0x8b => "f2i",
        0x8c => "f2l",
        0x8d => "f2d",
        0x8e => "d2i",
        0x8f => "d2l",
        0x90 => "d2f",
        0x91 => "i2b",
        0x92 => "i2c",
        0x93 => "i2s",
        0x94 => "lcmp",
        0x95 => "fcmpl",
        0x96 => "fcmpg",
        0x97 => "dcmpl",
        0x98 => "dcmpg",
        0xac => "ireturn",
        0xad => "lreturn",
        0xae => "freturn",
        0xaf => "dreturn",
        0xb0 => "areturn",
        0xb1 => "return",
        0xbe => "arraylength",
        0xbf => "athrow",
        0xc2 => "monitorenter",
        0xc3 => "monitorexit",
        0xca => "breakpoint",
        0xfe => "impdep1",
        0xff => "impdep2",
        _ => return None,
    };
    Some(s)
}

fn record_jvm_cp_ref(
    class: &ClassRichInfo,
    cp_idx: usize,
    is_invoke: bool,
    callees: &mut BTreeSet<String>,
    refs_strings: &mut BTreeSet<String>,
) -> Option<String> {
    let resolved = class.cp_resolved.get(cp_idx)?.clone();
    if resolved.is_empty() {
        return None;
    }
    if is_invoke {
        callees.insert(resolved.clone());
    } else if let Some(inner) = resolved.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if let Some(raw) = class
            .cp_strings
            .iter()
            .find(|cs| format_string_preview(cs) == resolved)
        {
            refs_strings.insert(raw.clone());
        } else if !inner.is_empty() {
            refs_strings.insert(inner.to_string());
        }
    }
    Some(resolved)
}

pub fn disasm_jvm_method(
    class: &ClassRichInfo,
    method: &JavaMethodInfo,
    max_insns: usize,
) -> DisasmResult {
    let cap = max_insns.min(MAX_DISASM_INSNS);
    let symbol = Some(format!(
        "{}.{}{}",
        class.this_class, method.name, method.descriptor
    ));

    let Some(code) = method.code.as_deref() else {
        return DisasmResult {
            arch: "jvm".to_string(),
            start_va: Some(0),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: false,
            note: Some("method has no Code attribute (abstract or native)".to_string()),
        };
    };

    if code.is_empty() || cap == 0 {
        return DisasmResult {
            arch: "jvm".to_string(),
            start_va: Some(0),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: !code.is_empty() && cap == 0,
            note: None,
        };
    }

    let mut lines = Vec::with_capacity(cap.min(128));
    let mut steps = Vec::with_capacity(cap.min(128));
    let mut callees = BTreeSet::new();
    let mut refs_strings = BTreeSet::new();
    let mut has_loop = false;

    let mut pc = 0usize;
    while pc < code.len() && lines.len() < cap {
        let op = code[pc];
        let mut ends_block = false;
        let mut branch_targets = Vec::new();
        let mut comment: Option<String> = None;

        let (text, len): (String, usize) = if let Some(mnem) = jvm_simple_op(op) {
            if matches!(op, 0xac..=0xb1 | 0xbf) {
                ends_block = true;
            }
            (mnem.to_string(), 1)
        } else {
            match op {
                0x10 if pc + 1 < code.len() => {
                    let imm = code[pc + 1] as i8;
                    (format!("bipush {}", imm), 2)
                }
                0x11 if pc + 2 < code.len() => {
                    let imm = i16::from_be_bytes([code[pc + 1], code[pc + 2]]);
                    (format!("sipush {}", imm), 3)
                }
                0x12 if pc + 1 < code.len() => {
                    let idx = code[pc + 1] as usize;
                    comment = record_jvm_cp_ref(class, idx, false, &mut callees, &mut refs_strings);
                    (format!("ldc #{}", idx), 2)
                }
                0x13 | 0x14 if pc + 2 < code.len() => {
                    let idx = u16::from_be_bytes([code[pc + 1], code[pc + 2]]) as usize;
                    let mnem = if op == 0x13 { "ldc_w" } else { "ldc2_w" };
                    comment = record_jvm_cp_ref(class, idx, false, &mut callees, &mut refs_strings);
                    (format!("{} #{}", mnem, idx), 3)
                }
                0x15..=0x19 | 0x36..=0x3a | 0xa9 if pc + 1 < code.len() => {
                    let idx = code[pc + 1];
                    let mnem = match op {
                        0x15 => "iload",
                        0x16 => "lload",
                        0x17 => "fload",
                        0x18 => "dload",
                        0x19 => "aload",
                        0x36 => "istore",
                        0x37 => "lstore",
                        0x38 => "fstore",
                        0x39 => "dstore",
                        0x3a => "astore",
                        _ => {
                            ends_block = true;
                            "ret"
                        }
                    };
                    (format!("{} {}", mnem, idx), 2)
                }
                0x84 if pc + 2 < code.len() => {
                    let idx = code[pc + 1];
                    let c = code[pc + 2] as i8;
                    (format!("iinc {}, {}", idx, c), 3)
                }
                0x99..=0xa8 | 0xc6 | 0xc7 if pc + 2 < code.len() => {
                    let off = i16::from_be_bytes([code[pc + 1], code[pc + 2]]) as i64;
                    let target = (pc as i64 + off).max(0) as u64;
                    if target <= pc as u64 {
                        has_loop = true;
                    }
                    ends_block = true;
                    branch_targets.push(target);
                    let mnem = match op {
                        0x99 => "ifeq",
                        0x9a => "ifne",
                        0x9b => "iflt",
                        0x9c => "ifge",
                        0x9d => "ifgt",
                        0x9e => "ifle",
                        0x9f => "if_icmpeq",
                        0xa0 => "if_icmpne",
                        0xa1 => "if_icmplt",
                        0xa2 => "if_icmpge",
                        0xa3 => "if_icmpgt",
                        0xa4 => "if_icmple",
                        0xa5 => "if_acmpeq",
                        0xa6 => "if_acmpne",
                        0xa7 => "goto",
                        0xa8 => "jsr",
                        0xc6 => "ifnull",
                        _ => "ifnonnull",
                    };
                    (format!("{} 0x{:04x}", mnem, target), 3)
                }
                0xaa => {
                    // tableswitch: pad to 4-byte boundary after opcode
                    let pad = (4 - ((pc + 1) % 4)) % 4;
                    let base = pc + 1 + pad;
                    if base + 12 <= code.len() {
                        let def_off = i32::from_be_bytes(code[base..base + 4].try_into().unwrap());
                        let low = i32::from_be_bytes(code[base + 4..base + 8].try_into().unwrap());
                        let high =
                            i32::from_be_bytes(code[base + 8..base + 12].try_into().unwrap());
                        let count = if high >= low {
                            (high as i64 - low as i64 + 1).min(4096) as usize
                        } else {
                            0
                        };
                        let total = (base + 12 + count * 4).min(code.len()) - pc;
                        ends_block = true;
                        let def_tgt = (pc as i64 + i64::from(def_off)).max(0) as u64;
                        branch_targets.push(def_tgt);
                        for k in 0..count {
                            let off_pos = base + 12 + k * 4;
                            if off_pos + 4 <= code.len() {
                                let j_off = i32::from_be_bytes(
                                    code[off_pos..off_pos + 4].try_into().unwrap(),
                                );
                                let tgt = (pc as i64 + i64::from(j_off)).max(0) as u64;
                                if tgt <= pc as u64 {
                                    has_loop = true;
                                }
                                branch_targets.push(tgt);
                            }
                        }
                        (
                            format!("tableswitch [{}..{}] default 0x{:04x}", low, high, def_tgt),
                            total,
                        )
                    } else {
                        (format!(".byte 0x{:02x}", op), 1)
                    }
                }
                0xab => {
                    // lookupswitch
                    let pad = (4 - ((pc + 1) % 4)) % 4;
                    let base = pc + 1 + pad;
                    if base + 8 <= code.len() {
                        let def_off = i32::from_be_bytes(code[base..base + 4].try_into().unwrap());
                        let npairs =
                            i32::from_be_bytes(code[base + 4..base + 8].try_into().unwrap());
                        let count = if npairs >= 0 {
                            (npairs as usize).min(4096)
                        } else {
                            0
                        };
                        let total = (base + 8 + count * 8).min(code.len()) - pc;
                        ends_block = true;
                        let def_tgt = (pc as i64 + i64::from(def_off)).max(0) as u64;
                        branch_targets.push(def_tgt);
                        for k in 0..count {
                            let off_pos = base + 8 + k * 8 + 4;
                            if off_pos + 4 <= code.len() {
                                let j_off = i32::from_be_bytes(
                                    code[off_pos..off_pos + 4].try_into().unwrap(),
                                );
                                let tgt = (pc as i64 + i64::from(j_off)).max(0) as u64;
                                if tgt <= pc as u64 {
                                    has_loop = true;
                                }
                                branch_targets.push(tgt);
                            }
                        }
                        (
                            format!("lookupswitch ({} pairs) default 0x{:04x}", count, def_tgt),
                            total,
                        )
                    } else {
                        (format!(".byte 0x{:02x}", op), 1)
                    }
                }
                0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 if pc + 2 < code.len() => {
                    let idx = u16::from_be_bytes([code[pc + 1], code[pc + 2]]) as usize;
                    let is_invoke = matches!(op, 0xb6..=0xb8);
                    comment = record_jvm_cp_ref(
                        class,
                        idx,
                        is_invoke,
                        &mut callees,
                        &mut refs_strings,
                    );
                    let mnem = match op {
                        0xb2 => "getstatic",
                        0xb3 => "putstatic",
                        0xb4 => "getfield",
                        0xb5 => "putfield",
                        0xb6 => "invokevirtual",
                        0xb7 => "invokespecial",
                        0xb8 => "invokestatic",
                        0xbb => "new",
                        0xbd => "anewarray",
                        0xc0 => "checkcast",
                        _ => "instanceof",
                    };
                    (format!("{} #{}", mnem, idx), 3)
                }
                0xb9 | 0xba if pc + 4 < code.len() => {
                    let idx = u16::from_be_bytes([code[pc + 1], code[pc + 2]]) as usize;
                    comment = record_jvm_cp_ref(class, idx, true, &mut callees, &mut refs_strings);
                    let mnem = if op == 0xb9 {
                        "invokeinterface"
                    } else {
                        "invokedynamic"
                    };
                    (format!("{} #{}", mnem, idx), 5)
                }
                0xbc if pc + 1 < code.len() => {
                    let atype = match code[pc + 1] {
                        4 => "boolean",
                        5 => "char",
                        6 => "float",
                        7 => "double",
                        8 => "byte",
                        9 => "short",
                        10 => "int",
                        11 => "long",
                        _ => "unknown",
                    };
                    (format!("newarray {}", atype), 2)
                }
                0xc4 if pc + 3 < code.len() => {
                    let sub = code[pc + 1];
                    let idx = u16::from_be_bytes([code[pc + 2], code[pc + 3]]);
                    if sub == 0x84 && pc + 5 < code.len() {
                        let c = i16::from_be_bytes([code[pc + 4], code[pc + 5]]);
                        (format!("wide iinc {}, {}", idx, c), 6)
                    } else {
                        let sub_name = match sub {
                            0x15 => "iload",
                            0x16 => "lload",
                            0x17 => "fload",
                            0x18 => "dload",
                            0x19 => "aload",
                            0x36 => "istore",
                            0x37 => "lstore",
                            0x38 => "fstore",
                            0x39 => "dstore",
                            0x3a => "astore",
                            0xa9 => {
                                ends_block = true;
                                "ret"
                            }
                            _ => "unknown",
                        };
                        (format!("wide {} {}", sub_name, idx), 4)
                    }
                }
                0xc5 if pc + 3 < code.len() => {
                    let idx = u16::from_be_bytes([code[pc + 1], code[pc + 2]]) as usize;
                    let dims = code[pc + 3];
                    comment = record_jvm_cp_ref(class, idx, false, &mut callees, &mut refs_strings);
                    (format!("multianewarray #{}, {}", idx, dims), 4)
                }
                0xc8 | 0xc9 if pc + 4 < code.len() => {
                    let off = i32::from_be_bytes(code[pc + 1..pc + 5].try_into().unwrap()) as i64;
                    let target = (pc as i64 + off).max(0) as u64;
                    if target <= pc as u64 {
                        has_loop = true;
                    }
                    ends_block = true;
                    branch_targets.push(target);
                    let mnem = if op == 0xc8 { "goto_w" } else { "jsr_w" };
                    (format!("{} 0x{:04x}", mnem, target), 5)
                }
                _ => (format!(".byte 0x{:02x}", op), 1),
            }
        };

        let next_pc = (pc + len).min(code.len());
        if let Some(c) = comment {
            lines.push(format!("0x{:04x}: {} ; {}", pc, text, c));
        } else {
            lines.push(format!("0x{:04x}: {}", pc, text));
        }
        steps.push(VmStep {
            pc: pc as u64,
            next_pc: next_pc as u64,
            ends_block,
            branch_targets,
        });
        pc = next_pc;
    }

    let truncated = lines.len() >= cap && pc < code.len();
    let cfg = compute_cfg_summary(&steps, callees, refs_strings, has_loop);

    DisasmResult {
        arch: "jvm".to_string(),
        start_va: Some(0),
        symbol,
        lines,
        cfg,
        truncated,
        note: None,
    }
}

// ============================================================================
// Dalvik Bytecode Disassembler (`.dex`)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum DalvikFmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c(DalvikRefKind),
    F23x,
    F22b,
    F22t,
    F22s,
    F22c(DalvikRefKind),
    F30t,
    F32x,
    F31i,
    F31t,
    F31c(DalvikRefKind),
    F35c(DalvikRefKind),
    F3rc(DalvikRefKind),
    F45cc,
    F4rcc,
    F51l,
}

#[derive(Debug, Clone, Copy)]
enum DalvikRefKind {
    String,
    Type,
    Field,
    Method,
    None,
}

fn dalvik_op_spec(op: u8) -> Option<(&'static str, DalvikFmt)> {
    use DalvikFmt::*;
    use DalvikRefKind::*;
    let spec = match op {
        0x00 => ("nop", F10x),
        0x01 => ("move", F12x),
        0x02 => ("move/from16", F22x),
        0x03 => ("move/16", F32x),
        0x04 => ("move-wide", F12x),
        0x05 => ("move-wide/from16", F22x),
        0x06 => ("move-wide/16", F32x),
        0x07 => ("move-object", F12x),
        0x08 => ("move-object/from16", F22x),
        0x09 => ("move-object/16", F32x),
        0x0a => ("move-result", F11x),
        0x0b => ("move-result-wide", F11x),
        0x0c => ("move-result-object", F11x),
        0x0d => ("move-exception", F11x),
        0x0e => ("return-void", F10x),
        0x0f => ("return", F11x),
        0x10 => ("return-wide", F11x),
        0x11 => ("return-object", F11x),
        0x12 => ("const/4", F11n),
        0x13 => ("const/16", F21s),
        0x14 => ("const", F31i),
        0x15 => ("const/high16", F21h),
        0x16 => ("const-wide/16", F21s),
        0x17 => ("const-wide/32", F31i),
        0x18 => ("const-wide", F51l),
        0x19 => ("const-wide/high16", F21h),
        0x1a => ("const-string", F21c(String)),
        0x1b => ("const-string/jumbo", F31c(String)),
        0x1c => ("const-class", F21c(Type)),
        0x1d => ("monitor-enter", F11x),
        0x1e => ("monitor-exit", F11x),
        0x1f => ("check-cast", F21c(Type)),
        0x20 => ("instance-of", F22c(Type)),
        0x21 => ("array-length", F12x),
        0x22 => ("new-instance", F21c(Type)),
        0x23 => ("new-array", F22c(Type)),
        0x24 => ("filled-new-array", F35c(Type)),
        0x25 => ("filled-new-array/range", F3rc(Type)),
        0x26 => ("fill-array-data", F31t),
        0x27 => ("throw", F11x),
        0x28 => ("goto", F10t),
        0x29 => ("goto/16", F20t),
        0x2a => ("goto/32", F30t),
        0x2b => ("packed-switch", F31t),
        0x2c => ("sparse-switch", F31t),
        0x2d => ("cmpl-float", F23x),
        0x2e => ("cmpg-float", F23x),
        0x2f => ("cmpl-double", F23x),
        0x30 => ("cmpg-double", F23x),
        0x31 => ("cmp-long", F23x),
        0x32 => ("if-eq", F22t),
        0x33 => ("if-ne", F22t),
        0x34 => ("if-lt", F22t),
        0x35 => ("if-ge", F22t),
        0x36 => ("if-gt", F22t),
        0x37 => ("if-le", F22t),
        0x38 => ("if-eqz", F21t),
        0x39 => ("if-nez", F21t),
        0x3a => ("if-ltz", F21t),
        0x3b => ("if-gez", F21t),
        0x3c => ("if-gtz", F21t),
        0x3d => ("if-lez", F21t),
        0x44 => ("aget", F23x),
        0x45 => ("aget-wide", F23x),
        0x46 => ("aget-object", F23x),
        0x47 => ("aget-boolean", F23x),
        0x48 => ("aget-byte", F23x),
        0x49 => ("aget-char", F23x),
        0x4a => ("aget-short", F23x),
        0x4b => ("aput", F23x),
        0x4c => ("aput-wide", F23x),
        0x4d => ("aput-object", F23x),
        0x4e => ("aput-boolean", F23x),
        0x4f => ("aput-byte", F23x),
        0x50 => ("aput-char", F23x),
        0x51 => ("aput-short", F23x),
        0x52 => ("iget", F22c(Field)),
        0x53 => ("iget-wide", F22c(Field)),
        0x54 => ("iget-object", F22c(Field)),
        0x55 => ("iget-boolean", F22c(Field)),
        0x56 => ("iget-byte", F22c(Field)),
        0x57 => ("iget-char", F22c(Field)),
        0x58 => ("iget-short", F22c(Field)),
        0x59 => ("iput", F22c(Field)),
        0x5a => ("iput-wide", F22c(Field)),
        0x5b => ("iput-object", F22c(Field)),
        0x5c => ("iput-boolean", F22c(Field)),
        0x5d => ("iput-byte", F22c(Field)),
        0x5e => ("iput-char", F22c(Field)),
        0x5f => ("iput-short", F22c(Field)),
        0x60 => ("sget", F21c(Field)),
        0x61 => ("sget-wide", F21c(Field)),
        0x62 => ("sget-object", F21c(Field)),
        0x63 => ("sget-boolean", F21c(Field)),
        0x64 => ("sget-byte", F21c(Field)),
        0x65 => ("sget-char", F21c(Field)),
        0x66 => ("sget-short", F21c(Field)),
        0x67 => ("sput", F21c(Field)),
        0x68 => ("sput-wide", F21c(Field)),
        0x69 => ("sput-object", F21c(Field)),
        0x6a => ("sput-boolean", F21c(Field)),
        0x6b => ("sput-byte", F21c(Field)),
        0x6c => ("sput-char", F21c(Field)),
        0x6d => ("sput-short", F21c(Field)),
        0x6e => ("invoke-virtual", F35c(Method)),
        0x6f => ("invoke-super", F35c(Method)),
        0x70 => ("invoke-direct", F35c(Method)),
        0x71 => ("invoke-static", F35c(Method)),
        0x72 => ("invoke-interface", F35c(Method)),
        0x74 => ("invoke-virtual/range", F3rc(Method)),
        0x75 => ("invoke-super/range", F3rc(Method)),
        0x76 => ("invoke-direct/range", F3rc(Method)),
        0x77 => ("invoke-static/range", F3rc(Method)),
        0x78 => ("invoke-interface/range", F3rc(Method)),
        0x7b => ("neg-int", F12x),
        0x7c => ("not-int", F12x),
        0x7d => ("neg-long", F12x),
        0x7e => ("not-long", F12x),
        0x7f => ("neg-float", F12x),
        0x80 => ("neg-double", F12x),
        0x81 => ("int-to-long", F12x),
        0x82 => ("int-to-float", F12x),
        0x83 => ("int-to-double", F12x),
        0x84 => ("long-to-int", F12x),
        0x85 => ("long-to-float", F12x),
        0x86 => ("long-to-double", F12x),
        0x87 => ("float-to-int", F12x),
        0x88 => ("float-to-long", F12x),
        0x89 => ("float-to-double", F12x),
        0x8a => ("double-to-int", F12x),
        0x8b => ("double-to-long", F12x),
        0x8c => ("double-to-float", F12x),
        0x8d => ("int-to-byte", F12x),
        0x8e => ("int-to-char", F12x),
        0x8f => ("int-to-short", F12x),
        0x90 => ("add-int", F23x),
        0x91 => ("sub-int", F23x),
        0x92 => ("mul-int", F23x),
        0x93 => ("div-int", F23x),
        0x94 => ("rem-int", F23x),
        0x95 => ("and-int", F23x),
        0x96 => ("or-int", F23x),
        0x97 => ("xor-int", F23x),
        0x98 => ("shl-int", F23x),
        0x99 => ("shr-int", F23x),
        0x9a => ("ushr-int", F23x),
        0x9b => ("add-long", F23x),
        0x9c => ("sub-long", F23x),
        0x9d => ("mul-long", F23x),
        0x9e => ("div-long", F23x),
        0x9f => ("rem-long", F23x),
        0xa0 => ("and-long", F23x),
        0xa1 => ("or-long", F23x),
        0xa2 => ("xor-long", F23x),
        0xa3 => ("shl-long", F23x),
        0xa4 => ("shr-long", F23x),
        0xa5 => ("ushr-long", F23x),
        0xa6 => ("add-float", F23x),
        0xa7 => ("sub-float", F23x),
        0xa8 => ("mul-float", F23x),
        0xa9 => ("div-float", F23x),
        0xaa => ("rem-float", F23x),
        0xab => ("add-double", F23x),
        0xac => ("sub-double", F23x),
        0xad => ("mul-double", F23x),
        0xae => ("div-double", F23x),
        0xaf => ("rem-double", F23x),
        0xb0 => ("add-int/2addr", F12x),
        0xb1 => ("sub-int/2addr", F12x),
        0xb2 => ("mul-int/2addr", F12x),
        0xb3 => ("div-int/2addr", F12x),
        0xb4 => ("rem-int/2addr", F12x),
        0xb5 => ("and-int/2addr", F12x),
        0xb6 => ("or-int/2addr", F12x),
        0xb7 => ("xor-int/2addr", F12x),
        0xb8 => ("shl-int/2addr", F12x),
        0xb9 => ("shr-int/2addr", F12x),
        0xba => ("ushr-int/2addr", F12x),
        0xbb => ("add-long/2addr", F12x),
        0xbc => ("sub-long/2addr", F12x),
        0xbd => ("mul-long/2addr", F12x),
        0xbe => ("div-long/2addr", F12x),
        0xbf => ("rem-long/2addr", F12x),
        0xc0 => ("and-long/2addr", F12x),
        0xc1 => ("or-long/2addr", F12x),
        0xc2 => ("xor-long/2addr", F12x),
        0xc3 => ("shl-long/2addr", F12x),
        0xc4 => ("shr-long/2addr", F12x),
        0xc5 => ("ushr-long/2addr", F12x),
        0xc6 => ("add-float/2addr", F12x),
        0xc7 => ("sub-float/2addr", F12x),
        0xc8 => ("mul-float/2addr", F12x),
        0xc9 => ("div-float/2addr", F12x),
        0xca => ("rem-float/2addr", F12x),
        0xcb => ("add-double/2addr", F12x),
        0xcc => ("sub-double/2addr", F12x),
        0xcd => ("mul-double/2addr", F12x),
        0xce => ("div-double/2addr", F12x),
        0xcf => ("rem-double/2addr", F12x),
        0xd0 => ("add-int/lit16", F22s),
        0xd1 => ("rsub-int", F22s),
        0xd2 => ("mul-int/lit16", F22s),
        0xd3 => ("div-int/lit16", F22s),
        0xd4 => ("rem-int/lit16", F22s),
        0xd5 => ("and-int/lit16", F22s),
        0xd6 => ("or-int/lit16", F22s),
        0xd7 => ("xor-int/lit16", F22s),
        0xd8 => ("add-int/lit8", F22b),
        0xd9 => ("rsub-int/lit8", F22b),
        0xda => ("mul-int/lit8", F22b),
        0xdb => ("div-int/lit8", F22b),
        0xdc => ("rem-int/lit8", F22b),
        0xdd => ("and-int/lit8", F22b),
        0xde => ("or-int/lit8", F22b),
        0xdf => ("xor-int/lit8", F22b),
        0xe0 => ("shl-int/lit8", F22b),
        0xe1 => ("shr-int/lit8", F22b),
        0xe2 => ("ushr-int/lit8", F22b),
        0xfa => ("invoke-polymorphic", F45cc),
        0xfb => ("invoke-polymorphic/range", F4rcc),
        0xfc => ("invoke-custom", F35c(None)),
        0xfd => ("invoke-custom/range", F3rc(None)),
        0xfe => ("const-method-handle", F21c(None)),
        0xff => ("const-method-type", F21c(None)),
        _ => return Option::None,
    };
    Some(spec)
}

fn resolve_dalvik_ref(
    kind: DalvikRefKind,
    idx: usize,
    strings: &[String],
    types: &[String],
    fields: &[String],
    methods: &[String],
    callees: &mut BTreeSet<String>,
    refs_strings: &mut BTreeSet<String>,
) -> Option<String> {
    match kind {
        DalvikRefKind::String => {
            let s = strings.get(idx)?;
            refs_strings.insert(s.clone());
            Some(format_string_preview(s))
        }
        DalvikRefKind::Type => types.get(idx).cloned(),
        DalvikRefKind::Field => fields.get(idx).cloned(),
        DalvikRefKind::Method => {
            let m = methods.get(idx)?;
            callees.insert(m.clone());
            Some(m.clone())
        }
        DalvikRefKind::None => Option::None,
    }
}

pub fn disasm_dalvik_code(
    insns_u16: &[u16],
    strings: &[String],
    types: &[String],
    fields: &[String],
    methods: &[String],
    max_insns: usize,
) -> DisasmResult {
    let cap = max_insns.min(MAX_DISASM_INSNS);
    if insns_u16.is_empty() || cap == 0 {
        return DisasmResult {
            arch: "dalvik".to_string(),
            start_va: Some(0),
            symbol: None,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: !insns_u16.is_empty() && cap == 0,
            note: None,
        };
    }

    let mut lines = Vec::with_capacity(cap.min(128));
    let mut steps = Vec::with_capacity(cap.min(128));
    let mut callees = BTreeSet::new();
    let mut refs_strings = BTreeSet::new();
    let mut has_loop = false;

    let mut pc = 0usize;
    while pc < insns_u16.len() && lines.len() < cap {
        let u0 = insns_u16[pc];
        let mut ends_block = false;
        let mut branch_targets = Vec::new();
        let mut comment: Option<String> = None;

        // Check Dalvik switch / array-data inline payloads before regular 10x nop
        let (text, units): (String, usize) = match u0 {
            0x0100 if pc + 1 < insns_u16.len() => {
                let size = insns_u16[pc + 1] as usize;
                let total = (4 + size.saturating_mul(2)).min(insns_u16.len() - pc);
                (format!("packed-switch-payload ({} targets)", size), total)
            }
            0x0200 if pc + 1 < insns_u16.len() => {
                let size = insns_u16[pc + 1] as usize;
                let total = (2 + size.saturating_mul(4)).min(insns_u16.len() - pc);
                (format!("sparse-switch-payload ({} targets)", size), total)
            }
            0x0300 if pc + 3 < insns_u16.len() => {
                let elem_width = insns_u16[pc + 1] as usize;
                let size = (u32::from(insns_u16[pc + 2])
                    | (u32::from(insns_u16[pc + 3]) << 16)) as usize;
                let data_units = size.saturating_mul(elem_width).saturating_add(1) / 2;
                let total = (4usize.saturating_add(data_units)).min(insns_u16.len() - pc);
                (
                    format!("fill-array-data-payload ({} x {}B)", size, elem_width),
                    total,
                )
            }
            _ => {
                let op = (u0 & 0xff) as u8;
                let hi = (u0 >> 8) as u8;
                if let Some((mnem, fmt)) = dalvik_op_spec(op) {
                    match fmt {
                        DalvikFmt::F10x => {
                            if op == 0x0e {
                                ends_block = true;
                            }
                            (mnem.to_string(), 1)
                        }
                        DalvikFmt::F12x => {
                            let va = hi & 0x0f;
                            let vb = hi >> 4;
                            (format!("{} v{}, v{}", mnem, va, vb), 1)
                        }
                        DalvikFmt::F11n => {
                            let va = hi & 0x0f;
                            let imm = ((hi as i8) >> 4) as i32;
                            (format!("{} v{}, #{}", mnem, va, imm), 1)
                        }
                        DalvikFmt::F11x => {
                            if matches!(op, 0x0f | 0x10 | 0x11 | 0x27) {
                                ends_block = true;
                            }
                            (format!("{} v{}", mnem, hi), 1)
                        }
                        DalvikFmt::F10t => {
                            let off = hi as i8 as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if target <= pc as u64 {
                                has_loop = true;
                            }
                            ends_block = true;
                            branch_targets.push(target);
                            (format!("{} 0x{:04x}", mnem, target), 1)
                        }
                        DalvikFmt::F20t if pc + 1 < insns_u16.len() => {
                            let off = insns_u16[pc + 1] as i16 as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if target <= pc as u64 {
                                has_loop = true;
                            }
                            ends_block = true;
                            branch_targets.push(target);
                            (format!("{} 0x{:04x}", mnem, target), 2)
                        }
                        DalvikFmt::F22x if pc + 1 < insns_u16.len() => {
                            let vb = insns_u16[pc + 1];
                            (format!("{} v{}, v{}", mnem, hi, vb), 2)
                        }
                        DalvikFmt::F21t if pc + 1 < insns_u16.len() => {
                            let off = insns_u16[pc + 1] as i16 as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if target <= pc as u64 {
                                has_loop = true;
                            }
                            ends_block = true;
                            branch_targets.push(target);
                            (format!("{} v{}, 0x{:04x}", mnem, hi, target), 2)
                        }
                        DalvikFmt::F21s if pc + 1 < insns_u16.len() => {
                            let imm = insns_u16[pc + 1] as i16;
                            (format!("{} v{}, #{}", mnem, hi, imm), 2)
                        }
                        DalvikFmt::F21h if pc + 1 < insns_u16.len() => {
                            let imm = insns_u16[pc + 1];
                            if op == 0x19 {
                                (format!("{} v{}, #0x{:04x}000000000000", mnem, hi, imm), 2)
                            } else {
                                (format!("{} v{}, #0x{:04x}0000", mnem, hi, imm), 2)
                            }
                        }
                        DalvikFmt::F21c(ref_kind) if pc + 1 < insns_u16.len() => {
                            let idx = insns_u16[pc + 1] as usize;
                            comment = resolve_dalvik_ref(
                                ref_kind,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            let tag = match ref_kind {
                                DalvikRefKind::String => "string@",
                                DalvikRefKind::Type => "type@",
                                DalvikRefKind::Field => "field@",
                                DalvikRefKind::Method => "method@",
                                DalvikRefKind::None => "ref@",
                            };
                            (format!("{} v{}, {}{}", mnem, hi, tag, idx), 2)
                        }
                        DalvikFmt::F23x if pc + 1 < insns_u16.len() => {
                            let u1 = insns_u16[pc + 1];
                            let vb = u1 & 0xff;
                            let vc = u1 >> 8;
                            (format!("{} v{}, v{}, v{}", mnem, hi, vb, vc), 2)
                        }
                        DalvikFmt::F22b if pc + 1 < insns_u16.len() => {
                            let u1 = insns_u16[pc + 1];
                            let vb = u1 & 0xff;
                            let lit = (u1 >> 8) as u8 as i8;
                            let lit_str = if lit < 0 {
                                format!("-0x{:x}", lit.unsigned_abs())
                            } else {
                                format!("0x{:x}", lit)
                            };
                            (format!("{} v{}, v{}, #{}", mnem, hi, vb, lit_str), 2)
                        }
                        DalvikFmt::F22t if pc + 1 < insns_u16.len() => {
                            let va = hi & 0x0f;
                            let vb = hi >> 4;
                            let off = insns_u16[pc + 1] as i16 as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if target <= pc as u64 {
                                has_loop = true;
                            }
                            ends_block = true;
                            branch_targets.push(target);
                            (format!("{} v{}, v{}, 0x{:04x}", mnem, va, vb, target), 2)
                        }
                        DalvikFmt::F22s if pc + 1 < insns_u16.len() => {
                            let va = hi & 0x0f;
                            let vb = hi >> 4;
                            let lit = insns_u16[pc + 1] as i16;
                            (format!("{} v{}, v{}, #{}", mnem, va, vb, lit), 2)
                        }
                        DalvikFmt::F22c(ref_kind) if pc + 1 < insns_u16.len() => {
                            let va = hi & 0x0f;
                            let vb = hi >> 4;
                            let idx = insns_u16[pc + 1] as usize;
                            comment = resolve_dalvik_ref(
                                ref_kind,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            let tag = match ref_kind {
                                DalvikRefKind::Type => "type@",
                                DalvikRefKind::Field => "field@",
                                _ => "ref@",
                            };
                            (format!("{} v{}, v{}, {}{}", mnem, va, vb, tag, idx), 2)
                        }
                        DalvikFmt::F30t if pc + 2 < insns_u16.len() => {
                            let off = (u32::from(insns_u16[pc + 1])
                                | (u32::from(insns_u16[pc + 2]) << 16)) as i32
                                as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if target <= pc as u64 {
                                has_loop = true;
                            }
                            ends_block = true;
                            branch_targets.push(target);
                            (format!("{} 0x{:04x}", mnem, target), 3)
                        }
                        DalvikFmt::F32x if pc + 2 < insns_u16.len() => {
                            let va = insns_u16[pc + 1];
                            let vb = insns_u16[pc + 2];
                            (format!("{} v{}, v{}", mnem, va, vb), 3)
                        }
                        DalvikFmt::F31i if pc + 2 < insns_u16.len() => {
                            let imm = (u32::from(insns_u16[pc + 1])
                                | (u32::from(insns_u16[pc + 2]) << 16)) as i32;
                            (format!("{} v{}, #0x{:x}", mnem, hi, imm), 3)
                        }
                        DalvikFmt::F31t if pc + 2 < insns_u16.len() => {
                            let off = (u32::from(insns_u16[pc + 1])
                                | (u32::from(insns_u16[pc + 2]) << 16)) as i32
                                as i64;
                            let target = (pc as i64 + off).max(0) as u64;
                            if matches!(op, 0x2b | 0x2c) {
                                ends_block = true;
                            }
                            (format!("{} v{}, +0x{:x} (0x{:04x})", mnem, hi, off, target), 3)
                        }
                        DalvikFmt::F31c(ref_kind) if pc + 2 < insns_u16.len() => {
                            let idx = (u32::from(insns_u16[pc + 1])
                                | (u32::from(insns_u16[pc + 2]) << 16)) as usize;
                            comment = resolve_dalvik_ref(
                                ref_kind,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            (format!("{} v{}, string@{}", mnem, hi, idx), 3)
                        }
                        DalvikFmt::F35c(ref_kind) if pc + 2 < insns_u16.len() => {
                            let count = (hi >> 4).min(5) as usize;
                            let vg = hi & 0x0f;
                            let idx = insns_u16[pc + 1] as usize;
                            let u2 = insns_u16[pc + 2];
                            let regs_all = [
                                (u2 & 0x0f) as u8,
                                ((u2 >> 4) & 0x0f) as u8,
                                ((u2 >> 8) & 0x0f) as u8,
                                (u2 >> 12) as u8,
                                vg,
                            ];
                            let reg_list: Vec<String> =
                                regs_all[..count].iter().map(|r| format!("v{}", r)).collect();
                            comment = resolve_dalvik_ref(
                                ref_kind,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            let tag = match ref_kind {
                                DalvikRefKind::Type => "type@",
                                DalvikRefKind::Method => "method@",
                                _ => "ref@",
                            };
                            (format!("{} {{{}}}, {}{}", mnem, reg_list.join(", "), tag, idx), 3)
                        }
                        DalvikFmt::F3rc(ref_kind) if pc + 2 < insns_u16.len() => {
                            let count = hi as usize;
                            let idx = insns_u16[pc + 1] as usize;
                            let first = insns_u16[pc + 2] as usize;
                            comment = resolve_dalvik_ref(
                                ref_kind,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            let range = if count == 0 {
                                String::new()
                            } else {
                                format!("v{}..v{}", first, first + count - 1)
                            };
                            let tag = match ref_kind {
                                DalvikRefKind::Type => "type@",
                                DalvikRefKind::Method => "method@",
                                _ => "ref@",
                            };
                            (format!("{} {{{}}}, {}{}", mnem, range, tag, idx), 3)
                        }
                        DalvikFmt::F45cc if pc + 3 < insns_u16.len() => {
                            let idx = insns_u16[pc + 1] as usize;
                            comment = resolve_dalvik_ref(
                                DalvikRefKind::Method,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            (format!("{} method@{}", mnem, idx), 4)
                        }
                        DalvikFmt::F4rcc if pc + 3 < insns_u16.len() => {
                            let idx = insns_u16[pc + 1] as usize;
                            comment = resolve_dalvik_ref(
                                DalvikRefKind::Method,
                                idx,
                                strings,
                                types,
                                fields,
                                methods,
                                &mut callees,
                                &mut refs_strings,
                            );
                            (format!("{} method@{}", mnem, idx), 4)
                        }
                        DalvikFmt::F51l if pc + 4 < insns_u16.len() => {
                            let val = u64::from(insns_u16[pc + 1])
                                | (u64::from(insns_u16[pc + 2]) << 16)
                                | (u64::from(insns_u16[pc + 3]) << 32)
                                | (u64::from(insns_u16[pc + 4]) << 48);
                            (format!("{} v{}, #0x{:x}", mnem, hi, val), 5)
                        }
                        _ => (format!(".short 0x{:04x}", u0), 1),
                    }
                } else {
                    (format!(".short 0x{:04x}", u0), 1)
                }
            }
        };

        let next_pc = (pc + units).min(insns_u16.len());
        if let Some(c) = comment {
            lines.push(format!("0x{:04x}: {} ; {}", pc, text, c));
        } else {
            lines.push(format!("0x{:04x}: {}", pc, text));
        }
        steps.push(VmStep {
            pc: pc as u64,
            next_pc: next_pc as u64,
            ends_block,
            branch_targets,
        });
        pc = next_pc;
    }

    let truncated = lines.len() >= cap && pc < insns_u16.len();
    let cfg = compute_cfg_summary(&steps, callees, refs_strings, has_loop);

        DisasmResult {
        arch: "dalvik".to_string(),
        start_va: Some(0),
        symbol: None,
        lines,
        cfg,
        truncated,
        note: None,
    }
}

// ============================================================================
// WebAssembly (WASM) Core Bytecode Disassembler
// ============================================================================

fn wasm_uleb32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut out = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        out |= u32::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

fn wasm_sleb64(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let mut out = 0i64;
    let mut shift = 0u32;
    let mut b;
    loop {
        b = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            out |= i64::from(b & 0x7f) << shift;
        }
        shift += 7;
        if (b & 0x80) == 0 {
            break;
        }
        if shift >= 70 {
            return None;
        }
    }
    if shift < 64 && (b & 0x40) != 0 {
        out |= !0i64 << shift;
    }
    Some(out)
}

fn wasm_valtype(b: u8) -> &'static str {
    match b {
        0x7f => "i32",
        0x7e => "i64",
        0x7d => "f32",
        0x7c => "f64",
        0x7b => "v128",
        0x70 => "funcref",
        0x6f => "externref",
        0x40 => "void",
        _ => "?",
    }
}

pub fn disasm_wasm_function(
    rich: &crate::formats::wasm::WasmRichInfo,
    func_idx: u32,
    max_insns: usize,
) -> DisasmResult {
    let cap = max_insns.min(MAX_DISASM_INSNS);
    let sym_map: std::collections::BTreeMap<u32, String> = {
        let mut m = std::collections::BTreeMap::new();
        for (idx, name) in &rich.func_names {
            m.insert(*idx, name.clone());
        }
        for (name, kind, idx) in &rich.exports {
            if kind == "func" {
                m.entry(*idx).or_insert_with(|| name.clone());
            }
        }
        m
    };
    let symbol = sym_map
        .get(&func_idx)
        .cloned()
        .or_else(|| Some(format!("func_{}", func_idx)));

    let Some((_, body)) = rich.code_bodies.iter().find(|(idx, _)| *idx == func_idx) else {
        return DisasmResult {
            arch: "wasm32".to_string(),
            start_va: Some(u64::from(func_idx)),
            symbol,
            lines: Vec::new(),
            cfg: CfgSummary::default(),
            truncated: false,
            note: Some(format!("function index {} has no local code body (may be imported)", func_idx)),
        };
    };

    let mut pos = 0usize;
    let mut lines = Vec::new();
    let mut callees = BTreeSet::new();
    let mut blocks = 1usize;
    let mut has_loop = false;

    if let Some(local_groups) = wasm_uleb32(body, &mut pos) {
        let mut decls = Vec::new();
        for _ in 0..local_groups.min(64) {
            let Some(cnt) = wasm_uleb32(body, &mut pos) else { break };
            let Some(&vt) = body.get(pos) else { break };
            pos += 1;
            decls.push(format!("{}x {}", cnt, wasm_valtype(vt)));
        }
        if !decls.is_empty() {
            lines.push(format!("; locals: {}", decls.join(", ")));
        }
    }

    let mut depth = 0usize;
    while pos < body.len() && lines.len() < cap {
        let pc = pos;
        let op = body[pos];
        pos += 1;
        let pad = "  ".repeat(depth.min(8));
        let text = match op {
            0x00 => "unreachable".to_string(),
            0x01 => "nop".to_string(),
            0x02 => {
                blocks += 1;
                let bt = body.get(pos).copied().unwrap_or(0x40);
                pos = (pos + 1).min(body.len());
                let s = format!("block {}", wasm_valtype(bt));
                depth += 1;
                s
            }
            0x03 => {
                blocks += 1;
                has_loop = true;
                let bt = body.get(pos).copied().unwrap_or(0x40);
                pos = (pos + 1).min(body.len());
                let s = format!("loop {}", wasm_valtype(bt));
                depth += 1;
                s
            }
            0x04 => {
                blocks += 1;
                let bt = body.get(pos).copied().unwrap_or(0x40);
                pos = (pos + 1).min(body.len());
                let s = format!("if {}", wasm_valtype(bt));
                depth += 1;
                s
            }
            0x05 => {
                depth = depth.saturating_sub(1);
                let s = "else".to_string();
                depth += 1;
                s
            }
            0x0b => {
                depth = depth.saturating_sub(1);
                "end".to_string()
            }
            0x0c => format!("br {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x0d => format!("br_if {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x0e => {
                let cnt = wasm_uleb32(body, &mut pos).unwrap_or(0);
                let mut tgts = Vec::new();
                for _ in 0..cnt.min(32) {
                    tgts.push(wasm_uleb32(body, &mut pos).unwrap_or(0).to_string());
                }
                let def = wasm_uleb32(body, &mut pos).unwrap_or(0);
                format!("br_table [{}] {}", tgts.join(", "), def)
            }
            0x0f => "return".to_string(),
            0x10 => {
                let idx = wasm_uleb32(body, &mut pos).unwrap_or(0);
                let name = sym_map
                    .get(&idx)
                    .cloned()
                    .unwrap_or_else(|| format!("func_{}", idx));
                callees.insert(name.clone());
                format!("call {} ; {}", idx, name)
            }
            0x11 => {
                let type_idx = wasm_uleb32(body, &mut pos).unwrap_or(0);
                let table_idx = wasm_uleb32(body, &mut pos).unwrap_or(0);
                format!("call_indirect type={} table={}", type_idx, table_idx)
            }
            0x1a => "drop".to_string(),
            0x1b => "select".to_string(),
            0x20 => format!("local.get {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x21 => format!("local.set {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x22 => format!("local.tee {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x23 => format!("global.get {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x24 => format!("global.set {}", wasm_uleb32(body, &mut pos).unwrap_or(0)),
            0x28..=0x3e => {
                let align = wasm_uleb32(body, &mut pos).unwrap_or(0);
                let offset = wasm_uleb32(body, &mut pos).unwrap_or(0);
                let mnem = match op {
                    0x28 => "i32.load", 0x29 => "i64.load", 0x2a => "f32.load", 0x2b => "f64.load",
                    0x2c => "i32.load8_s", 0x2d => "i32.load8_u", 0x2e => "i32.load16_s", 0x2f => "i32.load16_u",
                    0x30 => "i64.load8_s", 0x31 => "i64.load8_u", 0x32 => "i64.load16_s", 0x33 => "i64.load16_u",
                    0x34 => "i64.load32_s", 0x35 => "i64.load32_u",
                    0x36 => "i32.store", 0x37 => "i64.store", 0x38 => "f32.store", 0x39 => "f64.store",
                    0x3a => "i32.store8", 0x3b => "i32.store16",
                    0x3c => "i64.store8", 0x3d => "i64.store16", 0x3e => "i64.store32",
                    _ => "mem",
                };
                format!("{} offset=0x{:x} align={}", mnem, offset, align)
            }
            0x3f => {
                let _ = body.get(pos);
                pos = (pos + 1).min(body.len());
                "memory.size".to_string()
            }
            0x40 => {
                let _ = body.get(pos);
                pos = (pos + 1).min(body.len());
                "memory.grow".to_string()
            }
            0x41 => {
                let v = wasm_sleb64(body, &mut pos).unwrap_or(0) as i32;
                format!("i32.const 0x{:x} ({})", v as u32, v)
            }
            0x42 => {
                let v = wasm_sleb64(body, &mut pos).unwrap_or(0);
                format!("i64.const 0x{:x} ({})", v as u64, v)
            }
            0x43 => {
                pos = pos.saturating_add(4).min(body.len());
                "f32.const".to_string()
            }
            0x44 => {
                pos = pos.saturating_add(8).min(body.len());
                "f64.const".to_string()
            }
            0x45 => "i32.eqz".to_string(), 0x46 => "i32.eq".to_string(), 0x47 => "i32.ne".to_string(),
            0x48 => "i32.lt_s".to_string(), 0x49 => "i32.lt_u".to_string(), 0x4a => "i32.gt_s".to_string(),
            0x4b => "i32.gt_u".to_string(), 0x4c => "i32.le_s".to_string(), 0x4d => "i32.le_u".to_string(),
            0x4e => "i32.ge_s".to_string(), 0x4f => "i32.ge_u".to_string(),
            0x50 => "i64.eqz".to_string(), 0x51 => "i64.eq".to_string(), 0x52 => "i64.ne".to_string(),
            0x53 => "i64.lt_s".to_string(), 0x54 => "i64.lt_u".to_string(), 0x55 => "i64.gt_s".to_string(),
            0x56 => "i64.gt_u".to_string(), 0x57 => "i64.le_s".to_string(), 0x58 => "i64.le_u".to_string(),
            0x59 => "i64.ge_s".to_string(), 0x5a => "i64.ge_u".to_string(),
            0x67 => "i32.clz".to_string(), 0x68 => "i32.ctz".to_string(), 0x69 => "i32.popcnt".to_string(),
            0x6a => "i32.add".to_string(), 0x6b => "i32.sub".to_string(), 0x6c => "i32.mul".to_string(),
            0x6d => "i32.div_s".to_string(), 0x6e => "i32.div_u".to_string(), 0x6f => "i32.rem_s".to_string(),
            0x70 => "i32.rem_u".to_string(), 0x71 => "i32.and".to_string(), 0x72 => "i32.or".to_string(),
            0x73 => "i32.xor".to_string(), 0x74 => "i32.shl".to_string(), 0x75 => "i32.shr_s".to_string(),
            0x76 => "i32.shr_u".to_string(), 0x77 => "i32.rotl".to_string(), 0x78 => "i32.rotr".to_string(),
            0x7c => "i64.add".to_string(), 0x7d => "i64.sub".to_string(), 0x7e => "i64.mul".to_string(),
            0x7f => "i64.div_s".to_string(), 0x80 => "i64.div_u".to_string(), 0x81 => "i64.rem_s".to_string(),
            0x82 => "i64.rem_u".to_string(), 0x83 => "i64.and".to_string(), 0x84 => "i64.or".to_string(),
            0x85 => "i64.xor".to_string(), 0x86 => "i64.shl".to_string(), 0x87 => "i64.shr_s".to_string(),
            0x88 => "i64.shr_u".to_string(), 0x89 => "i64.rotl".to_string(), 0x8a => "i64.rotr".to_string(),
            0xa7 => "i32.wrap_i64".to_string(),
            0xac => "i64.extend_i32_s".to_string(),
            0xad => "i64.extend_i32_u".to_string(),
            0xc0 => "i32.extend8_s".to_string(),
            0xc1 => "i32.extend16_s".to_string(),
            0xfc => {
                let sub = wasm_uleb32(body, &mut pos).unwrap_or(0);
                format!("misc_0xfc {}", sub)
            }
            other => format!(".op 0x{:02x}", other),
        };
        let eff_pad = if matches!(op, 0x05 | 0x0b) {
            "  ".repeat(depth.min(8))
        } else if matches!(op, 0x02 | 0x03 | 0x04) {
            "  ".repeat(depth.saturating_sub(1).min(8))
        } else {
            pad
        };
        lines.push(format!("0x{:04x}: {}{}", pc, eff_pad, text));
    }

    let truncated = lines.len() >= cap && pos < body.len();
    DisasmResult {
        arch: "wasm32".to_string(),
        start_va: Some(u64::from(func_idx)),
        symbol,
        lines,
        cfg: CfgSummary {
            blocks,
            callees: callees.into_iter().collect(),
            refs_strings: Vec::new(),
            has_loop,
        },
        truncated,
        note: None,
    }
}

//! Known cryptographic constant scanner with exact file offsets.

const MAX_CRYPTO_FINDINGS: usize = 128;

#[derive(Debug, Clone)]
pub struct CryptoFinding {
    pub algorithm: String,
    pub variant: String,
    pub offset: u64,
    pub length: usize,
    pub confidence: String,
}

struct Signature {
    algorithm: &'static str,
    variant: &'static str,
    confidence: &'static str,
    bytes: &'static [u8],
}

const SIGNATURES: &[Signature] = &[
    Signature {
        algorithm: "AES",
        variant: "Forward S-box (Rijndael)",
        confidence: "high",
        bytes: &[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
            0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        ],
    },
    Signature {
        algorithm: "AES",
        variant: "Inverse S-box (Rijndael)",
        confidence: "high",
        bytes: &[
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
            0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "K-constants table (LE)",
        confidence: "high",
        bytes: &[
            0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71,
            0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "K-constants table (BE)",
        confidence: "high",
        bytes: &[
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91,
            0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5,
        ],
    },
    Signature {
        algorithm: "SHA-256",
        variant: "Initial hash H0 (LE)",
        confidence: "medium",
        bytes: &[
            0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb,
            0x72, 0xf3, 0x6e, 0x3c, 0x3a, 0xf5, 0x4f, 0xa5,
        ],
    },
    Signature {
        algorithm: "ChaCha20/Salsa20",
        variant: "Sigma 32-byte key constant",
        confidence: "high",
        bytes: b"expand 32-byte k",
    },
    Signature {
        algorithm: "ChaCha20/Salsa20",
        variant: "Tau 16-byte key constant",
        confidence: "high",
        bytes: b"expand 16-byte k",
    },
    Signature {
        algorithm: "MD5",
        variant: "T-table constants (LE)",
        confidence: "high",
        bytes: &[
            0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8,
            0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1,
        ],
    },
    Signature {
        algorithm: "MD5",
        variant: "T-table constants (BE)",
        confidence: "high",
        bytes: &[
            0xd7, 0x6a, 0xa4, 0x78, 0xe8, 0xc7, 0xb7, 0x56,
            0x24, 0x20, 0x70, 0xdb, 0xc1, 0xbd, 0xce, 0xee,
        ],
    },
    Signature {
        algorithm: "CRC32",
        variant: "IEEE 802.3 lookup table (LE)",
        confidence: "high",
        bytes: &[
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
            0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99,
        ],
    },
    Signature {
        algorithm: "Base64",
        variant: "Standard RFC 4648 alphabet",
        confidence: "medium",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    },
    Signature {
        algorithm: "Base64",
        variant: "URL-safe RFC 4648 alphabet",
        confidence: "medium",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    },
];

pub fn scan_crypto_constants(data: &[u8]) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    for sig in SIGNATURES {
        if findings.len() >= MAX_CRYPTO_FINDINGS {
            break;
        }
        let pat = sig.bytes;
        if pat.is_empty() || data.len() < pat.len() {
            continue;
        }
        let first = pat[0];
        let mut pos = 0usize;
        let limit = data.len() - pat.len();
        while pos <= limit && findings.len() < MAX_CRYPTO_FINDINGS {
            let Some(rel) = data[pos..=limit].iter().position(|&b| b == first) else {
                break;
            };
            let idx = pos + rel;
            if &data[idx..idx + pat.len()] == pat {
                findings.push(CryptoFinding {
                    algorithm: sig.algorithm.to_string(),
                    variant: sig.variant.to_string(),
                    offset: idx as u64,
                    length: pat.len(),
                    confidence: sig.confidence.to_string(),
                });
                pos = idx + pat.len();
            } else {
                pos = idx + 1;
            }
        }
    }
    findings.sort_by_key(|f| (f.offset, f.algorithm.clone(), f.variant.clone()));
    findings
}

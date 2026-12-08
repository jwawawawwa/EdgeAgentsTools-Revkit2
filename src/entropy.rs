//! Shannon entropy calculation and packer/obfuscation heuristics.

use crate::formats::SectionInfo;

const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma1", ".enigma2", "mew", ".petite", ".nsp0", ".nsp1", ".mpress1", ".mpress2",
    ".packed",
];

#[derive(Debug, Clone)]
pub struct EntropySummary {
    pub file_entropy: f64,
    pub max_section_entropy: f64,
    pub high_entropy_sections: usize,
    pub rwx_sections: usize,
    pub packer_signals: Vec<String>,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 10000.0).round() / 10000.0
}

pub fn analyze_sections(
    data: &[u8],
    sections: &mut [SectionInfo],
    format_kind: &str,
) -> EntropySummary {
    let file_entropy = shannon_entropy(data);
    let mut max_sec_ent = 0.0f64;
    let mut high_ent_count = 0usize;
    let mut rwx_count = 0usize;
    let mut packer_signals = Vec::new();
    let is_container = matches!(format_kind, "ZIP" | "APK" | "JAR");

    for sec in sections.iter_mut() {
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(data.len());
        let ent = if start < end {
            shannon_entropy(&data[start..end])
        } else {
            0.0
        };
        sec.entropy = ent;
        if ent > max_sec_ent {
            max_sec_ent = ent;
        }

        let lower = sec.name.to_ascii_lowercase();
        if PACKER_SECTION_NAMES.iter().any(|&p| lower == p) {
            sec.flags.push("known_packer_section".to_string());
            packer_signals.push(format!("Known packer section name '{}'", sec.name));
        }

        if !is_container && ent >= 7.2 && sec.size >= 512 {
            sec.flags.push("high_entropy_packed".to_string());
            high_ent_count += 1;
            packer_signals.push(format!(
                "High entropy ({:.2}) in section '{}'",
                ent, sec.name
            ));
        }

        if sec.permissions == "rwx" {
            sec.flags.push("rwx_section".to_string());
            rwx_count += 1;
            packer_signals.push(format!(
                "Simultaneously writable and executable section '{}'",
                sec.name
            ));
        }

        if !is_container
            && format_kind != "RAW"
            && format_kind != "WASM"
            && ((sec.size == 0 && sec.virtual_size >= 16384 && sec.permissions.contains('x'))
                || (sec.size >= 512 && sec.virtual_size > sec.size.saturating_mul(6)))
        {
            sec.flags.push("virtual_raw_size_anomaly".to_string());
            packer_signals.push(format!(
                "Virtual/raw size anomaly in section '{}' (vsize={}, raw={})",
                sec.name, sec.virtual_size, sec.size
            ));
        }
    }

    if !is_container && file_entropy >= 7.5 && data.len() >= 4096 {
        packer_signals.push(format!(
            "High whole-file entropy ({:.2} bits/byte) suggests packing or encryption",
            file_entropy
        ));
    }

    EntropySummary {
        file_entropy,
        max_section_entropy: max_sec_ent,
        high_entropy_sections: high_ent_count,
        rwx_sections: rwx_count,
        packer_signals,
    }
}

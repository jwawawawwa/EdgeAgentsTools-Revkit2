//! Real-time NDJSON progress streaming to stderr for EdgeAgentsTools live logs.

use std::io::{self, Write};
use std::time::Instant;

use crate::json::write_escaped_str;

#[derive(Debug, Clone)]
pub struct StageRecord {
    pub stage: String,
    pub duration_ms: u64,
    pub status: String,
    pub detail: String,
}

pub struct ProgressReporter {
    started: Instant,
    last_stage_start: Instant,
    enabled: bool,
    pub stages: Vec<StageRecord>,
}

/// Formats a single NDJSON progress event line matching EdgeAgentsTools `ParseProgressNDJSON`.
pub fn format_progress_line(stage: &str, pct: u8, elapsed_ms: u64, message: &str) -> String {
    let mut line = String::with_capacity(128);
    line.push_str("{\"type\":\"progress\",\"stage\":");
    write_escaped_str(&mut line, stage);
    line.push_str(",\"percent\":");
    line.push_str(&pct.min(100).to_string());
    line.push_str(",\"elapsedMs\":");
    line.push_str(&elapsed_ms.to_string());
    line.push_str(",\"message\":");
    write_escaped_str(&mut line, message);
    line.push_str("}\n");
    line
}

impl ProgressReporter {
    pub fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last_stage_start: now,
            enabled,
            stages: Vec::with_capacity(10),
        }
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn emit(&mut self, stage: &str, pct: u8, detail: &str) {
        let now = Instant::now();
        let stage_ms = now.duration_since(self.last_stage_start).as_millis() as u64;
        self.last_stage_start = now;
        let elapsed_ms = now.duration_since(self.started).as_millis() as u64;

        self.stages.push(StageRecord {
            stage: stage.to_string(),
            duration_ms: stage_ms,
            status: "ok".to_string(),
            detail: detail.to_string(),
        });

        if !self.enabled {
            return;
        }

        let line = format_progress_line(stage, pct, elapsed_ms, detail);

        let stderr = io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(line.as_bytes());
        let _ = handle.flush();
    }
}

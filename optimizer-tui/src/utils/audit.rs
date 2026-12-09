use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const HISTORY_FILE: &str = "optimizer_history.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStepEntry {
    pub id: String,
    pub title: String,
    pub status: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub timestamp_unix: u64,
    #[serde(default)]
    pub timestamp_text: String,
    pub detected_os: String,
    pub profile_used: String,
    pub dry_run: bool,
    pub restore_point_status: String,
    pub steps: Vec<AuditStepEntry>,
}

impl AuditReport {
    pub fn ok_count(&self) -> usize {
        self.steps.iter().filter(|s| s.status == "ok").count()
    }

    pub fn fail_count(&self) -> usize {
        self.steps.iter().filter(|s| s.status != "ok").count()
    }

    pub fn display_time(&self) -> String {
        if !self.timestamp_text.is_empty() {
            self.timestamp_text.clone()
        } else {
            format_unix_utc(self.timestamp_unix)
        }
    }
}

/// Returns the history file path next to the executable (falling back to cwd).
pub fn history_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // During `cargo test` / `cargo run` inside `target/`, prefer cwd so tests stay clean.
            if !dir.to_string_lossy().contains("target") {
                return dir.join(HISTORY_FILE);
            }
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(HISTORY_FILE)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a Unix timestamp as `YYYY-MM-DD HH:MM:SS UTC` using Howard Hinnant's civil algorithm.
pub fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

/// Short `HH:MM:SS` timestamp for the live activity tray.
pub fn short_time_now() -> String {
    let rem = now_unix() % 86_400;
    format!("{:02}:{:02}:{:02}", rem / 3_600, (rem % 3_600) / 60, rem % 60)
}

/// Appends the report as one JSON line to `optimizer_history.jsonl`.
pub fn write_audit_report(report: &AuditReport) -> Result<PathBuf, String> {
    let mut enriched = report.clone();
    if enriched.timestamp_text.is_empty() {
        enriched.timestamp_text = format_unix_utc(enriched.timestamp_unix);
    }

    let path = history_path();
    let line = serde_json::to_string(&enriched)
        .map_err(|e| format!("No se pudo generar el informe: {e}"))?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("No se pudo abrir el historial: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("No se pudo guardar el informe: {e}"))?;
    Ok(path)
}

/// Loads all saved history entries, newest first (ignoring corrupt lines safely).
pub fn load_history() -> Vec<AuditReport> {
    let path = history_path();
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut items: Vec<AuditReport> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AuditReport>(l).ok())
        .collect();
    items.reverse();
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch_cleanly() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13:20");
    }
}

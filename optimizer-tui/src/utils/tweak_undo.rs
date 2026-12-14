//! Instant 1-click Undo / Rollback for EMA optimizer tweaks.
//!
//! Before applying any optimization profile, EMA snapshots the exact previous
//! state of every touched registry value, service start mode, and scheduled task
//! into `ema_undo_snapshot.json` (next to `optimizer_history.jsonl`).
//! Technicians can revert the entire optimization in seconds without waiting
//! for Windows System Restore.

use crate::modules::tweaks::Tweak;
use crate::utils::audit::{format_unix_utc, history_path, now_unix};
use crate::utils::registry::{
    check_scheduled_task_disabled, hidden_command, is_wow64, needs_reg64_flag,
    parse_sc_start_type, system_tool, TweakAction,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

const UNDO_FILE: &str = "ema_undo_snapshot.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind")]
pub enum UndoItem {
    Registry {
        path: String,
        name: String,
        existed: bool,
        value_type: Option<String>,
        value: Option<String>,
    },
    Service {
        name: String,
        start_mode: String,
    },
    ScheduledTask {
        path: String,
        was_disabled: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoSnapshot {
    pub timestamp_unix: u64,
    pub timestamp_text: String,
    pub profile_used: String,
    pub dry_run: bool,
    pub tweak_titles: Vec<String>,
    pub items: Vec<UndoItem>,
}

impl UndoSnapshot {
    pub fn summary_line(&self) -> String {
        format!(
            "{} ({} ajustes, {})",
            self.profile_used,
            self.items.len(),
            self.timestamp_text
        )
    }
}

pub fn undo_snapshot_path() -> PathBuf {
    history_path()
        .parent()
        .map(|p| p.join(UNDO_FILE))
        .unwrap_or_else(|| PathBuf::from(UNDO_FILE))
}

pub fn load_undo_snapshot() -> Option<UndoSnapshot> {
    let content = fs::read_to_string(undo_snapshot_path()).ok()?;
    let snap: UndoSnapshot = serde_json::from_str(&content).ok()?;
    if snap.items.is_empty() {
        None
    } else {
        Some(snap)
    }
}

pub fn save_undo_snapshot(snap: &UndoSnapshot) -> Result<PathBuf, String> {
    let path = undo_snapshot_path();
    let json = serde_json::to_string_pretty(snap)
        .map_err(|e| format!("No se pudo serializar respaldo de deshacer: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("No se pudo guardar respaldo de deshacer: {e}"))?;
    Ok(path)
}

pub fn clear_undo_snapshot() {
    let _ = fs::remove_file(undo_snapshot_path());
}

/// Parses both the registry type (e.g. `REG_DWORD`) and value from `reg.exe query` output.
pub fn parse_reg_query_typed_value(stdout: &str, value_name: &str) -> Option<(String, String)> {
    let needle = value_name.to_ascii_lowercase();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.to_ascii_lowercase().starts_with(&needle) {
            let rest = line[value_name.len()..].trim_start();
            let mut parts = rest.splitn(2, char::is_whitespace);
            let reg_type = parts.next()?.trim();
            if reg_type.starts_with("REG_") {
                let val = parts.next().unwrap_or("").trim().to_string();
                return Some((reg_type.to_string(), val));
            }
        }
    }
    None
}

fn query_registry_state(path: &str, name: &str, dry_run: bool) -> UndoItem {
    if dry_run || !cfg!(target_os = "windows") {
        return UndoItem::Registry {
            path: path.to_string(),
            name: name.to_string(),
            existed: false,
            value_type: None,
            value: None,
        };
    }

    let mut cmd = hidden_command(system_tool("reg.exe"));
    cmd.args(["query", path, "/v", name]);
    if needs_reg64_flag(path, is_wow64()) {
        cmd.arg("/reg:64");
    }

    if let Ok(output) = cmd.output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some((reg_type, val)) = parse_reg_query_typed_value(&stdout, name) {
                return UndoItem::Registry {
                    path: path.to_string(),
                    name: name.to_string(),
                    existed: true,
                    value_type: Some(reg_type),
                    value: Some(val),
                };
            }
        }
    }

    UndoItem::Registry {
        path: path.to_string(),
        name: name.to_string(),
        existed: false,
        value_type: None,
        value: None,
    }
}

fn query_service_start_mode(name: &str, dry_run: bool) -> Option<String> {
    if dry_run || !cfg!(target_os = "windows") {
        return Some("auto".to_string());
    }

    let output = hidden_command(system_tool("sc.exe"))
        .args(["qc", name])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    match parse_sc_start_type(&stdout)? {
        2 => Some("auto".to_string()),
        3 => Some("demand".to_string()),
        4 => Some("disabled".to_string()),
        _ => None,
    }
}

/// Captures the exact pre-apply state of all reversible actions in `jobs`.
pub fn capture_snapshot(profile: &str, jobs: &[Tweak], dry_run: bool) -> UndoSnapshot {
    let now = now_unix();
    let mut items = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut tweak_titles = Vec::new();

    for tweak in jobs {
        if !tweak.reversible {
            continue;
        }
        tweak_titles.push(tweak.title.to_string());

        for action in &tweak.actions {
            match action {
                TweakAction::Registry(entry) => {
                    let dedup = format!(
                        "reg:{}:{}",
                        entry.path.to_ascii_lowercase(),
                        entry.name.to_ascii_lowercase()
                    );
                    if seen_keys.insert(dedup) {
                        items.push(query_registry_state(entry.path, entry.name, dry_run));
                    }
                }
                TweakAction::Service(svc) => {
                    let dedup = format!("svc:{}", svc.name.to_ascii_lowercase());
                    if seen_keys.insert(dedup) {
                        if let Some(start_mode) = query_service_start_mode(svc.name, dry_run) {
                            items.push(UndoItem::Service {
                                name: svc.name.to_string(),
                                start_mode,
                            });
                        }
                    }
                }
                TweakAction::ScheduledTaskDisable(task_path) => {
                    let dedup = format!("task:{}", task_path.to_ascii_lowercase());
                    if seen_keys.insert(dedup) {
                        let was_disabled = if dry_run || !cfg!(target_os = "windows") {
                            false
                        } else {
                            check_scheduled_task_disabled(task_path)
                        };
                        items.push(UndoItem::ScheduledTask {
                            path: (*task_path).to_string(),
                            was_disabled,
                        });
                    }
                }
                TweakAction::Command(_) | TweakAction::CleanTempFiles => {}
            }
        }
    }

    UndoSnapshot {
        timestamp_unix: now,
        timestamp_text: format_unix_utc(now),
        profile_used: profile.to_string(),
        dry_run,
        tweak_titles,
        items,
    }
}

/// Reverts every item in `snapshot` in reverse order, streaming human-readable logs.
pub fn apply_undo_snapshot<F: FnMut(&str)>(
    snapshot: &UndoSnapshot,
    dry_run: bool,
    mut on_log: F,
) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    let mut errors = Vec::new();

    for item in snapshot.items.iter().rev() {
        match item {
            UndoItem::Registry {
                path,
                name,
                existed,
                value_type,
                value,
            } => {
                if dry_run || !cfg!(target_os = "windows") {
                    let msg = if *existed {
                        format!(
                            "[SIMULADO] Restaurar {name} = {}",
                            value.as_deref().unwrap_or("")
                        )
                    } else {
                        format!("[SIMULADO] Eliminar valor agregado {name}")
                    };
                    on_log(&msg);
                    log.push(msg);
                    continue;
                }

                let mut cmd = hidden_command(system_tool("reg.exe"));
                if *existed {
                    let rtype = value_type.as_deref().unwrap_or("REG_DWORD");
                    let rval = value.as_deref().unwrap_or("0");
                    cmd.args(["add", path, "/v", name, "/t", rtype, "/d", rval, "/f"]);
                } else {
                    cmd.args(["delete", path, "/v", name, "/f"]);
                }
                if needs_reg64_flag(path, is_wow64()) {
                    cmd.arg("/reg:64");
                }
                match cmd.output() {
                    Ok(out) if out.status.success() => {
                        let m = format!("[REG] Restaurado {name}");
                        on_log(&m);
                        log.push(m);
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        if !*existed
                            && (stderr.to_ascii_lowercase().contains("unable to find")
                                || stderr.to_ascii_lowercase().contains("no se encontr"))
                        {
                            let m = format!("[REG] {name} ya no existía (OK)");
                            on_log(&m);
                            log.push(m);
                        } else {
                            let e = format!("Error restaurando {name}: {stderr}");
                            on_log(&format!("[ERROR] {e}"));
                            errors.push(e);
                        }
                    }
                    Err(e) => {
                        let err = format!("reg.exe falló en {name}: {e}");
                        on_log(&format!("[ERROR] {err}"));
                        errors.push(err);
                    }
                }
            }
            UndoItem::Service { name, start_mode } => {
                if dry_run || !cfg!(target_os = "windows") {
                    let msg = format!("[SIMULADO] Servicio {name} -> {start_mode}");
                    on_log(&msg);
                    log.push(msg);
                    continue;
                }
                match hidden_command(system_tool("sc.exe"))
                    .args(["config", name, "start=", start_mode])
                    .output()
                {
                    Ok(out) if out.status.success() => {
                        if start_mode == "auto" {
                            let _ = hidden_command(system_tool("sc.exe"))
                                .args(["start", name])
                                .output();
                        }
                        let m = format!("[SVC] Restaurado {name} -> {start_mode}");
                        on_log(&m);
                        log.push(m);
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let e = format!("Error restaurando servicio {name}: {stderr}");
                        on_log(&format!("[ERROR] {e}"));
                        errors.push(e);
                    }
                    Err(e) => {
                        let err = format!("sc.exe falló en {name}: {e}");
                        on_log(&format!("[ERROR] {err}"));
                        errors.push(err);
                    }
                }
            }
            UndoItem::ScheduledTask { path, was_disabled } => {
                if *was_disabled {
                    continue;
                }
                if dry_run || !cfg!(target_os = "windows") {
                    let short = path.rsplit('\\').next().unwrap_or(path);
                    let msg = format!("[SIMULADO] Reactivar tarea {short}");
                    on_log(&msg);
                    log.push(msg);
                    continue;
                }
                match hidden_command(system_tool("schtasks.exe"))
                    .args(["/Change", "/TN", path, "/Enable"])
                    .output()
                {
                    Ok(out) if out.status.success() => {
                        let short = path.rsplit('\\').next().unwrap_or(path);
                        let m = format!("[TAREA] Reactivada {short}");
                        on_log(&m);
                        log.push(m);
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let e = format!("Error reactivando tarea {path}: {stderr}");
                        on_log(&format!("[ERROR] {e}"));
                        errors.push(e);
                    }
                    Err(e) => {
                        let err = format!("schtasks.exe falló en {path}: {e}");
                        on_log(&format!("[ERROR] {err}"));
                        errors.push(err);
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(log)
    } else {
        Err(errors.join(" | "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::os_detect::WindowsVersion;
    use crate::modules::tweaks::{catalog_for, default_selection, Profile};

    #[test]
    fn parses_typed_reg_query_output() {
        let out = "\r\nHKEY_CURRENT_USER\\Test\r\n    EnableTransparency    REG_DWORD    0x1\r\n    MinAnimate    REG_SZ    1\r\n";
        assert_eq!(
            parse_reg_query_typed_value(out, "EnableTransparency"),
            Some(("REG_DWORD".into(), "0x1".into()))
        );
        assert_eq!(
            parse_reg_query_typed_value(out, "MinAnimate"),
            Some(("REG_SZ".into(), "1".into()))
        );
    }

    #[test]
    fn capture_and_dry_run_undo_round_trips_low_end_profile() {
        let tweaks = catalog_for(WindowsVersion::Windows10);
        let sel = default_selection(&tweaks, Profile::LowEnd);
        let jobs: Vec<Tweak> = tweaks
            .into_iter()
            .zip(sel)
            .filter_map(|(t, on)| on.then_some(t))
            .collect();

        let snap = capture_snapshot("PC Modesta (4 GB / HDD)", &jobs, true);
        assert!(!snap.items.is_empty());
        assert!(!snap.tweak_titles.is_empty());

        let json = serde_json::to_string(&snap).expect("serialize");
        let parsed: UndoSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.items.len(), snap.items.len());

        let log = apply_undo_snapshot(&parsed, true, |_| {}).expect("dry run undo ok");
        assert_eq!(log.len(), parsed.items.len());
    }
}

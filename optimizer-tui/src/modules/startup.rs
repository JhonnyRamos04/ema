//! Reversible Startup Apps manager for Windows 7 / 10 / 11 (32 & 64 bits).
//!
//! Reads HKCU and HKLM Run keys plus our own `DisabledStartup` backup keys so
//! disabled entries can always be re-enabled in one click without losing their command.

use crate::utils::registry::{hidden_command, is_wow64, needs_reg64_flag, system_tool};

const HKCU_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const HKCU_BAK: &str = r"HKCU\Software\OptimizerTUI\DisabledStartup";
const HKLM_RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const HKLM_BAK: &str = r"HKLM\SOFTWARE\OptimizerTUI\DisabledStartup";
const HKLM_WOW64_RUN: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const HKLM_WOW64_BAK: &str = r"HKLM\SOFTWARE\WOW6432Node\OptimizerTUI\DisabledStartup";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupScope {
    User,
    System,
    System32,
}

impl StartupScope {
    pub fn label(&self) -> &'static str {
        match self {
            StartupScope::User => "Usuario",
            StartupScope::System => "Sistema",
            StartupScope::System32 => "Sistema (32-bit)",
        }
    }

    fn run_key(&self) -> &'static str {
        match self {
            StartupScope::User => HKCU_RUN,
            StartupScope::System => HKLM_RUN,
            StartupScope::System32 => HKLM_WOW64_RUN,
        }
    }

    fn backup_key(&self) -> &'static str {
        match self {
            StartupScope::User => HKCU_BAK,
            StartupScope::System => HKLM_BAK,
            StartupScope::System32 => HKLM_WOW64_BAK,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StartupApp {
    pub name: String,
    pub command: String,
    pub scope: StartupScope,
    /// Current state on disk when loaded.
    pub originally_enabled: bool,
    /// Desired state toggled by the user in the UI.
    pub enabled: bool,
}

impl StartupApp {
    pub fn is_changed(&self) -> bool {
        self.enabled != self.originally_enabled
    }
}

/// Lists startup apps from Windows registry (or returns sample apps in simulation mode).
pub fn list_startup_apps(dry_run: bool) -> Vec<StartupApp> {
    if dry_run || !cfg!(target_os = "windows") {
        return vec![
            StartupApp {
                name: "OneDrive".into(),
                command: r#""C:\Users\Usuario\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background"#.into(),
                scope: StartupScope::User,
                originally_enabled: true,
                enabled: true,
            },
            StartupApp {
                name: "MicrosoftEdgeAutoLaunch".into(),
                command: r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window"#.into(),
                scope: StartupScope::User,
                originally_enabled: true,
                enabled: true,
            },
            StartupApp {
                name: "Spotify".into(),
                command: r#""C:\Users\Usuario\AppData\Roaming\Spotify\Spotify.exe" --autostart"#.into(),
                scope: StartupScope::User,
                originally_enabled: true,
                enabled: true,
            },
            StartupApp {
                name: "TeamsMachineInstaller".into(),
                command: r#""C:\Program Files\Teams\Update.exe" --processStart Teams.exe"#.into(),
                scope: StartupScope::System,
                originally_enabled: true,
                enabled: true,
            },
            StartupApp {
                name: "AdobeGCInvoker".into(),
                command: r#""C:\Program Files (x86)\Common Files\Adobe\AdobeGCClient\AGCInvokerUtility.exe""#.into(),
                scope: StartupScope::System32,
                originally_enabled: false,
                enabled: false,
            },
            StartupApp {
                name: "SunJavaUpdateSched".into(),
                command: r#""C:\Program Files (x86)\Common Files\Java\Java Update\jusched.exe""#.into(),
                scope: StartupScope::System32,
                originally_enabled: true,
                enabled: true,
            },
        ];
    }

    let mut apps = Vec::new();
    for (scope, run_key, bak_key) in [
        (StartupScope::User, HKCU_RUN, HKCU_BAK),
        (StartupScope::System, HKLM_RUN, HKLM_BAK),
        (StartupScope::System32, HKLM_WOW64_RUN, HKLM_WOW64_BAK),
    ] {
        for (name, command) in query_run_key(run_key) {
            apps.push(StartupApp {
                name,
                command,
                scope,
                originally_enabled: true,
                enabled: true,
            });
        }
        for (name, command) in query_run_key(bak_key) {
            apps.push(StartupApp {
                name,
                command,
                scope,
                originally_enabled: false,
                enabled: false,
            });
        }
    }
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

/// Applies one startup toggle by moving the registry value between `Run` and `DisabledStartup`.
pub fn apply_startup_change(app: &StartupApp, dry_run: bool) -> Result<String, String> {
    let action_verb = if app.enabled { "Activada" } else { "Desactivada" };
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!(
            "[SIMULADO] {action_verb} app de inicio '{}' ({})",
            app.name,
            app.scope.label()
        ));
    }

    let (src_key, dst_key) = if app.enabled {
        (app.scope.backup_key(), app.scope.run_key())
    } else {
        (app.scope.run_key(), app.scope.backup_key())
    };

    // 1. Copy to destination key first (never lose the command).
    let mut add = hidden_command(system_tool("reg.exe"));
    add.args(["add", dst_key, "/v", &app.name, "/t", "REG_SZ", "/d", &app.command, "/f"]);
    if needs_reg64_flag(dst_key, is_wow64()) {
        add.arg("/reg:64");
    }
    let out_add = add
        .output()
        .map_err(|e| format!("No se pudo ejecutar reg.exe: {e}"))?;
    if !out_add.status.success() {
        let stderr = String::from_utf8_lossy(&out_add.stderr).trim().to_string();
        return Err(format!("Error al mover '{}': {stderr}", app.name));
    }

    // 2. Remove from source key.
    let mut del = hidden_command(system_tool("reg.exe"));
    del.args(["delete", src_key, "/v", &app.name, "/f"]);
    if needs_reg64_flag(src_key, is_wow64()) {
        del.arg("/reg:64");
    }
    let out_del = del
        .output()
        .map_err(|e| format!("No se pudo ejecutar reg.exe delete: {e}"))?;
    if !out_del.status.success() {
        let stderr = String::from_utf8_lossy(&out_del.stderr).trim().to_string();
        return Err(format!("Error al limpiar clave anterior de '{}': {stderr}", app.name));
    }

    Ok(format!(
        "{action_verb} '{}' ({})",
        app.name,
        app.scope.label()
    ))
}

fn query_run_key(key_path: &str) -> Vec<(String, String)> {
    let mut cmd = hidden_command(system_tool("reg.exe"));
    cmd.args(["query", key_path]);
    if needs_reg64_flag(key_path, is_wow64()) {
        cmd.arg("/reg:64");
    }
    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_reg_query_output(&String::from_utf8_lossy(&output.stdout))
}

/// Parses `reg.exe query` output lines of the form:
/// `    AppName    REG_SZ    "C:\Path\app.exe" --arg`
pub fn parse_reg_query_output(stdout: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") || trimmed.starts_with("(Default)") {
            continue;
        }
        // Locate REG_SZ / REG_EXPAND_SZ separator
        for marker in ["    REG_SZ    ", "    REG_EXPAND_SZ    "] {
            if let Some(pos) = trimmed.find(marker) {
                let name = trimmed[..pos].trim();
                let value = trimmed[pos + marker.len()..].trim();
                if !name.is_empty() {
                    results.push((name.to_string(), value.to_string()));
                }
                break;
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_query_run_entries() {
        let sample = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    OneDrive    REG_SZ    \"C:\\OneDrive.exe\" /bg\r\n    My App    REG_EXPAND_SZ    %APPDATA%\\app.exe\r\n";
        let parsed = parse_reg_query_output(sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "OneDrive");
        assert_eq!(parsed[0].1, "\"C:\\OneDrive.exe\" /bg");
        assert_eq!(parsed[1].0, "My App");
    }

    #[test]
    fn dry_run_lists_and_toggles_startup_apps() {
        let mut apps = list_startup_apps(true);
        assert!(!apps.is_empty());
        apps[0].enabled = !apps[0].enabled;
        assert!(apps[0].is_changed());
        let res = apply_startup_change(&apps[0], true).expect("dry run ok");
        assert!(res.contains("SIMULADO"));
        assert!(apps.iter().any(|a| a.scope == StartupScope::System32));
    }

    #[test]
    fn wow6432node_scope_uses_dedicated_keys_without_reg64() {
        assert!(StartupScope::System32.run_key().contains("WOW6432Node"));
        assert!(StartupScope::System32.backup_key().contains("WOW6432Node"));
        assert!(!needs_reg64_flag(StartupScope::System32.run_key(), true));
        assert!(needs_reg64_flag(StartupScope::System.run_key(), true));
    }
}

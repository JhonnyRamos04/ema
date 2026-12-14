//! Office Workstation Profile Capture & Clone (Proxy + Mapped Drives + Network Printers).
//!
//! Saves a portable `ema_perfil_oficina.json` right next to `ema.exe` (on the technician's
//! pendrive) so migrating or re-imaging a workstation in an office takes 2 clicks instead
//! of reconfiguring proxy, shares, and printers by hand.

use crate::utils::audit::{format_unix_utc, history_path, now_unix};
use crate::utils::registry::{hidden_command, parse_reg_query_value, system_tool};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

const PROFILE_FILE: &str = "ema_perfil_oficina.json";
const INET_SETTINGS_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MappedDrive {
    pub letter: String,
    pub remote: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeProfile {
    pub captured_at: String,
    pub hostname: String,
    pub os_caption: String,
    pub proxy_enabled: bool,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub mapped_drives: Vec<MappedDrive>,
    pub network_printers: Vec<String>,
    pub default_printer: Option<String>,
}

impl OfficeProfile {
    pub fn total_items(&self) -> usize {
        let proxy = usize::from(self.proxy_enabled && self.proxy_server.is_some());
        proxy + self.mapped_drives.len() + self.network_printers.len()
    }
}

pub fn office_profile_path() -> PathBuf {
    history_path()
        .parent()
        .map(|p| p.join(PROFILE_FILE))
        .unwrap_or_else(|| PathBuf::from(PROFILE_FILE))
}

pub fn load_office_profile() -> Option<OfficeProfile> {
    let content = fs::read_to_string(office_profile_path()).ok()?;
    serde_json::from_str::<OfficeProfile>(&content).ok()
}

pub fn save_office_profile(profile: &OfficeProfile) -> Result<PathBuf, String> {
    let path = office_profile_path();
    let json = serde_json::to_string_pretty(profile)
        .map_err(|e| format!("No se pudo serializar el perfil: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("No se pudo guardar el perfil en disco: {e}"))?;
    Ok(path)
}

/// Parses `net use` output (English or Spanish) into persistent mapped network drives (`Z:` -> `\\server\share`).
pub fn parse_net_use_drives(stdout: &str) -> Vec<MappedDrive> {
    let mut drives = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut letter: Option<String> = None;
        let mut remote: Option<String> = None;
        for tok in tokens {
            if letter.is_none()
                && tok.len() == 2
                && tok.as_bytes()[0].is_ascii_alphabetic()
                && tok.as_bytes()[1] == b':'
            {
                letter = Some(tok.to_ascii_uppercase());
            } else if remote.is_none() && tok.starts_with(r"\\") {
                remote = Some(tok.to_string());
            }
        }
        if let (Some(l), Some(r)) = (letter, remote) {
            if !drives.iter().any(|d: &MappedDrive| d.letter == l) {
                drives.push(MappedDrive {
                    letter: l,
                    remote: r,
                });
            }
        }
    }
    drives
}

/// Parses `wmic printer get Default,Name,Network /format:list` into `(network_printers, default_printer)`.
pub fn parse_wmic_network_printers(stdout: &str) -> (Vec<String>, Option<String>) {
    let mut printers = Vec::new();
    let mut default_printer = None;

    let mut cur_name: Option<String> = None;
    let mut cur_network = false;
    let mut cur_default = false;

    let flush = |name: &mut Option<String>,
                 net: &mut bool,
                 def: &mut bool,
                 list: &mut Vec<String>,
                 default_out: &mut Option<String>| {
        if let Some(n) = name.take() {
            let is_unc = n.starts_with(r"\\");
            if (*net || is_unc) && !list.contains(&n) {
                list.push(n.clone());
            }
            if *def && (*net || is_unc) {
                *default_out = Some(n);
            }
        }
        *net = false;
        *def = false;
    };

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            flush(
                &mut cur_name,
                &mut cur_network,
                &mut cur_default,
                &mut printers,
                &mut default_printer,
            );
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "name" if !val.is_empty() => cur_name = Some(val.to_string()),
                "network" => cur_network = val.eq_ignore_ascii_case("true"),
                "default" => cur_default = val.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
    }
    flush(
        &mut cur_name,
        &mut cur_network,
        &mut cur_default,
        &mut printers,
        &mut default_printer,
    );

    (printers, default_printer)
}

fn query_inet_value(name: &str) -> Option<String> {
    let out = hidden_command(system_tool("reg.exe"))
        .args(["query", INET_SETTINGS_KEY, "/v", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_reg_query_value(&stdout, name).filter(|v| !v.is_empty())
}

fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PC-OFICINA".to_string())
}

/// Captures the current workstation's office configuration and writes `ema_perfil_oficina.json`.
pub fn capture_office_profile(
    os_caption: &str,
    dry_run: bool,
) -> Result<(OfficeProfile, PathBuf), String> {
    let profile = if dry_run || !cfg!(target_os = "windows") {
        OfficeProfile {
            captured_at: format_unix_utc(now_unix()),
            hostname: "CORPO-ADMON-04".into(),
            os_caption: os_caption.to_string(),
            proxy_enabled: true,
            proxy_server: Some("10.34.0.254:3128".into()),
            proxy_override: Some("10.34.*;<local>".into()),
            mapped_drives: vec![MappedDrive {
                letter: "Z:".into(),
                remote: r"\\10.34.0.1\sistemas".into(),
            }],
            network_printers: vec![r"\\10.34.0.12\HP_LaserJet_Admon".into()],
            default_printer: Some(r"\\10.34.0.12\HP_LaserJet_Admon".into()),
        }
    } else {
        let proxy_enabled = query_inet_value("ProxyEnable")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("0x1"))
            .unwrap_or(false);
        let proxy_server = query_inet_value("ProxyServer");
        let proxy_override = query_inet_value("ProxyOverride");

        let mapped_drives = hidden_command(system_tool("net.exe"))
            .arg("use")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_net_use_drives(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();

        let (network_printers, default_printer) = hidden_command(system_tool("wmic.exe"))
            .args(["printer", "get", "Default,Name,Network", "/format:list"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_wmic_network_printers(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();

        OfficeProfile {
            captured_at: format_unix_utc(now_unix()),
            hostname: detect_hostname(),
            os_caption: os_caption.to_string(),
            proxy_enabled,
            proxy_server,
            proxy_override,
            mapped_drives,
            network_printers,
            default_printer,
        }
    };

    let path = save_office_profile(&profile)?;
    Ok((profile, path))
}

/// Applies a previously captured `OfficeProfile` onto the current workstation.
pub fn apply_office_profile<F: FnMut(&str)>(
    profile: &OfficeProfile,
    dry_run: bool,
    mut on_log: F,
) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    let mut errors = Vec::new();

    // 1. Proxy WinINET
    on_log("[PROXY] Aplicando configuración de proxy de Windows...");
    if dry_run || !cfg!(target_os = "windows") {
        let m = if profile.proxy_enabled {
            format!(
                "[SIMULADO] Proxy activado: {}",
                profile.proxy_server.as_deref().unwrap_or("(sin servidor)")
            )
        } else {
            "[SIMULADO] Proxy desactivado (conexión directa)".to_string()
        };
        on_log(&format!("[OK] {m}"));
        log.push(m);
    } else {
        let enable_val = if profile.proxy_enabled { "1" } else { "0" };
        let res = hidden_command(system_tool("reg.exe"))
            .args([
                "add",
                INET_SETTINGS_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                enable_val,
                "/f",
            ])
            .output();
        match res {
            Ok(out) if out.status.success() => {
                if let Some(srv) = &profile.proxy_server {
                    let _ = hidden_command(system_tool("reg.exe"))
                        .args([
                            "add",
                            INET_SETTINGS_KEY,
                            "/v",
                            "ProxyServer",
                            "/t",
                            "REG_SZ",
                            "/d",
                            srv,
                            "/f",
                        ])
                        .output();
                }
                if let Some(ov) = &profile.proxy_override {
                    let _ = hidden_command(system_tool("reg.exe"))
                        .args([
                            "add",
                            INET_SETTINGS_KEY,
                            "/v",
                            "ProxyOverride",
                            "/t",
                            "REG_SZ",
                            "/d",
                            ov,
                            "/f",
                        ])
                        .output();
                }
                let m = format!(
                    "Proxy configurado ({})",
                    if profile.proxy_enabled {
                        profile.proxy_server.as_deref().unwrap_or("activo")
                    } else {
                        "directo"
                    }
                );
                on_log(&format!("[OK] {m}"));
                log.push(m);
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let e = format!("No se pudo configurar proxy: {err}");
                on_log(&format!("[ERROR] {e}"));
                errors.push(e);
            }
            Err(e) => {
                let err = format!("reg.exe falló en proxy: {e}");
                on_log(&format!("[ERROR] {err}"));
                errors.push(err);
            }
        }
    }

    // 2. Mapped network drives
    for drive in &profile.mapped_drives {
        on_log(&format!(
            "[RED] Mapeando unidad {} -> {} ...",
            drive.letter, drive.remote
        ));
        if dry_run || !cfg!(target_os = "windows") {
            let m = format!(
                "[SIMULADO] net use {} {} /persistent:yes",
                drive.letter, drive.remote
            );
            on_log(&format!("[OK] {m}"));
            log.push(m);
            continue;
        }
        let out = hidden_command(system_tool("net.exe"))
            .args(["use", &drive.letter, &drive.remote, "/persistent:yes"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let m = format!("Unidad {} conectada a {}", drive.letter, drive.remote);
                on_log(&format!("[OK] {m}"));
                log.push(m);
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let e = format!("Unidad {} ({}): {stderr}", drive.letter, drive.remote);
                on_log(&format!("[ERROR] {e}"));
                errors.push(e);
            }
            Err(e) => {
                let err = format!("net use falló en {}: {e}", drive.letter);
                on_log(&format!("[ERROR] {err}"));
                errors.push(err);
            }
        }
    }

    // 3. Network printers
    for unc in &profile.network_printers {
        on_log(&format!("[IMPRESORA] Conectando {unc} ..."));
        if dry_run || !cfg!(target_os = "windows") {
            let m = format!("[SIMULADO] Conectada impresora de red {unc}");
            on_log(&format!("[OK] {m}"));
            log.push(m);
            continue;
        }
        let out = hidden_command(system_tool("rundll32.exe"))
            .args(["printui.dll,PrintUIEntry", "/in", "/n", unc])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let m = format!("Impresora conectada: {unc}");
                on_log(&format!("[OK] {m}"));
                log.push(m);
            }
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let e = format!("Error conectando impresora {unc}: {stderr}");
                on_log(&format!("[ERROR] {e}"));
                errors.push(e);
            }
            Err(e) => {
                let err = format!("rundll32 falló en {unc}: {e}");
                on_log(&format!("[ERROR] {err}"));
                errors.push(err);
            }
        }
    }

    if let Some(def) = &profile.default_printer {
        if dry_run || !cfg!(target_os = "windows") {
            let m = format!("[SIMULADO] Impresora predeterminada: {def}");
            on_log(&format!("[OK] {m}"));
            log.push(m);
        } else {
            let _ = hidden_command(system_tool("rundll32.exe"))
                .args(["printui.dll,PrintUIEntry", "/y", "/n", def])
                .output();
            let m = format!("Predeterminada establecida: {def}");
            on_log(&format!("[OK] {m}"));
            log.push(m);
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

    #[test]
    fn parses_net_use_in_spanish_and_english() {
        let sample = "\
Estado       Local     Remoto                    Red\r\n\
-------------------------------------------------------------------------------\r\n\
OK           Z:        \\\\10.34.0.1\\sistemas      Microsoft Windows Network\r\n\
Disconnected Y:        \\\\10.34.0.1\\compartida    Microsoft Windows Network\r\n";
        let drives = parse_net_use_drives(sample);
        assert_eq!(drives.len(), 2);
        assert_eq!(drives[0].letter, "Z:");
        assert_eq!(drives[0].remote, r"\\10.34.0.1\sistemas");
        assert_eq!(drives[1].letter, "Y:");
    }

    #[test]
    fn parses_wmic_network_printers_and_default() {
        let sample = "\
Default=FALSE\r\n\
Name=Microsoft Print to PDF\r\n\
Network=FALSE\r\n\
\r\n\
Default=TRUE\r\n\
Name=\\\\10.34.0.12\\HP_LaserJet\r\n\
Network=TRUE\r\n";
        let (printers, def) = parse_wmic_network_printers(sample);
        assert_eq!(printers, vec![r"\\10.34.0.12\HP_LaserJet"]);
        assert_eq!(def.as_deref(), Some(r"\\10.34.0.12\HP_LaserJet"));
    }

    #[test]
    fn dry_run_apply_succeeds() {
        let p = OfficeProfile {
            captured_at: "2026-12-13 16:00:00".into(),
            hostname: "PC-TEST".into(),
            os_caption: "Windows 10".into(),
            proxy_enabled: true,
            proxy_server: Some("10.34.0.254:3128".into()),
            proxy_override: None,
            mapped_drives: vec![MappedDrive {
                letter: "Z:".into(),
                remote: r"\\10.34.0.1\sistemas".into(),
            }],
            network_printers: vec![r"\\10.34.0.12\HP".into()],
            default_printer: Some(r"\\10.34.0.12\HP".into()),
        };
        let log = apply_office_profile(&p, true, |_| {}).expect("dry run apply ok");
        assert_eq!(log.len(), 4);
    }
}

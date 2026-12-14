//! Quick Windows Repair Module (1-click maintenance tasks).
//!
//! Covers the 5 most common field-support repairs on Windows 7 / 10 / 11:
//! 1. Print Spooler reset & stuck-job cleanup
//! 2. Network & DNS reset (flushdns + Winsock + TCP/IP stack)
//! 3. USB Pendrive disinfection (unhide files + remove malicious `.lnk` & `autorun.inf`)
//! 4. Windows system files integrity repair (`sfc /scannow`)
//! 5. Windows image repair (`dism /online /cleanup-image /restorehealth`, Win 10/11)

use crate::modules::os_detect::WindowsVersion;
use crate::utils::registry::{hidden_command, system_tool};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairKind {
    ResetSpooler,
    ResetNetwork,
    CleanUsbDrives,
    SfcScannow,
    DismRestoreHealth,
}

#[derive(Debug, Clone)]
pub struct RepairTask {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub duration_hint: &'static str,
    pub needs_restart: bool,
    pub kind: RepairKind,
}

pub fn catalog_for(os: WindowsVersion) -> Vec<RepairTask> {
    let mut list = vec![
        RepairTask {
            id: "repair_spooler",
            title: "Limpiar y reiniciar Cola de Impresión (Spooler)",
            description: "Detiene la cola, elimina trabajos atascados en System32\\spool\\PRINTERS y vuelve a iniciar el servicio. Ideal cuando una impresora no imprime o queda en pausa.",
            duration_hint: "~5 segundos",
            needs_restart: false,
            kind: RepairKind::ResetSpooler,
        },
        RepairTask {
            id: "repair_network",
            title: "Reparar Red, DNS y Winsock",
            description: "Limpia caché DNS (ipconfig /flushdns), renueva Winsock y restablece la pila TCP/IP. Soluciona cortes de red, páginas que no cargan y fallos al abrir carpetas compartidas.",
            duration_hint: "~10 segundos",
            needs_restart: true,
            kind: RepairKind::ResetNetwork,
        },
        RepairTask {
            id: "repair_usb_clean",
            title: "Desinfectar pendrives USB (archivos ocultos y virus .lnk)",
            description: "Detecta memorias USB conectadas (nunca toca el disco C:), recupera carpetas y planillas ocultadas por virus (attrib -h -r -s) y elimina accesos directos maliciosos (.lnk) y autorun.inf.",
            duration_hint: "~10 segundos",
            needs_restart: false,
            kind: RepairKind::CleanUsbDrives,
        },
        RepairTask {
            id: "repair_sfc",
            title: "Reparar archivos dañados de Windows (SFC /scannow)",
            description: "Escanea y restaura archivos protegidos del sistema operativo que estén corruptos o faltantes.",
            duration_hint: "3 a 10 minutos",
            needs_restart: false,
            kind: RepairKind::SfcScannow,
        },
    ];

    if os != WindowsVersion::Windows7 {
        list.push(RepairTask {
            id: "repair_dism",
            title: "Reparar imagen del sistema (DISM RestoreHealth)",
            description: "Repara el almacén de componentes de Windows 10/11 (útil cuando SFC no logra reparar archivos o Windows Update falla).",
            duration_hint: "5 a 15 minutos",
            needs_restart: false,
            kind: RepairKind::DismRestoreHealth,
        });
    }

    list
}

/// Runs a single repair task while streaming live activity log lines.
pub fn run_repair_with_log<F: FnMut(&str)>(
    task: &RepairTask,
    dry_run: bool,
    mut on_log: F,
) -> Result<Vec<String>, String> {
    match task.kind {
        RepairKind::ResetSpooler => run_reset_spooler(dry_run, &mut on_log),
        RepairKind::ResetNetwork => run_reset_network(dry_run, &mut on_log),
        RepairKind::CleanUsbDrives => run_clean_usb_drives(dry_run, &mut on_log),
        RepairKind::SfcScannow => run_sfc_scannow(dry_run, &mut on_log),
        RepairKind::DismRestoreHealth => run_dism_restore_health(dry_run, &mut on_log),
    }
}

fn run_reset_spooler<F: FnMut(&str)>(dry_run: bool, on_log: &mut F) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    on_log("[SPOOLER] Deteniendo servicio de Cola de impresión...");
    if dry_run || !cfg!(target_os = "windows") {
        let msg = "[SIMULADO] net stop spooler && limpiar spool\\PRINTERS && net start spooler".to_string();
        on_log(&format!("[OK] {msg}"));
        log.push(msg);
        return Ok(log);
    }

    let _ = hidden_command(system_tool("net.exe"))
        .args(["stop", "spooler"])
        .output();

    let root = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string());
    let printers_dir = PathBuf::from(root)
        .join("System32")
        .join("spool")
        .join("PRINTERS");
    let mut removed = 0usize;
    if let Ok(entries) = fs::read_dir(&printers_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && fs::remove_file(&p).is_ok() {
                removed += 1;
            }
        }
    }
    on_log(&format!("[SPOOLER] Eliminados {removed} trabajo(s) atascados."));
    log.push(format!("Eliminados {removed} archivos en spool\\PRINTERS"));

    on_log("[SPOOLER] Reiniciando servicio de Cola de impresión...");
    let out = hidden_command(system_tool("net.exe"))
        .args(["start", "spooler"])
        .output()
        .map_err(|e| format!("No se pudo iniciar spooler: {e}"))?;
    if out.status.success() {
        let msg = "Cola de impresión reiniciada correctamente.".to_string();
        on_log(&format!("[OK] {msg}"));
        log.push(msg);
        Ok(log)
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("Error al iniciar spooler: {err}"))
    }
}

fn run_reset_network<F: FnMut(&str)>(dry_run: bool, on_log: &mut F) -> Result<Vec<String>, String> {
    let cmds: [(&str, &[&str], &str); 3] = [
        ("ipconfig.exe", &["/flushdns"], "Limpiar caché DNS"),
        ("netsh.exe", &["winsock", "reset"], "Restablecer catálogo Winsock"),
        ("netsh.exe", &["int", "ip", "reset"], "Restablecer pila TCP/IP"),
    ];

    let mut log = Vec::new();
    let mut errors = Vec::new();
    for (prog, args, label) in cmds {
        on_log(&format!("[RED] {label}..."));
        if dry_run || !cfg!(target_os = "windows") {
            let m = format!("[SIMULADO] {prog} {}", args.join(" "));
            on_log(&format!("[OK] {m}"));
            log.push(m);
            continue;
        }
        match hidden_command(system_tool(prog)).args(args).output() {
            Ok(out) if out.status.success() => {
                on_log(&format!("[OK] {label}"));
                log.push(format!("{label}: OK"));
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let short = if err.is_empty() {
                    format!("código {}", out.status.code().unwrap_or(-1))
                } else {
                    err
                };
                on_log(&format!("[ERROR] {label}: {short}"));
                errors.push(format!("{label}: {short}"));
            }
            Err(e) => {
                on_log(&format!("[ERROR] {prog}: {e}"));
                errors.push(format!("{prog}: {e}"));
            }
        }
    }

    if errors.is_empty() {
        Ok(log)
    } else {
        Err(errors.join(" | "))
    }
}

fn run_sfc_scannow<F: FnMut(&str)>(dry_run: bool, on_log: &mut F) -> Result<Vec<String>, String> {
    on_log("[SFC] Ejecutando sfc /scannow (puede tardar varios minutos)...");
    if dry_run || !cfg!(target_os = "windows") {
        let m = "[SIMULADO] sfc /scannow completado sin infracciones de integridad.".to_string();
        on_log(&format!("[OK] {m}"));
        return Ok(vec![m]);
    }
    let out = hidden_command(system_tool("sfc.exe"))
        .arg("/scannow")
        .output()
        .map_err(|e| format!("No se pudo ejecutar sfc.exe: {e}"))?;
    if out.status.success() {
        let m = "sfc /scannow finalizado correctamente.".to_string();
        on_log(&format!("[OK] {m}"));
        Ok(vec![m])
    } else {
        let code = out.status.code().unwrap_or(-1);
        Err(format!("sfc /scannow finalizó con código {code} (revisa CBS.log)."))
    }
}

fn run_dism_restore_health<F: FnMut(&str)>(
    dry_run: bool,
    on_log: &mut F,
) -> Result<Vec<String>, String> {
    on_log("[DISM] Ejecutando DISM /Online /Cleanup-Image /RestoreHealth (puede tardar)...");
    if dry_run || !cfg!(target_os = "windows") {
        let m = "[SIMULADO] dism /online /cleanup-image /restorehealth completado.".to_string();
        on_log(&format!("[OK] {m}"));
        return Ok(vec![m]);
    }
    let out = hidden_command(system_tool("dism.exe"))
        .args(["/online", "/cleanup-image", "/restorehealth"])
        .output()
        .map_err(|e| format!("No se pudo ejecutar dism.exe: {e}"))?;
    if out.status.success() {
        let m = "DISM RestoreHealth finalizado correctamente.".to_string();
        on_log(&format!("[OK] {m}"));
        Ok(vec![m])
    } else {
        let code = out.status.code().unwrap_or(-1);
        Err(format!("DISM RestoreHealth falló con código {code}."))
    }
}

/// Parses drive letters (e.g. `E:`, `F:`) from `wmic logicaldisk where drivetype=2 get deviceid`
/// or PowerShell output, always excluding `C:` as a safety guard.
pub fn parse_removable_drives(stdout: &str) -> Vec<String> {
    let mut drives = Vec::new();
    for raw in stdout.lines() {
        let token = raw.trim().trim_end_matches('\\').to_ascii_uppercase();
        if token.len() == 2
            && token.as_bytes()[0].is_ascii_alphabetic()
            && token.as_bytes()[1] == b':'
            && token != "C:"
            && !drives.contains(&token)
        {
            drives.push(token);
        }
    }
    drives
}

/// Heuristic check on raw `.lnk` binary bytes to flag classic USB shortcut worms
/// (invoking cmd/powershell/wscript/cscript/mshta/rundll32 or script payloads).
pub fn is_suspicious_usb_lnk(raw_bytes: &[u8]) -> bool {
    // Extract ASCII + UTF-16LE lowercase text runs so both encodings are matched.
    let ascii_lower: String = raw_bytes
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b))
        .map(|&b| (b as char).to_ascii_lowercase())
        .collect();

    const INDICATORS: &[&str] = &[
        "cmd.exe",
        "powershell",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "\\system32\\cmd",
        ".vbs",
        ".vbe",
        ".jse",
        ".wsf",
        ".bat",
        "/c ",
    ];
    INDICATORS.iter().any(|needle| ascii_lower.contains(needle))
}

fn detect_usb_drives() -> Vec<String> {
    if let Ok(out) = hidden_command(system_tool("wmic.exe"))
        .args(["logicaldisk", "where", "drivetype=2", "get", "deviceid"])
        .output()
    {
        if out.status.success() {
            let drives = parse_removable_drives(&String::from_utf8_lossy(&out.stdout));
            if !drives.is_empty() {
                return drives;
            }
        }
    }

    if let Ok(out) = hidden_command(system_tool("powershell.exe"))
        .args([
            "-NoProfile",
            "-Command",
            "Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object { $_.DeviceID }",
        ])
        .output()
    {
        if out.status.success() {
            return parse_removable_drives(&String::from_utf8_lossy(&out.stdout));
        }
    }

    Vec::new()
}

fn run_clean_usb_drives<F: FnMut(&str)>(
    dry_run: bool,
    on_log: &mut F,
) -> Result<Vec<String>, String> {
    on_log("[USB] Buscando pendrives / memorias USB conectadas...");
    if dry_run || !cfg!(target_os = "windows") {
        let m1 = "[SIMULADO] Unidad USB E: detectada — eliminados 2 accesos .lnk maliciosos y autorun.inf.".to_string();
        let m2 = "[SIMULADO] attrib -h -r -s /s /d E:\\*.* — archivos y carpetas ocultas restaurados.".to_string();
        on_log(&format!("[OK] {m1}"));
        on_log(&format!("[OK] {m2}"));
        return Ok(vec![m1, m2]);
    }

    let drives = detect_usb_drives();
    if drives.is_empty() {
        let msg = "No se detectaron pendrives USB conectados (no se modificó ningún disco interno).".to_string();
        on_log(&format!("[OK] {msg}"));
        return Ok(vec![msg]);
    }

    let mut log = Vec::new();
    for drive in drives {
        on_log(&format!("[USB] Analizando unidad {drive}\\ ..."));
        let root = PathBuf::from(format!("{drive}\\"));
        let mut removed_threats = 0usize;

        // 1. Remove classic autorun.inf if present at USB root.
        let autorun = root.join("autorun.inf");
        if autorun.exists() {
            let _ = hidden_command(system_tool("attrib.exe"))
                .args(["-h", "-r", "-s", &autorun.to_string_lossy()])
                .output();
            if fs::remove_file(&autorun).is_ok() {
                removed_threats += 1;
                on_log(&format!("[USB] Eliminado {drive}\\autorun.inf"));
            }
        }

        // 2. Scan root for malicious .lnk files (script launchers or masquerading folders).
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let is_lnk = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("lnk"))
                    .unwrap_or(false);
                if !is_lnk {
                    continue;
                }
                let stem_has_matching_dir = path
                    .file_stem()
                    .map(|stem| root.join(stem).is_dir())
                    .unwrap_or(false);
                let suspicious_payload = fs::read(&path)
                    .map(|bytes| is_suspicious_usb_lnk(&bytes))
                    .unwrap_or(false);

                if suspicious_payload || stem_has_matching_dir {
                    let _ = hidden_command(system_tool("attrib.exe"))
                        .args(["-h", "-r", "-s", &path.to_string_lossy()])
                        .output();
                    if fs::remove_file(&path).is_ok() {
                        removed_threats += 1;
                        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                            on_log(&format!("[USB] Eliminado acceso malicioso: {drive}\\{name}"));
                        }
                    }
                }
            }
        }

        // 3. Unhide all user folders & files on the USB drive.
        on_log(&format!("[USB] Restaurando visibilidad de archivos en {drive}\\ ..."));
        let pattern = format!("{drive}\\*.*");
        let _ = hidden_command(system_tool("attrib.exe"))
            .args(["-h", "-r", "-s", "/s", "/d", &pattern])
            .output();

        let summary = format!(
            "Unidad {drive}\\ desinfectada: {removed_threats} amenaza(s) .lnk/autorun eliminadas y archivos ocultos restaurados."
        );
        on_log(&format!("[OK] {summary}"));
        log.push(summary);
    }

    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win7_excludes_dism_restorehealth_and_dry_run_succeeds() {
        let win7 = catalog_for(WindowsVersion::Windows7);
        assert!(!win7.iter().any(|t| t.kind == RepairKind::DismRestoreHealth));
        assert!(win7.iter().any(|t| t.kind == RepairKind::CleanUsbDrives));

        let win10 = catalog_for(WindowsVersion::Windows10);
        assert_eq!(win10.len(), 5);
        for task in &win10 {
            let res = run_repair_with_log(task, true, |_| {});
            assert!(res.is_ok(), "dry run failed for {}", task.id);
        }
    }

    #[test]
    fn parses_removable_drives_and_never_includes_c() {
        let wmic_out = "DeviceID  \r\nC:        \r\nE:        \r\nF:\\       \r\n";
        assert_eq!(parse_removable_drives(wmic_out), vec!["E:", "F:"]);
    }

    #[test]
    fn detects_malicious_usb_lnk_payloads_and_ignores_benign() {
        let evil = b"\x4c\x00\x00\x00C:\\Windows\\System32\\cmd.exe /c start secret.vbs";
        let benign = b"\x4c\x00\x00\x00E:\\Planillas\\Nomina_2026.xlsx";
        assert!(is_suspicious_usb_lnk(evil));
        assert!(!is_suspicious_usb_lnk(benign));
    }
}

//! Quick Windows Repair Module (1-click maintenance tasks).
//!
//! Covers the 4 most common field-support repairs on Windows 7 / 10 / 11:
//! 1. Print Spooler reset & stuck-job cleanup
//! 2. Network & DNS reset (flushdns + Winsock + TCP/IP stack)
//! 3. Windows system files integrity repair (`sfc /scannow`)
//! 4. Windows image repair (`dism /online /cleanup-image /restorehealth`, Win 10/11)

use crate::modules::os_detect::WindowsVersion;
use crate::utils::registry::{hidden_command, system_tool};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairKind {
    ResetSpooler,
    ResetNetwork,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win7_excludes_dism_restorehealth_and_dry_run_succeeds() {
        let win7 = catalog_for(WindowsVersion::Windows7);
        assert!(!win7.iter().any(|t| t.kind == RepairKind::DismRestoreHealth));

        let win10 = catalog_for(WindowsVersion::Windows10);
        assert_eq!(win10.len(), 4);
        for task in &win10 {
            let res = run_repair_with_log(task, true, |_| {});
            assert!(res.is_ok(), "dry run failed for {}", task.id);
        }
    }
}

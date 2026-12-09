//! Universal Printer Bridge for Windows 7 / 10 / 11 (32-bit & 64-bit).
//!
//! Solves the classic Windows 10/11 host -> Windows 7 client sharing errors:
//! - 0x0000011b (RpcAuthnLevelPrivacyEnabled)
//! - 0x00000709 / 0x00000bcb (Point and Print / RPC over Named Pipes)
//! - 32-bit vs 64-bit driver mismatch via INF installation and Local Port UNC fallback
//! - Language-independent Standard TCP/IP port creation via registry

use crate::utils::registry::{self, RegValueType, RegistryEntry};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinterMode {
    /// Prepare a Win10/11 host PC that shares the physical printer.
    PrepareServer,
    /// Connect a Win7/10/11 client PC to a shared printer (\\server\share).
    ConnectShared,
    /// Connect directly to a network printer by IP address (TCP/IP port).
    ConnectTcpIp,
}

impl PrinterMode {
    pub const ALL: [PrinterMode; 3] = [
        PrinterMode::PrepareServer,
        PrinterMode::ConnectShared,
        PrinterMode::ConnectTcpIp,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            PrinterMode::PrepareServer => "Preparar PC Servidor (tiene la impresora)",
            PrinterMode::ConnectShared => "Conectar impresora compartida (red)",
            PrinterMode::ConnectTcpIp => "Conectar impresora directa por IP",
        }
    }

    pub fn summary(&self) -> &'static str {
        match self {
            PrinterMode::PrepareServer => "Arregla 0x0000011b, RPC Win7 y drivers.",
            PrinterMode::ConnectShared => "Conecta Win7/10/11 a servidor 32/64 bits.",
            PrinterMode::ConnectTcpIp => "Crea puerto TCP/IP directo (9100).",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrinterConfig {
    pub mode: PrinterMode,
    /// UNC path (`\\192.168.1.10\HP_Laser`) for ConnectShared, or IP (`192.168.1.50`) for ConnectTcpIp.
    pub target: String,
    /// Friendly printer name (used for Local Port fallback and TCP/IP).
    pub printer_name: String,
    /// Optional path to a driver `.inf` file (e.g. `C:\Drivers\hp.inf` or USB path).
    pub driver_inf: String,
    /// Exact model name inside the `.inf` (required only when installing from `.inf`).
    pub driver_model: String,
    /// Optional username for authenticated shares (e.g. `SERVER\Usuario`).
    pub username: String,
    /// Optional password for authenticated shares.
    pub password: String,
    /// When true on ConnectShared, bypasses Point & Print by creating a Local Port `\\server\share`
    /// with the local driver. Solves 64-bit Win10 host -> 32-bit Win7 client driver mismatches.
    pub use_local_port_bypass: bool,
}

impl Default for PrinterConfig {
    fn default() -> Self {
        Self {
            mode: PrinterMode::ConnectShared,
            target: String::new(),
            printer_name: String::new(),
            driver_inf: String::new(),
            driver_model: String::new(),
            username: String::new(),
            password: String::new(),
            use_local_port_bypass: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrinterStep {
    pub id: String,
    pub title: String,
    pub kind: PrinterStepKind,
}

#[derive(Debug, Clone)]
pub enum PrinterStepKind {
    ApplyServerFixes,
    ApplyClientFixes,
    RestartSpooler,
    StageDriverInf { inf_path: String },
    InstallDriverModel { inf_path: String, model: String },
    AuthenticateShare { server: String, user: String, pass: String },
    ConnectUncShared { unc: String },
    ConnectUncLocalPort { unc: String, printer_name: String, inf_path: String, model: String },
    CreateTcpIpPort { ip: String },
    InstallTcpIpPrinter { ip: String, printer_name: String, inf_path: String, model: String },
}

/// Detects Windows architecture string (`64 bits` or `32 bits`) for display.
pub fn detected_arch() -> &'static str {
    if cfg!(target_pointer_width = "64") {
        "64 bits (x64)"
    } else if std::env::var_os("PROCESSOR_ARCHITEW6432").is_some() {
        "64 bits (WOW64)"
    } else {
        "32 bits (x86)"
    }
}

/// Validates user input before building the execution plan.
pub fn validate_config(cfg: &PrinterConfig) -> Result<(), String> {
    let target = cfg.target.trim();
    let inf = cfg.driver_inf.trim();
    let model = cfg.driver_model.trim();

    match cfg.mode {
        PrinterMode::PrepareServer => {
            if !inf.is_empty() && !inf.to_lowercase().ends_with(".inf") {
                return Err("La ruta del driver debe terminar en .inf (o déjala vacía).".into());
            }
        }
        PrinterMode::ConnectShared => {
            if !target.starts_with(r"\\") || target[2..].split('\\').count() < 2 {
                return Err(
                    r"Escribe la ruta compartida con formato \\servidor\impresora (ej: \\192.168.1.10\HP)."
                        .into(),
                );
            }
            if cfg.use_local_port_bypass {
                if cfg.printer_name.trim().is_empty() {
                    return Err("En modo compatible (Puerto Local) escribe un nombre para la impresora.".into());
                }
                if inf.is_empty() || model.is_empty() {
                    return Err(
                        "En modo compatible necesitas la ruta al .inf y el nombre exacto del modelo."
                            .into(),
                    );
                }
            }
        }
        PrinterMode::ConnectTcpIp => {
            if !is_valid_ipv4(target) {
                return Err("Escribe una dirección IP válida (ej: 192.168.1.50).".into());
            }
            if cfg.printer_name.trim().is_empty() {
                return Err("Escribe un nombre para la impresora.".into());
            }
            if inf.is_empty() || model.is_empty() {
                return Err("Para TCP/IP indica la ruta al archivo .inf y el nombre del modelo.".into());
            }
        }
    }
    Ok(())
}

pub fn is_valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// Extracts `\\server` from `\\server\share`.
pub fn extract_server_from_unc(unc: &str) -> Option<String> {
    let stripped = unc.trim().strip_prefix(r"\\")?;
    let host = stripped.split('\\').next()?;
    if host.is_empty() {
        None
    } else {
        Some(format!(r"\\{host}"))
    }
}

/// Builds the ordered list of steps for the chosen printer workflow.
pub fn build_plan(cfg: &PrinterConfig) -> Vec<PrinterStep> {
    let mut steps = Vec::new();
    let target = cfg.target.trim().to_string();
    let inf = cfg.driver_inf.trim().to_string();
    let model = cfg.driver_model.trim().to_string();
    let name = cfg.printer_name.trim().to_string();

    match cfg.mode {
        PrinterMode::PrepareServer => {
            steps.push(PrinterStep {
                id: "server_fixes".into(),
                title: "Aplicar parches RPC y 0x0000011b para clientes Win7/10/11".into(),
                kind: PrinterStepKind::ApplyServerFixes,
            });
            steps.push(PrinterStep {
                id: "restart_spooler".into(),
                title: "Reiniciar la Cola de impresión (Print Spooler)".into(),
                kind: PrinterStepKind::RestartSpooler,
            });
            if !inf.is_empty() {
                steps.push(PrinterStep {
                    id: "stage_inf".into(),
                    title: "Importar driver (.inf) al almacén de Windows".into(),
                    kind: PrinterStepKind::StageDriverInf { inf_path: inf.clone() },
                });
                if !model.is_empty() {
                    steps.push(PrinterStep {
                        id: "install_driver".into(),
                        title: format!("Registrar driver '{model}' para compartirlo"),
                        kind: PrinterStepKind::InstallDriverModel {
                            inf_path: inf,
                            model,
                        },
                    });
                }
            }
        }
        PrinterMode::ConnectShared => {
            steps.push(PrinterStep {
                id: "client_fixes".into(),
                title: "Aplicar parches Point & Print y RPC en esta PC".into(),
                kind: PrinterStepKind::ApplyClientFixes,
            });
            steps.push(PrinterStep {
                id: "restart_spooler".into(),
                title: "Reiniciar la Cola de impresión (Print Spooler)".into(),
                kind: PrinterStepKind::RestartSpooler,
            });
            if !cfg.username.trim().is_empty() {
                if let Some(server) = extract_server_from_unc(&target) {
                    steps.push(PrinterStep {
                        id: "auth_share".into(),
                        title: format!("Autenticar sesión con {server}"),
                        kind: PrinterStepKind::AuthenticateShare {
                            server,
                            user: cfg.username.trim().to_string(),
                            pass: cfg.password.clone(),
                        },
                    });
                }
            }
            if !inf.is_empty() {
                steps.push(PrinterStep {
                    id: "stage_inf".into(),
                    title: "Cargar driver local (.inf) en esta PC".into(),
                    kind: PrinterStepKind::StageDriverInf { inf_path: inf.clone() },
                });
            }
            if cfg.use_local_port_bypass {
                steps.push(PrinterStep {
                    id: "connect_local_port".into(),
                    title: format!("Conectar '{name}' por Puerto Local ({target})"),
                    kind: PrinterStepKind::ConnectUncLocalPort {
                        unc: target,
                        printer_name: name,
                        inf_path: inf,
                        model,
                    },
                });
            } else {
                if !inf.is_empty() && !model.is_empty() {
                    steps.push(PrinterStep {
                        id: "install_driver".into(),
                        title: format!("Instalar driver '{model}' antes de conectar"),
                        kind: PrinterStepKind::InstallDriverModel {
                            inf_path: inf,
                            model,
                        },
                    });
                }
                steps.push(PrinterStep {
                    id: "connect_unc".into(),
                    title: format!("Conectar impresora compartida {target}"),
                    kind: PrinterStepKind::ConnectUncShared { unc: target },
                });
            }
        }
        PrinterMode::ConnectTcpIp => {
            steps.push(PrinterStep {
                id: "stage_inf".into(),
                title: "Cargar driver (.inf) en esta PC".into(),
                kind: PrinterStepKind::StageDriverInf { inf_path: inf.clone() },
            });
            steps.push(PrinterStep {
                id: "create_tcpip_port".into(),
                title: format!("Crear puerto Standard TCP/IP (IP_{target})"),
                kind: PrinterStepKind::CreateTcpIpPort { ip: target.clone() },
            });
            steps.push(PrinterStep {
                id: "restart_spooler".into(),
                title: "Reiniciar la Cola de impresión para activar el puerto".into(),
                kind: PrinterStepKind::RestartSpooler,
            });
            steps.push(PrinterStep {
                id: "install_tcpip_printer".into(),
                title: format!("Instalar impresora '{name}' en IP_{target}"),
                kind: PrinterStepKind::InstallTcpIpPrinter {
                    ip: target,
                    printer_name: name,
                    inf_path: inf,
                    model,
                },
            });
        }
    }

    steps
}

/// Executes a single printer step safely (or simulates it in dry-run mode).
pub fn run_step(step: &PrinterStep, dry_run: bool) -> Result<Vec<String>, String> {
    match &step.kind {
        PrinterStepKind::ApplyServerFixes => apply_reg_batch(server_fix_entries(), dry_run),
        PrinterStepKind::ApplyClientFixes => apply_reg_batch(client_fix_entries(), dry_run),
        PrinterStepKind::RestartSpooler => restart_spooler(dry_run),
        PrinterStepKind::StageDriverInf { inf_path } => stage_driver_inf(inf_path, dry_run),
        PrinterStepKind::InstallDriverModel { inf_path, model } => {
            install_driver_model(inf_path, model, dry_run)
        }
        PrinterStepKind::AuthenticateShare { server, user, pass } => {
            authenticate_share(server, user, pass, dry_run)
        }
        PrinterStepKind::ConnectUncShared { unc } => connect_unc_shared(unc, dry_run),
        PrinterStepKind::ConnectUncLocalPort {
            unc,
            printer_name,
            inf_path,
            model,
        } => connect_unc_local_port(unc, printer_name, inf_path, model, dry_run),
        PrinterStepKind::CreateTcpIpPort { ip } => create_tcpip_port(ip, dry_run),
        PrinterStepKind::InstallTcpIpPrinter {
            ip,
            printer_name,
            inf_path,
            model,
        } => install_tcpip_printer(ip, printer_name, inf_path, model, dry_run),
    }
}

fn server_fix_entries() -> Vec<RegistryEntry> {
    vec![
        // Fix error 0x0000011b (CVE-2021-1678 mitigation breaking Win7/LAN clients)
        RegistryEntry {
            path: r"HKLM\SYSTEM\CurrentControlSet\Control\Print",
            name: "RpcAuthnLevelPrivacyEnabled",
            value: "0",
            value_type: RegValueType::DWord,
        },
        // Allow RPC over Named Pipes (required for Win10/11 22H2+ talking to Win7)
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC",
            name: "RpcUseNamedPipeProtocol",
            value: "1",
            value_type: RegValueType::DWord,
        },
        // Allow both RPC over TCP and Named Pipes (bitmask 0x7)
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC",
            name: "RpcProtocols",
            value: "7",
            value_type: RegValueType::DWord,
        },
        // Allow Point and Print driver distribution without blocking non-admin clients
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
            name: "RestrictDriverInstallationToAdministrators",
            value: "0",
            value_type: RegValueType::DWord,
        },
    ]
}

fn client_fix_entries() -> Vec<RegistryEntry> {
    vec![
        RegistryEntry {
            path: r"HKLM\SYSTEM\CurrentControlSet\Control\Print",
            name: "RpcAuthnLevelPrivacyEnabled",
            value: "0",
            value_type: RegValueType::DWord,
        },
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
            name: "RestrictDriverInstallationToAdministrators",
            value: "0",
            value_type: RegValueType::DWord,
        },
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
            name: "NoWarningNoElevationOnInstall",
            value: "1",
            value_type: RegValueType::DWord,
        },
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
            name: "UpdatePromptSettings",
            value: "2",
            value_type: RegValueType::DWord,
        },
        RegistryEntry {
            path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC",
            name: "RpcUseNamedPipeProtocol",
            value: "1",
            value_type: RegValueType::DWord,
        },
        // Allow guest SMB access to local shared printers when no password is set
        RegistryEntry {
            path: r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            name: "AllowInsecureGuestAuth",
            value: "1",
            value_type: RegValueType::DWord,
        },
    ]
}

fn apply_reg_batch(entries: Vec<RegistryEntry>, dry_run: bool) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    let mut errors = Vec::new();
    for entry in &entries {
        match registry::apply_registry(entry, dry_run) {
            Ok(line) => log.push(line),
            Err(err) => errors.push(err),
        }
    }
    if errors.is_empty() {
        Ok(log)
    } else {
        Err(errors.join(" | "))
    }
}

fn restart_spooler(dry_run: bool) -> Result<Vec<String>, String> {
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![
            "[SIMULADO] net stop spooler && net start spooler".into()
        ]);
    }

    let _ = Command::new("net").args(["stop", "spooler"]).output();
    let start = Command::new("net")
        .args(["start", "spooler"])
        .output()
        .map_err(|e| format!("No se pudo iniciar el servicio Spooler: {e}"))?;

    if start.status.success() {
        Ok(vec!["Cola de impresión reiniciada correctamente".into()])
    } else {
        let stderr = String::from_utf8_lossy(&start.stderr).trim().to_string();
        Err(format!("No se pudo reiniciar Print Spooler: {stderr}"))
    }
}

fn stage_driver_inf(inf_path: &str, dry_run: bool) -> Result<Vec<String>, String> {
    let preview = format!("pnputil -i -a \"{inf_path}\"");
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![format!("[SIMULADO] {preview}")]);
    }

    // Legacy `-i -a` syntax works on BOTH Windows 7 and Windows 10/11.
    let output = Command::new(registry::system_tool("pnputil.exe"))
        .args(["-i", "-a", inf_path])
        .output()
        .map_err(|e| format!("No se pudo ejecutar pnputil.exe: {e}"))?;

    if output.status.success() {
        Ok(vec![preview])
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(format!("pnputil falló al cargar el driver: {stderr} {stdout}"))
    }
}

fn install_driver_model(
    inf_path: &str,
    model: &str,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let preview = format!(
        "rundll32 printui.dll,PrintUIEntry /ia /m \"{model}\" /f \"{inf_path}\""
    );
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![format!("[SIMULADO] {preview}")]);
    }

    let output = Command::new(registry::system_tool("rundll32.exe"))
        .args([
            "printui.dll,PrintUIEntry",
            "/ia",
            "/m",
            model,
            "/f",
            inf_path,
        ])
        .output()
        .map_err(|e| format!("No se pudo ejecutar printui.dll: {e}"))?;

    if output.status.success() {
        Ok(vec![preview])
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("Error al registrar el modelo '{model}': {stderr}"))
    }
}

fn authenticate_share(
    server: &str,
    user: &str,
    pass: &str,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let ipc = format!(r"{server}\IPC$");
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![format!(
            "[SIMULADO] net use \"{ipc}\" /user:\"{user}\" *** /persistent:yes"
        )]);
    }

    let _ = Command::new("net").args(["use", &ipc, "/delete", "/y"]).output();
    let mut args = vec!["use".to_string(), ipc.clone()];
    if !pass.is_empty() {
        args.push(pass.to_string());
    }
    args.push(format!("/user:{user}"));
    args.push("/persistent:yes".to_string());

    let output = Command::new("net")
        .args(&args)
        .output()
        .map_err(|e| format!("No se pudo ejecutar net use: {e}"))?;

    if output.status.success() {
        Ok(vec![format!("Sesión autenticada en {server}")])
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("Falló la autenticación en {server}: {stderr}"))
    }
}

fn connect_unc_shared(unc: &str, dry_run: bool) -> Result<Vec<String>, String> {
    let preview = format!("rundll32 printui.dll,PrintUIEntry /in /n \"{unc}\"");
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![format!("[SIMULADO] {preview}")]);
    }

    let output = Command::new(registry::system_tool("rundll32.exe"))
        .args(["printui.dll,PrintUIEntry", "/in", "/n", unc])
        .output()
        .map_err(|e| format!("No se pudo ejecutar printui.dll: {e}"))?;

    if output.status.success() {
        Ok(vec![preview])
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!(
            "No se pudo conectar {unc}. Prueba activar el 'Modo compatible (Puerto Local)'. {stderr}"
        ))
    }
}

/// Bypasses Point & Print completely by registering `\\server\share` as a Local Port
/// and binding it to the local driver `.inf` + model name.
fn connect_unc_local_port(
    unc: &str,
    printer_name: &str,
    inf_path: &str,
    model: &str,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let mut log = Vec::new();

    // 1. Register the UNC path as a Local Port in Windows registry.
    let port_entry = RegistryEntry {
        path: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports",
        name: "",
        value: "",
        value_type: RegValueType::String,
    };
    let port_cmd = format!(
        "reg add \"{}\" /v \"{unc}\" /t REG_SZ /d \"\" /f",
        port_entry.path
    );
    if dry_run || !cfg!(target_os = "windows") {
        log.push(format!("[SIMULADO] {port_cmd}"));
    } else {
        let mut cmd = Command::new(registry::system_tool("reg.exe"));
        cmd.args([
            "add",
            port_entry.path,
            "/v",
            unc,
            "/t",
            "REG_SZ",
            "/d",
            "",
            "/f",
        ]);
        if registry::is_wow64() {
            cmd.arg("/reg:64");
        }
        let out = cmd
            .output()
            .map_err(|e| format!("No se pudo registrar el Puerto Local: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("Error al crear Puerto Local {unc}: {stderr}"));
        }
        log.push(port_cmd);
    }

    // 2. Restart spooler so the new Local Port is visible.
    log.extend(restart_spooler(dry_run)?);

    // 3. Install printer bound to the Local Port using the local .inf driver.
    let install_preview = format!(
        "rundll32 printui.dll,PrintUIEntry /if /b \"{printer_name}\" /f \"{inf_path}\" /r \"{unc}\" /m \"{model}\""
    );
    if dry_run || !cfg!(target_os = "windows") {
        log.push(format!("[SIMULADO] {install_preview}"));
        return Ok(log);
    }

    let output = Command::new(registry::system_tool("rundll32.exe"))
        .args([
            "printui.dll,PrintUIEntry",
            "/if",
            "/b",
            printer_name,
            "/f",
            inf_path,
            "/r",
            unc,
            "/m",
            model,
        ])
        .output()
        .map_err(|e| format!("No se pudo instalar la impresora por Puerto Local: {e}"))?;

    if output.status.success() {
        log.push(install_preview);
        Ok(log)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("Falló la instalación por Puerto Local: {stderr}"))
    }
}

/// Creates a Standard TCP/IP Port (`IP_<ip>`) directly in the registry so it works
/// on any Windows language (ES/EN/etc.) without relying on `en-US\prnport.vbs`.
fn create_tcpip_port(ip: &str, dry_run: bool) -> Result<Vec<String>, String> {
    let port_key = format!(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\IP_{ip}"
    );
    let ops: [(&str, &str, &str); 5] = [
        ("Protocol", "REG_DWORD", "1"),
        ("Version", "REG_DWORD", "1"),
        ("HostName", "REG_SZ", ""),
        ("IPAddress", "REG_SZ", ip),
        ("PortNumber", "REG_DWORD", "9100"),
    ];

    let mut log = Vec::new();
    for (name, rtype, val) in ops {
        let preview = format!("reg add \"{port_key}\" /v \"{name}\" /t {rtype} /d \"{val}\" /f");
        if dry_run || !cfg!(target_os = "windows") {
            log.push(format!("[SIMULADO] {preview}"));
            continue;
        }
        let mut cmd = Command::new(registry::system_tool("reg.exe"));
        cmd.args(["add", &port_key, "/v", name, "/t", rtype, "/d", val, "/f"]);
        if registry::is_wow64() {
            cmd.arg("/reg:64");
        }
        let out = cmd
            .output()
            .map_err(|e| format!("No se pudo crear el puerto TCP/IP: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("reg.exe falló creando puerto IP_{ip}: {stderr}"));
        }
        log.push(preview);
    }
    Ok(log)
}

fn install_tcpip_printer(
    ip: &str,
    printer_name: &str,
    inf_path: &str,
    model: &str,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let port = format!("IP_{ip}");
    let preview = format!(
        "rundll32 printui.dll,PrintUIEntry /if /b \"{printer_name}\" /f \"{inf_path}\" /r \"{port}\" /m \"{model}\""
    );
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(vec![format!("[SIMULADO] {preview}")]);
    }

    let output = Command::new(registry::system_tool("rundll32.exe"))
        .args([
            "printui.dll,PrintUIEntry",
            "/if",
            "/b",
            printer_name,
            "/f",
            inf_path,
            "/r",
            &port,
            "/m",
            model,
        ])
        .output()
        .map_err(|e| format!("No se pudo instalar la impresora TCP/IP: {e}"))?;

    if output.status.success() {
        Ok(vec![preview])
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("Error al instalar impresora '{printer_name}': {stderr}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_unc_and_ipv4() {
        assert!(is_valid_ipv4("192.168.1.50"));
        assert!(!is_valid_ipv4("192.168.1.999"));
        assert!(!is_valid_ipv4("servidor"));
        assert_eq!(
            extract_server_from_unc(r"\\192.168.1.10\HP_Laser"),
            Some(r"\\192.168.1.10".to_string())
        );
    }

    #[test]
    fn dry_run_executes_all_printer_modes() {
        let modes = [
            PrinterConfig {
                mode: PrinterMode::PrepareServer,
                driver_inf: r"C:\Drivers\hp.inf".into(),
                driver_model: "HP Universal Printing PCL 6".into(),
                ..Default::default()
            },
            PrinterConfig {
                mode: PrinterMode::ConnectShared,
                target: r"\\192.168.1.10\HP_Oficina".into(),
                printer_name: "HP Oficina".into(),
                driver_inf: r"C:\Drivers\hp.inf".into(),
                driver_model: "HP Universal Printing PCL 6".into(),
                use_local_port_bypass: true,
                ..Default::default()
            },
            PrinterConfig {
                mode: PrinterMode::ConnectTcpIp,
                target: "192.168.1.50".into(),
                printer_name: "Epson Red".into(),
                driver_inf: r"C:\Drivers\epson.inf".into(),
                driver_model: "Epson Universal Print Driver".into(),
                ..Default::default()
            },
        ];

        for cfg in modes {
            validate_config(&cfg).expect("config should be valid");
            let plan = build_plan(&cfg);
            assert!(!plan.is_empty());
            for step in &plan {
                let log = run_step(step, true).expect("dry run must succeed");
                assert!(!log.is_empty());
            }
        }
    }
}

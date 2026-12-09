use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Windows process creation flag: runs a console child without attaching to or mutating the TUI console.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Creates a `Command` detached from the parent TUI console (`CREATE_NO_WINDOW` on Windows,
/// null stdin) so child tools like `powershell.exe` or `wmic.exe` never corrupt Ratatui's screen.
pub fn hidden_command<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Returns true when a 32-bit binary is running on 64-bit Windows (WOW64).
pub fn is_wow64() -> bool {
    cfg!(target_os = "windows")
        && cfg!(target_pointer_width = "32")
        && std::env::var_os("PROCESSOR_ARCHITEW6432").is_some()
}

/// Resolves a Windows system executable (`reg.exe`, `pnputil.exe`, `dism.exe`, etc.).
/// Under WOW64, routes through `%SystemRoot%\Sysnative\` so 64-bit-only tools like
/// `pnputil.exe` and `dism.exe` run natively instead of hitting `SysWOW64`.
pub fn system_tool(name: &str) -> PathBuf {
    if is_wow64() {
        let root = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join("Sysnative").join(name)
    } else {
        PathBuf::from(name)
    }
}

/// Returns true if `/reg:64` should be appended to `reg.exe` for this path.
pub fn needs_reg64_flag(path: &str, wow64: bool) -> bool {
    wow64 && !path.to_lowercase().contains("wow6432node")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValueType {
    DWord,
    String,
}

impl RegValueType {
    pub fn as_reg_arg(&self) -> &'static str {
        match self {
            RegValueType::DWord => "REG_DWORD",
            RegValueType::String => "REG_SZ",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegistryEntry {
    pub path: &'static str,
    pub name: &'static str,
    pub value: &'static str,
    pub value_type: RegValueType,
}

#[derive(Debug, Clone)]
pub struct ServiceAction {
    pub name: &'static str,
    pub start_mode: &'static str, // "demand" (Manual), "disabled", "auto"
}

#[derive(Debug, Clone)]
pub struct CommandAction {
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub label: &'static str,
}

#[derive(Debug, Clone)]
pub enum TweakAction {
    Registry(RegistryEntry),
    Service(ServiceAction),
    ScheduledTaskDisable(&'static str),
    Command(CommandAction),
    CleanTempFiles,
}

/// Executes a single `reg.exe add` operation safely.
/// In `dry_run` mode, returns a preview description without mutating the OS.
pub fn apply_registry(entry: &RegistryEntry, dry_run: bool) -> Result<String, String> {
    let preview = format!(
        "reg add \"{}\" /v \"{}\" /t {} /d \"{}\" /f",
        entry.path,
        entry.name,
        entry.value_type.as_reg_arg(),
        entry.value
    );

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!("[SIMULADO] {preview}"));
    }

    let mut cmd = Command::new(system_tool("reg.exe"));
    cmd.args([
        "add",
        entry.path,
        "/v",
        entry.name,
        "/t",
        entry.value_type.as_reg_arg(),
        "/d",
        entry.value,
        "/f",
    ]);
    if needs_reg64_flag(entry.path, is_wow64()) {
        cmd.arg("/reg:64");
    }

    let output = cmd
        .output()
        .map_err(|e| format!("No se pudo ejecutar reg.exe: {e}"))?;

    if output.status.success() {
        Ok(preview)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("reg.exe falló en {}: {stderr}", entry.name))
    }
}

/// Changes a Windows service startup mode via `sc.exe config` and stops it if disabled.
pub fn apply_service(svc: &ServiceAction, dry_run: bool) -> Result<String, String> {
    let preview = format!("sc config {} start= {}", svc.name, svc.start_mode);

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!("[SIMULADO] {preview}"));
    }

    let output = Command::new(system_tool("sc.exe"))
        // sc.exe requires "start=" and the value as two separate tokens.
        .args(["config", svc.name, "start=", svc.start_mode])
        .output()
        .map_err(|e| format!("No se pudo ejecutar sc.exe: {e}"))?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        // Service not installed on this SKU is non-fatal (skip gracefully)
        if stdout.contains("1060") || stderr.contains("1060") {
            return Ok(format!("El servicio {} no existe en este sistema (omitido)", svc.name));
        }
        return Err(format!("sc.exe falló en {}: {stderr} {stdout}", svc.name));
    }

    if svc.start_mode == "disabled" {
        let _ = Command::new(system_tool("sc.exe"))
            .args(["stop", svc.name])
            .output();
    }

    Ok(preview)
}

/// Disables a Windows Scheduled Task via `schtasks.exe`.
pub fn disable_scheduled_task(task_path: &str, dry_run: bool) -> Result<String, String> {
    let preview = format!("schtasks /Change /TN \"{task_path}\" /Disable");

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!("[SIMULADO] {preview}"));
    }

    let output = Command::new(system_tool("schtasks.exe"))
        .args(["/Change", "/TN", task_path, "/Disable"])
        .output()
        .map_err(|e| format!("No se pudo ejecutar schtasks.exe: {e}"))?;

    if output.status.success() {
        Ok(preview)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        // Missing task on a specific edition is safe to skip
        if stderr.to_lowercase().contains("cannot find") || stderr.contains("ERROR: The system cannot find") {
            return Ok(format!("Tarea {task_path} no encontrada (omitida)"));
        }
        Err(format!("schtasks falló en {task_path}: {stderr}"))
    }
}

/// Executes a native Windows CLI command (e.g. `dism.exe`, `powercfg.exe`).
pub fn run_native_command(cmd: &CommandAction, dry_run: bool) -> Result<String, String> {
    let preview = format!("{} {}", cmd.program, cmd.args.join(" "));

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!("[SIMULADO] {} ({preview})", cmd.label));
    }

    let output = Command::new(system_tool(cmd.program))
        .args(cmd.args)
        .output()
        .map_err(|e| format!("No se pudo ejecutar {}: {e}", cmd.program))?;

    if output.status.success() {
        Ok(format!("{}: OK", cmd.label))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!("{} falló: {stderr}", cmd.label))
    }
}

/// Removes temporary files safely from `%TEMP%` and `C:\Windows\Temp`.
pub fn clean_temp_files(dry_run: bool) -> Result<String, String> {
    if dry_run || !cfg!(target_os = "windows") {
        return Ok("[SIMULADO] Se limpiaron %TEMP% del usuario y Windows\\Temp".to_string());
    }

    let mut removed: u64 = 0;
    let mut dirs = Vec::new();
    if let Ok(user_temp) = std::env::var("TEMP") {
        dirs.push(std::path::PathBuf::from(user_temp));
    }
    dirs.push(std::path::PathBuf::from(r"C:\Windows\Temp"));

    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ok = if path.is_dir() {
                    std::fs::remove_dir_all(&path).is_ok()
                } else {
                    std::fs::remove_file(&path).is_ok()
                };
                if ok {
                    removed += 1;
                }
            }
        }
    }

    Ok(format!("Se eliminaron {removed} elementos temporales"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg64_flag_respects_wow64_and_wow6432node() {
        assert!(needs_reg64_flag(
            r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
            true
        ));
        assert!(!needs_reg64_flag(
            r"HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319",
            true
        ));
        assert!(!needs_reg64_flag(
            r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
            false
        ));
    }
}

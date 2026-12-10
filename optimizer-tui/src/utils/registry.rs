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

    let mut cmd = hidden_command(system_tool("reg.exe"));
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

    let output = hidden_command(system_tool("sc.exe"))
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
        let _ = hidden_command(system_tool("sc.exe"))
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

    let output = hidden_command(system_tool("schtasks.exe"))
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

    let output = hidden_command(system_tool(cmd.program))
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

/// Extracts the data value from `reg.exe query` output for a specific value name.
pub fn parse_reg_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let needle = value_name.to_ascii_lowercase();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.to_ascii_lowercase().starts_with(&needle) {
            let rest = line[value_name.len()..].trim_start();
            let mut parts = rest.splitn(2, char::is_whitespace);
            let reg_type = parts.next()?;
            if reg_type.starts_with("REG_") {
                return Some(parts.next().unwrap_or("").trim().to_string());
            }
        }
    }
    None
}

fn parse_u32_auto(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Compares a value read from `reg query` against the expected value in a `RegistryEntry`.
pub fn reg_value_matches(actual: &str, expected: &str, value_type: &RegValueType) -> bool {
    match value_type {
        RegValueType::DWord => match (parse_u32_auto(actual), parse_u32_auto(expected)) {
            (Some(a), Some(e)) => a == e,
            _ => actual.trim().eq_ignore_ascii_case(expected.trim()),
        },
        RegValueType::String => actual.trim().eq_ignore_ascii_case(expected.trim()),
    }
}

/// Checks whether a registry entry currently has the expected value on Windows.
pub fn check_registry(entry: &RegistryEntry) -> bool {
    let mut cmd = hidden_command(system_tool("reg.exe"));
    cmd.args(["query", entry.path, "/v", entry.name]);
    if needs_reg64_flag(entry.path, is_wow64()) {
        cmd.arg("/reg:64");
    }
    let Ok(output) = cmd.output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_reg_query_value(&stdout, entry.name)
        .map(|actual| reg_value_matches(&actual, entry.value, &entry.value_type))
        .unwrap_or(false)
}

/// Extracts the language-independent numeric `START_TYPE` code from `sc qc` output:
/// `2` = AUTO_START, `3` = DEMAND_START, `4` = DISABLED.
pub fn parse_sc_start_type(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("START_TYPE") || upper.starts_with("TIPO_INICIO") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let first_token = rhs.split_whitespace().next()?;
                return first_token.parse::<u32>().ok();
            }
        }
    }
    None
}

/// Checks whether a Windows service matches the desired start mode (`disabled`, `demand`, `auto`).
/// Services absent on the current Windows SKU (error 1060) count as satisfied.
pub fn check_service(svc: &ServiceAction) -> bool {
    let Ok(output) = hidden_command(system_tool("sc.exe"))
        .args(["qc", svc.name])
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return stdout.contains("1060") || stderr.contains("1060");
    }
    let expected_code = match svc.start_mode {
        "auto" => 2,
        "demand" => 3,
        "disabled" => 4,
        _ => return false,
    };
    parse_sc_start_type(&stdout) == Some(expected_code)
}

/// Parses `schtasks /Query /TN <path> /FO LIST` output (English or Spanish) to check if disabled.
pub fn parse_schtasks_disabled(stdout: &str) -> bool {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("status:") || lower.starts_with("estado:") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let v = val.trim().to_ascii_lowercase();
                return v.contains("disabled") || v.contains("deshabilitad");
            }
        }
    }
    false
}

/// Checks whether a Windows Scheduled Task is disabled (or absent on this SKU).
pub fn check_scheduled_task_disabled(task_path: &str) -> bool {
    let Ok(output) = hidden_command(system_tool("schtasks.exe"))
        .args(["/Query", "/TN", task_path, "/FO", "LIST"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
        let combined = format!("{stdout} {stderr}");
        return combined.contains("cannot find")
            || combined.contains("no puede encontrar")
            || combined.contains("no se encuentra");
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_schtasks_disabled(&stdout)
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

    #[test]
    fn reg_value_matching_handles_hex_dword_and_strings() {
        assert!(reg_value_matches("0x0", "0", &RegValueType::DWord));
        assert!(reg_value_matches("0x2", "2", &RegValueType::DWord));
        assert!(!reg_value_matches("0x1", "0", &RegValueType::DWord));
        assert!(reg_value_matches("Deny", "deny", &RegValueType::String));
        assert!(!reg_value_matches("Allow", "Deny", &RegValueType::String));
    }

    #[test]
    fn parses_sc_start_type_in_english_and_spanish() {
        let en = "        START_TYPE         : 4   DISABLED\n";
        let es = "        TIPO_INICIO        : 3   DEMAND_START\n";
        assert_eq!(parse_sc_start_type(en), Some(4));
        assert_eq!(parse_sc_start_type(es), Some(3));
    }

    #[test]
    fn parses_schtasks_status_in_english_and_spanish() {
        let en = "TaskName: \\Microsoft\\Windows\\Autochk\\Proxy\nStatus: Disabled\n";
        let es = "Nombre de tarea: \\Microsoft\\Windows\\Autochk\\Proxy\nEstado:          Deshabilitada\n";
        let ready = "Status: Ready\n";
        assert!(parse_schtasks_disabled(en));
        assert!(parse_schtasks_disabled(es));
        assert!(!parse_schtasks_disabled(ready));
    }
}

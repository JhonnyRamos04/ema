use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsVersion {
    Windows7,
    Windows10,
    Windows11,
    Unknown,
}

impl WindowsVersion {
    pub fn label(&self) -> &'static str {
        match self {
            WindowsVersion::Windows7 => "Windows 7 SP1",
            WindowsVersion::Windows10 => "Windows 10",
            WindowsVersion::Windows11 => "Windows 11",
            WindowsVersion::Unknown => "Windows (genérico)",
        }
    }

    pub fn from_cli_arg(value: &str) -> Option<Self> {
        match value.to_lowercase().as_str() {
            "win7" | "7" | "windows7" => Some(WindowsVersion::Windows7),
            "win10" | "10" | "windows10" => Some(WindowsVersion::Windows10),
            "win11" | "11" | "windows11" => Some(WindowsVersion::Windows11),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // build_number/simulated are consumed by the upcoming diagnostics module.
pub struct OsInfo {
    pub version: WindowsVersion,
    pub build_number: Option<u32>,
    pub raw_caption: String,
    pub simulated: bool,
}

/// Detects the current Windows version via native `reg.exe` query on
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, with zero PowerShell/.NET dependency.
/// On non-Windows hosts or when `override_os` is provided, returns a simulated OS profile.
pub fn detect_os(override_os: Option<WindowsVersion>) -> OsInfo {
    if let Some(forced) = override_os {
        return OsInfo {
            version: forced,
            build_number: match forced {
                WindowsVersion::Windows7 => Some(7601),
                WindowsVersion::Windows10 => Some(19045),
                WindowsVersion::Windows11 => Some(22631),
                WindowsVersion::Unknown => None,
            },
            raw_caption: format!("Build {} simulado", match forced {
                WindowsVersion::Windows7 => 7601,
                WindowsVersion::Windows10 => 19045,
                WindowsVersion::Windows11 => 22631,
                WindowsVersion::Unknown => 0,
            }),
            simulated: true,
        };
    }

    if !cfg!(target_os = "windows") {
        return OsInfo {
            version: WindowsVersion::Windows11,
            build_number: Some(22631),
            raw_caption: format!(
                "equipo {}: se simula Windows 11",
                std::env::consts::OS
            ),
            simulated: true,
        };
    }

    let build = query_reg_value("CurrentBuildNumber")
        .or_else(|| query_reg_value("CurrentBuild"))
        .and_then(|s| s.parse::<u32>().ok());
    let product_name = query_reg_value("ProductName").unwrap_or_else(|| "Windows".to_string());

    let version = classify_windows_version(build, &product_name);
    // ProductName still says "Windows 10" on Windows 11, so only show the build.
    let caption = match build {
        Some(b) => format!("Build {b}"),
        None => product_name,
    };

    OsInfo {
        version,
        build_number: build,
        raw_caption: caption,
        simulated: false,
    }
}

pub fn classify_windows_version(build: Option<u32>, product_name: &str) -> WindowsVersion {
    if let Some(b) = build {
        if b >= 22000 {
            return WindowsVersion::Windows11;
        }
        if b >= 10240 {
            return WindowsVersion::Windows10;
        }
        if (7600..=7601).contains(&b) {
            return WindowsVersion::Windows7;
        }
    }

    let lower = product_name.to_lowercase();
    if lower.contains("windows 11") {
        WindowsVersion::Windows11
    } else if lower.contains("windows 10") {
        WindowsVersion::Windows10
    } else if lower.contains("windows 7") {
        WindowsVersion::Windows7
    } else {
        WindowsVersion::Unknown
    }
}

/// Returns true when the process runs elevated. `net session` only succeeds
/// for administrators and exists on Windows 7 through 11.
pub fn is_elevated() -> bool {
    if !cfg!(target_os = "windows") {
        return false;
    }
    Command::new("net")
        .arg("session")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn query_reg_value(value_name: &str) -> Option<String> {
    let mut cmd = Command::new(crate::utils::registry::system_tool("reg.exe"));
    cmd.args([
        "query",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "/v",
        value_name,
    ]);
    if crate::utils::registry::is_wow64() {
        cmd.arg("/reg:64");
    }
    let output = cmd.output().ok()?;

    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(value_name) {
            // Format: Name    REG_SZ    Value...
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                return Some(parts[2..].join(" "));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_windows_builds_correctly() {
        assert_eq!(
            classify_windows_version(Some(7601), "Windows 7 Professional"),
            WindowsVersion::Windows7
        );
        assert_eq!(
            classify_windows_version(Some(19045), "Windows 10 Pro"),
            WindowsVersion::Windows10
        );
        assert_eq!(
            classify_windows_version(Some(22631), "Windows 10 Pro"),
            WindowsVersion::Windows11
        );
    }
}

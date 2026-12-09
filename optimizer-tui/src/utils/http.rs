//! Shared HTTP agent builder with automatic environment + Windows system proxy detection.
//!
//! Resolution order:
//! 1. `EMA_PROXY`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, `ALL_PROXY`
//! 2. Windows WinINET registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
//!    when `ProxyEnable == 1` and `ProxyServer` is set.
//!
//! When a proxy is detected, callers can try the proxied agent first and fall back to a
//! direct connection if the proxy fails at transport level.

use std::time::Duration;

#[cfg(target_os = "windows")]
use crate::modules::corposalud::parse_reg_query_value;
#[cfg(target_os = "windows")]
use crate::utils::registry::system_tool;
#[cfg(target_os = "windows")]
use std::process::Command;

/// Parses a Windows `ProxyServer` registry string or env value into a `ureq`-compatible proxy URL.
///
/// Supports:
/// - `10.34.0.2:3128` -> `http://10.34.0.2:3128`
/// - `http://user:pass@proxy:8080` -> kept as-is
/// - `http=10.1.1.1:8080;https=10.1.1.1:8443` -> prefers `https=`, falls back to `http=`
pub fn normalize_proxy_spec(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Multi-protocol Windows format: "http=host:port;https=host:port;ftp=..."
    let selected = if trimmed.contains('=') && !trimmed.contains("://") {
        let mut https_val = None;
        let mut http_val = None;
        let mut any_val = None;
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some((proto, addr)) = p.split_once('=') {
                let addr = addr.trim();
                if addr.is_empty() {
                    continue;
                }
                match proto.trim().to_ascii_lowercase().as_str() {
                    "https" => https_val = Some(addr),
                    "http" => http_val = Some(addr),
                    _ => {
                        if any_val.is_none() {
                            any_val = Some(addr);
                        }
                    }
                }
            }
        }
        https_val.or(http_val).or(any_val)?
    } else {
        trimmed
    };

    if selected.contains("://") {
        Some(selected.to_string())
    } else {
        Some(format!("http://{selected}"))
    }
}

/// Detects an active HTTP/HTTPS proxy from environment variables or Windows system settings.
pub fn detect_system_proxy() -> Option<String> {
    for var in [
        "EMA_PROXY",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            if let Some(proxy) = normalize_proxy_spec(&val) {
                return Some(proxy);
            }
        }
    }

    detect_windows_registry_proxy()
}

#[cfg(target_os = "windows")]
fn detect_windows_registry_proxy() -> Option<String> {
    const PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enable_out = Command::new(system_tool("reg.exe"))
        .args(["query", PATH, "/v", "ProxyEnable"])
        .output()
        .ok()?;
    if !enable_out.status.success() {
        return None;
    }
    let enable_str = String::from_utf8_lossy(&enable_out.stdout);
    let enabled = parse_reg_query_value(&enable_str, "ProxyEnable")
        .map(|v| v == "0x1" || v == "1")
        .unwrap_or(false);
    if !enabled {
        return None;
    }

    let srv_out = Command::new(system_tool("reg.exe"))
        .args(["query", PATH, "/v", "ProxyServer"])
        .output()
        .ok()?;
    if !srv_out.status.success() {
        return None;
    }
    let srv_str = String::from_utf8_lossy(&srv_out.stdout);
    let raw = parse_reg_query_value(&srv_str, "ProxyServer")?;
    normalize_proxy_spec(&raw)
}

#[cfg(not(target_os = "windows"))]
fn detect_windows_registry_proxy() -> Option<String> {
    None
}

/// Builds a direct `ureq::Agent` with the given timeouts.
pub fn direct_agent(connect_secs: u64, read_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(connect_secs))
        .timeout_read(Duration::from_secs(read_secs))
        .build()
}

/// Builds a proxied `ureq::Agent` when a system/env proxy is configured.
pub fn proxied_agent(connect_secs: u64, read_secs: u64) -> Option<ureq::Agent> {
    let proxy_url = detect_system_proxy()?;
    let proxy = ureq::Proxy::new(&proxy_url).ok()?;
    Some(
        ureq::AgentBuilder::new()
            .proxy(proxy)
            .timeout_connect(Duration::from_secs(connect_secs))
            .timeout_read(Duration::from_secs(read_secs))
            .build(),
    )
}

/// Runs an HTTP request using the system proxy if configured, falling back to a direct
/// connection only when the proxied request fails at the transport layer.
pub fn call_with_proxy_fallback<F>(
    connect_secs: u64,
    read_secs: u64,
    f: F,
) -> Result<ureq::Response, ureq::Error>
where
    F: Fn(&ureq::Agent) -> Result<ureq::Response, ureq::Error>,
{
    if let Some(proxy_agent) = proxied_agent(connect_secs, read_secs) {
        match f(&proxy_agent) {
            Ok(resp) => return Ok(resp),
            Err(ureq::Error::Status(code, resp)) => return Err(ureq::Error::Status(code, resp)),
            Err(ureq::Error::Transport(_)) => {
                // Retry direct in case the system has a stale proxy configured.
            }
        }
    }
    let direct = direct_agent(connect_secs, read_secs);
    f(&direct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_host_port_and_full_urls() {
        assert_eq!(
            normalize_proxy_spec("10.34.0.2:3128").as_deref(),
            Some("http://10.34.0.2:3128")
        );
        assert_eq!(
            normalize_proxy_spec("http://user:pass@proxy.local:8080").as_deref(),
            Some("http://user:pass@proxy.local:8080")
        );
        assert_eq!(normalize_proxy_spec("   "), None);
    }

    #[test]
    fn parses_windows_multi_protocol_proxy_server() {
        let raw = "http=10.34.0.2:8080;https=10.34.0.2:8443;ftp=10.34.0.2:21";
        assert_eq!(
            normalize_proxy_spec(raw).as_deref(),
            Some("http://10.34.0.2:8443")
        );
        let http_only = "http=10.34.0.2:3128";
        assert_eq!(
            normalize_proxy_spec(http_only).as_deref(),
            Some("http://10.34.0.2:3128")
        );
    }
}

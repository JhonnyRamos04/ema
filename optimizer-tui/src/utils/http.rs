//! Shared HTTP agent builder with automatic environment + Windows system proxy detection.
//!
//! Resolution order:
//! 1. `EMA_PROXY`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, `ALL_PROXY`
//! 2. Windows WinINET per-user (`HKCU\...\Internet Settings`) when `ProxyEnable == 1`
//! 3. Windows WinINET machine-wide (`HKLM\...\Internet Settings`) when `ProxyEnable == 1`
//! 4. Windows WinHTTP (`netsh winhttp show proxy`)
//!
//! Before routing through a detected proxy, EMA performs a fast TCP reachability check
//! so stale corporate proxies on direct networks fall back to direct immediately without
//! hanging, and transport or proxy-layer HTTP errors (407/502/503/504) also fall back
//! cleanly to a direct connection.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[cfg(target_os = "windows")]
use crate::utils::registry::{hidden_command, parse_reg_query_value, system_tool};

const PROXY_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRoute {
    Proxy(String),
    Direct,
}

impl NetworkRoute {
    pub fn short_label(&self) -> &'static str {
        match self {
            NetworkRoute::Proxy(_) => "proxy",
            NetworkRoute::Direct => "directo",
        }
    }
}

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

/// Extracts `host:port` from a normalized proxy URL for TCP reachability probing.
pub fn extract_proxy_host_port(proxy_url: &str) -> Option<String> {
    let without_scheme = proxy_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(proxy_url);
    let authority = without_scheme.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    if host_port.contains(':') {
        Some(host_port.to_string())
    } else {
        Some(format!("{host_port}:80"))
    }
}

/// Fast TCP reachability check so a stale proxy configured on a direct network
/// does not block requests before falling back to direct.
pub fn is_proxy_reachable(proxy_url: &str, timeout: Duration) -> bool {
    let Some(host_port) = extract_proxy_host_port(proxy_url) else {
        return false;
    };
    let Ok(addrs) = host_port.to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

/// Parses `netsh winhttp show proxy` output (English or Spanish).
pub fn parse_netsh_winhttp_proxy(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("direct access") || lower.contains("acceso directo") {
            return None;
        }
        if lower.starts_with("proxy server") || lower.starts_with("servidor") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let val = rhs.trim();
                if !val.is_empty() && !val.eq_ignore_ascii_case("(none)") && !val.eq_ignore_ascii_case("(ninguno)") {
                    return normalize_proxy_spec(val);
                }
            }
        }
    }
    None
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
        .or_else(detect_windows_winhttp_proxy)
}

#[cfg(target_os = "windows")]
fn query_wininet_proxy_at(reg_path: &str) -> Option<String> {
    let enable_out = hidden_command(system_tool("reg.exe"))
        .args(["query", reg_path, "/v", "ProxyEnable"])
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

    let srv_out = hidden_command(system_tool("reg.exe"))
        .args(["query", reg_path, "/v", "ProxyServer"])
        .output()
        .ok()?;
    if !srv_out.status.success() {
        return None;
    }
    let srv_str = String::from_utf8_lossy(&srv_out.stdout);
    let raw = parse_reg_query_value(&srv_str, "ProxyServer")?;
    normalize_proxy_spec(&raw)
}

#[cfg(target_os = "windows")]
fn detect_windows_registry_proxy() -> Option<String> {
    const HKCU_PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const HKLM_PATH: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";
    query_wininet_proxy_at(HKCU_PATH).or_else(|| query_wininet_proxy_at(HKLM_PATH))
}

#[cfg(not(target_os = "windows"))]
fn detect_windows_registry_proxy() -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn detect_windows_winhttp_proxy() -> Option<String> {
    let out = hidden_command(system_tool("netsh.exe"))
        .args(["winhttp", "show", "proxy"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_netsh_winhttp_proxy(&stdout)
}

#[cfg(not(target_os = "windows"))]
fn detect_windows_winhttp_proxy() -> Option<String> {
    None
}

/// Builds a direct `ureq::Agent` with the given timeouts (never uses env/system proxy).
pub fn direct_agent(connect_secs: u64, read_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .timeout_connect(Duration::from_secs(connect_secs))
        .timeout_read(Duration::from_secs(read_secs))
        .build()
}

/// Builds a proxied `ureq::Agent` for a specific proxy URL.
fn build_proxied_agent(proxy_url: &str, connect_secs: u64, read_secs: u64) -> Option<ureq::Agent> {
    let proxy = ureq::Proxy::new(proxy_url).ok()?;
    Some(
        ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .proxy(proxy)
            .timeout_connect(Duration::from_secs(connect_secs))
            .timeout_read(Duration::from_secs(read_secs))
            .build(),
    )
}

fn is_proxy_layer_http_status(code: u16) -> bool {
    matches!(code, 407 | 502 | 503 | 504)
}

/// Automatically routes through the detected system proxy when one is configured and
/// reachable, or goes direct when no proxy exists (or if the proxy fails).
/// Returns both the HTTP response and the route actually used.
pub fn call_with_route_info<F>(
    connect_secs: u64,
    read_secs: u64,
    f: F,
) -> Result<(ureq::Response, NetworkRoute), ureq::Error>
where
    F: Fn(&ureq::Agent) -> Result<ureq::Response, ureq::Error>,
{
    if let Some(proxy_url) = detect_system_proxy() {
        if is_proxy_reachable(&proxy_url, PROXY_PROBE_TIMEOUT) {
            if let Some(proxy_agent) = build_proxied_agent(&proxy_url, connect_secs, read_secs) {
                match f(&proxy_agent) {
                    Ok(resp) => return Ok((resp, NetworkRoute::Proxy(proxy_url))),
                    Err(ureq::Error::Status(code, resp)) if !is_proxy_layer_http_status(code) => {
                        return Err(ureq::Error::Status(code, resp));
                    }
                    Err(_) => {
                        // Proxy failed at transport or proxy HTTP layer (407/502/503/504):
                        // fall back to direct connection.
                    }
                }
            }
        }
    }

    let direct = direct_agent(connect_secs, read_secs);
    let resp = f(&direct)?;
    Ok((resp, NetworkRoute::Direct))
}

/// Runs an HTTP request using the system proxy when active and reachable,
/// otherwise connecting directly.
pub fn call_with_proxy_fallback<F>(
    connect_secs: u64,
    read_secs: u64,
    f: F,
) -> Result<ureq::Response, ureq::Error>
where
    F: Fn(&ureq::Agent) -> Result<ureq::Response, ureq::Error>,
{
    call_with_route_info(connect_secs, read_secs, f).map(|(resp, _)| resp)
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

    #[test]
    fn extracts_host_port_for_proxy_probe() {
        assert_eq!(
            extract_proxy_host_port("http://10.34.0.2:3128").as_deref(),
            Some("10.34.0.2:3128")
        );
        assert_eq!(
            extract_proxy_host_port("http://user:pass@proxy.local:8080/").as_deref(),
            Some("proxy.local:8080")
        );
        assert_eq!(
            extract_proxy_host_port("http://proxy.local").as_deref(),
            Some("proxy.local:80")
        );
    }

    #[test]
    fn parses_netsh_winhttp_proxy_in_english_and_spanish() {
        let direct_en = "Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n";
        assert_eq!(parse_netsh_winhttp_proxy(direct_en), None);

        let proxy_en = "Current WinHTTP proxy settings:\n\n    Proxy Server(s) :  10.34.0.2:3128\n";
        assert_eq!(
            parse_netsh_winhttp_proxy(proxy_en).as_deref(),
            Some("http://10.34.0.2:3128")
        );

        let proxy_es = "Configuración actual de proxy WinHTTP:\n\n    Servidor(es) proxy: 10.34.0.2:8080\n";
        assert_eq!(
            parse_netsh_winhttp_proxy(proxy_es).as_deref(),
            Some("http://10.34.0.2:8080")
        );
    }
}

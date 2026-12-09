//! VirusTotal API v3 hash lookup client, local JSON cache, and 3-tier API key resolution.
//!
//! Only queries file hashes (`GET /api/v3/files/{sha256}`); never uploads client binaries.

use crate::modules::gemini::KeySource;
use crate::utils::audit::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const KEY_FILE: &str = "virustotal.key";
const CACHE_FILE: &str = "vt_cache.json";

/// Cache TTL for known VirusTotal file reports (7 days).
pub const VT_CACHE_TTL_SECS: u64 = 7 * 24 * 3600;
/// Cache TTL for HTTP 404 (unknown hash) responses (1 hour).
pub const VT_NOT_FOUND_TTL_SECS: u64 = 3600;
/// Default interval between public/free VirusTotal API requests (4 req/min).
#[allow(dead_code)]
pub const VT_FREE_INTERVAL_SECS: u64 = 15;
/// Adaptive cooldown after HTTP 429 from VirusTotal public API.
pub const VT_RATE_LIMIT_COOLDOWN_SECS: u64 = 62;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VtReport {
    pub sha256: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    pub total_engines: u32,
    pub threat_label: Option<String>,
    pub meaningful_name: Option<String>,
    pub signer: Option<String>,
    pub not_found: bool,
    pub checked_at: u64,
    #[serde(skip)]
    pub from_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtStatus {
    NotChecked,
    Queued,
    Checking,
    Checked(VtReport),
    Error(String),
    SkippedSystem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtQueryError {
    RateLimited,
    Unauthorized,
    Network(String),
}

impl VtQueryError {
    pub fn message(&self) -> String {
        match self {
            VtQueryError::RateLimited => {
                "Cuota de VirusTotal alcanzada (429 Too Many Requests). Intenta luego.".into()
            }
            VtQueryError::Unauthorized => {
                "VT_API_KEY inválida o sin permisos (401/403). Presiona F2 para actualizarla.".into()
            }
            VtQueryError::Network(msg) => msg.clone(),
        }
    }
}

fn app_local_path(file_name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if !dir.to_string_lossy().contains("target") {
                return dir.join(file_name);
            }
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(file_name)
}

/// Path to `virustotal.key` stored next to the executable (or cwd during development).
pub fn key_file_path() -> PathBuf {
    app_local_path(KEY_FILE)
}

/// Path to `vt_cache.json` stored next to the executable (or cwd during development).
pub fn cache_file_path() -> PathBuf {
    app_local_path(CACHE_FILE)
}

/// Optional compile-time API key injected by `build.rs` via `VT_API_KEY` / `.env`.
pub fn embedded_api_key() -> Option<&'static str> {
    option_env!("EMA_EMBEDDED_VT_KEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn resolve_key(
    env_val: Option<String>,
    file_val: Option<String>,
    embedded_val: Option<&str>,
) -> Option<(String, KeySource)> {
    if let Some(val) = env_val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Some((val, KeySource::RuntimeEnv));
    }
    if let Some(val) = file_val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Some((val, KeySource::LocalFile));
    }
    embedded_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| (s.to_string(), KeySource::Embedded))
}

/// Loads VirusTotal API key and its source. Priority: runtime `VT_API_KEY` -> `virustotal.key` -> embedded key.
pub fn load_api_key_with_source() -> Option<(String, KeySource)> {
    let env_val = std::env::var("VT_API_KEY").ok();
    let file_val = fs::read_to_string(key_file_path()).ok();
    resolve_key(env_val, file_val, embedded_api_key())
}

/// Loads VirusTotal API key from runtime `VT_API_KEY`, local `virustotal.key`, or compile-time embedded key.
pub fn load_api_key() -> Option<String> {
    load_api_key_with_source().map(|(k, _)| k)
}

/// Saves the VirusTotal API key locally into `virustotal.key`.
pub fn save_api_key(key: &str) -> Result<PathBuf, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("La API Key de VirusTotal no puede estar vacía.".into());
    }
    let path = key_file_path();
    fs::write(&path, trimmed).map_err(|e| format!("No se pudo guardar virustotal.key: {e}"))?;
    Ok(path)
}

fn is_fresh(report: &VtReport, now: u64) -> bool {
    let ttl = if report.not_found {
        VT_NOT_FOUND_TTL_SECS
    } else {
        VT_CACHE_TTL_SECS
    };
    now.saturating_sub(report.checked_at) < ttl
}

fn filter_expired(raw: HashMap<String, VtReport>, now: u64) -> HashMap<String, VtReport> {
    raw.into_iter()
        .filter(|(_, report)| is_fresh(report, now))
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect()
}

/// Loads fresh entries from `vt_cache.json` (silently ignoring missing or corrupt files).
pub fn load_cache() -> HashMap<String, VtReport> {
    let path = cache_file_path();
    let Ok(content) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let Ok(parsed) = serde_json::from_str::<HashMap<String, VtReport>>(&content) else {
        return HashMap::new();
    };
    filter_expired(parsed, now_unix())
}

/// Persists the cache to `vt_cache.json` (best-effort).
pub fn save_cache(cache: &HashMap<String, VtReport>) {
    let path = cache_file_path();
    if let Ok(json) = serde_json::to_string_pretty(cache) {
        let _ = fs::write(path, json);
    }
}

/// Looks up a fresh cached report for `sha256` and marks it `from_cache = true`.
pub fn get_cached(cache: &HashMap<String, VtReport>, sha256: &str, now: u64) -> Option<VtReport> {
    let key = sha256.to_lowercase();
    let report = cache.get(&key)?;
    if !is_fresh(report, now) {
        return None;
    }
    let mut cloned = report.clone();
    cloned.from_cache = true;
    Some(cloned)
}

/// Parses a VirusTotal `/api/v3/files/{sha256}` JSON response body into a `VtReport`.
pub fn parse_vt_response(sha256: &str, body: &Value, now: u64) -> Result<VtReport, String> {
    let attrs = body
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or_else(|| "Respuesta de VirusTotal sin data.attributes.".to_string())?;

    let stats = attrs
        .get("last_analysis_stats")
        .ok_or_else(|| "Respuesta de VirusTotal sin last_analysis_stats.".to_string())?;

    let malicious = stats.get("malicious").and_then(Value::as_u64).unwrap_or(0) as u32;
    let suspicious = stats.get("suspicious").and_then(Value::as_u64).unwrap_or(0) as u32;
    let undetected = stats.get("undetected").and_then(Value::as_u64).unwrap_or(0) as u32;
    let harmless = stats.get("harmless").and_then(Value::as_u64).unwrap_or(0) as u32;
    let total_engines = malicious + suspicious + undetected + harmless;

    let threat_label = attrs
        .get("popular_threat_classification")
        .and_then(|c| c.get("suggested_threat_label"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let meaningful_name = attrs
        .get("meaningful_name")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let signer = attrs
        .get("signature_info")
        .and_then(|s| s.get("product").or_else(|| s.get("signers")))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(VtReport {
        sha256: sha256.to_lowercase(),
        malicious,
        suspicious,
        undetected,
        harmless,
        total_engines,
        threat_label,
        meaningful_name,
        signer,
        not_found: false,
        checked_at: now,
        from_cache: false,
    })
}

/// Queries VirusTotal API v3 for a SHA-256 hash (`GET /api/v3/files/{sha256}`).
pub fn query_hash(api_key: &str, sha256: &str) -> Result<VtReport, VtQueryError> {
    let hash = sha256.trim().to_lowercase();
    let url = format!("https://www.virustotal.com/api/v3/files/{hash}");

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout_read(Duration::from_secs(15))
        .build();

    let resp = match agent
        .get(&url)
        .set("x-apikey", api_key.trim())
        .set("Accept", "application/json")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => {
            return Ok(VtReport {
                sha256: hash,
                malicious: 0,
                suspicious: 0,
                undetected: 0,
                harmless: 0,
                total_engines: 0,
                threat_label: None,
                meaningful_name: None,
                signer: None,
                not_found: true,
                checked_at: now_unix(),
                from_cache: false,
            });
        }
        Err(ureq::Error::Status(429, _)) => return Err(VtQueryError::RateLimited),
        Err(ureq::Error::Status(401 | 403, _)) => return Err(VtQueryError::Unauthorized),
        Err(ureq::Error::Status(code, _)) => {
            return Err(VtQueryError::Network(format!("Error HTTP {code} de VirusTotal")));
        }
        Err(ureq::Error::Transport(e)) => {
            return Err(VtQueryError::Network(format!("Error de red hacia VirusTotal: {e}")));
        }
    };

    let body: Value = resp
        .into_json()
        .map_err(|e| VtQueryError::Network(format!("JSON inválido de VirusTotal: {e}")))?;

    parse_vt_response(&hash, &body, now_unix()).map_err(VtQueryError::Network)
}

/// Deterministic VirusTotal response used in `--dry-run` / non-Windows simulation mode.
pub fn simulated_lookup(sha256: &str, process_name: &str, exe_path: &str) -> VtReport {
    let name_l = process_name.to_lowercase();
    let path_l = exe_path.to_lowercase();
    let now = now_unix();

    if name_l == "svchost.exe" && path_l.contains(r"\appdata\") {
        return VtReport {
            sha256: sha256.to_lowercase(),
            malicious: 42,
            suspicious: 4,
            undetected: 26,
            harmless: 0,
            total_engines: 72,
            threat_label: Some("trojan.injector/msil".into()),
            meaningful_name: Some("svchost.exe".into()),
            signer: None,
            not_found: false,
            checked_at: now,
            from_cache: false,
        };
    }

    if name_l.contains("crack") || path_l.contains(r"\users\public\") {
        return VtReport {
            sha256: sha256.to_lowercase(),
            malicious: 18,
            suspicious: 5,
            undetected: 49,
            harmless: 0,
            total_engines: 72,
            threat_label: Some("hacktool.win32/keygen".into()),
            meaningful_name: Some(process_name.to_string()),
            signer: None,
            not_found: false,
            checked_at: now,
            from_cache: false,
        };
    }

    if name_l.contains("updater_tmp") || path_l.contains(r"\appdata\local\temp\") {
        return VtReport {
            sha256: sha256.to_lowercase(),
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            harmless: 0,
            total_engines: 0,
            threat_label: None,
            meaningful_name: None,
            signer: None,
            not_found: true,
            checked_at: now,
            from_cache: false,
        };
    }

    VtReport {
        sha256: sha256.to_lowercase(),
        malicious: 0,
        suspicious: 0,
        undetected: 68,
        harmless: 4,
        total_engines: 72,
        threat_label: None,
        meaningful_name: Some(process_name.to_string()),
        signer: Some("Verificado".into()),
        not_found: false,
        checked_at: now,
        from_cache: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_malicious_and_clean_vt_payloads() {
        let mal_json = json!({
            "data": {
                "attributes": {
                    "meaningful_name": "evil.exe",
                    "last_analysis_stats": {
                        "malicious": 38,
                        "suspicious": 3,
                        "undetected": 31,
                        "harmless": 0
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.ransom/wannacry"
                    }
                }
            }
        });
        let mal = parse_vt_response("ABCD", &mal_json, 1_000).unwrap();
        assert_eq!(mal.sha256, "abcd");
        assert_eq!(mal.malicious, 38);
        assert_eq!(mal.suspicious, 3);
        assert_eq!(mal.total_engines, 72);
        assert_eq!(mal.threat_label.as_deref(), Some("trojan.ransom/wannacry"));
        assert!(!mal.not_found);

        let clean_json = json!({
            "data": {
                "attributes": {
                    "meaningful_name": "explorer.exe",
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 64,
                        "harmless": 8
                    },
                    "signature_info": {
                        "product": "Microsoft Windows"
                    }
                }
            }
        });
        let clean = parse_vt_response("DEAD", &clean_json, 2_000).unwrap();
        assert_eq!(clean.malicious, 0);
        assert_eq!(clean.total_engines, 72);
        assert_eq!(clean.signer.as_deref(), Some("Microsoft Windows"));
    }

    #[test]
    fn cache_respects_found_and_not_found_ttls() {
        let mut cache = HashMap::new();
        let found = VtReport {
            sha256: "h1".into(),
            malicious: 0,
            suspicious: 0,
            undetected: 70,
            harmless: 2,
            total_engines: 72,
            threat_label: None,
            meaningful_name: None,
            signer: None,
            not_found: false,
            checked_at: 1_000_000,
            from_cache: false,
        };
        let unknown = VtReport {
            sha256: "h2".into(),
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            harmless: 0,
            total_engines: 0,
            threat_label: None,
            meaningful_name: None,
            signer: None,
            not_found: true,
            checked_at: 1_000_000,
            from_cache: false,
        };
        cache.insert("h1".into(), found);
        cache.insert("h2".into(), unknown);

        let hit_found = get_cached(&cache, "H1", 1_000_000 + VT_NOT_FOUND_TTL_SECS + 100).unwrap();
        assert!(hit_found.from_cache);
        assert!(get_cached(&cache, "h2", 1_000_000 + VT_NOT_FOUND_TTL_SECS).is_none());
        assert!(get_cached(&cache, "h1", 1_000_000 + VT_CACHE_TTL_SECS).is_none());
    }

    #[test]
    fn key_resolution_prefers_env_then_file_then_embedded() {
        assert_eq!(
            resolve_key(Some(" env-vt ".into()), Some("file-vt".into()), Some("emb-vt")),
            Some(("env-vt".into(), KeySource::RuntimeEnv))
        );
        assert_eq!(
            resolve_key(Some("  ".into()), Some(" file-vt ".into()), Some("emb-vt")),
            Some(("file-vt".into(), KeySource::LocalFile))
        );
        assert_eq!(
            resolve_key(None, None, Some(" emb-vt ")),
            Some(("emb-vt".into(), KeySource::Embedded))
        );
        assert_eq!(resolve_key(None, Some("".into()), Some("   ")), None);
    }
}

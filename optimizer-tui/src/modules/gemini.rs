//! EMA AI Assistant (Gemini API over pure-Rust TLS + Offline 4+1 Matrix).
//!
//! Designed for maximum simplicity:
//! - Guided single-choice selection (presets + quick follow-ups) or custom text.
//! - Hard cap of 4 iterations per case to keep troubleshooting focused.
//! - EMA-specific system prompt for Windows 7 SP1 / 10 / 11 (32 & 64 bits).
//! - Always answers with 4 practical solutions + 1 creative "out-of-the-box" 5th solution.

use crate::modules::network_printers::detected_arch;
use crate::modules::os_detect::OsInfo;
use crate::utils::audit::AuditReport;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const KEY_FILE: &str = "gemini.key";
const GEMINI_MODEL: &str = "gemini-3.1-flash-lite";
pub const MAX_ITERATIONS: usize = 4;

pub const PRESET_PROBLEMS: [(&str, &str); 5] = [
    (
        "Impresora en red falla (0x0000011b / 0x00000709 / driver Win7)",
        "No puedo conectar una impresora compartida desde un servidor Windows 10/11 hacia un cliente Windows 7 (error 0x0000011b, 0x00000709 o incompatibilidad de driver 32/64 bits).",
    ),
    (
        "PC muy lenta al arrancar o disco al 100%",
        "La PC tarda mucho en arrancar, se siente pesada o el disco está al 100% en Windows.",
    ),
    (
        "Windows 7 sin internet seguro o errores SSL / TLS",
        "Windows 7 SP1 no puede abrir páginas HTTPS modernas o fallan conexiones seguras (TLS 1.2).",
    ),
    (
        "Servicio caído, actualización trabada o pantalla azul",
        "Un servicio crítico de Windows se cae, Windows Update está trabado o aparecieron pantallas azules recientes.",
    ),
    (
        "Escribir otro problema...",
        "",
    ),
];

pub const FOLLOWUP_OPTIONS: [(&str, &str); 4] = [
    (
        "Ya se resolvió (iniciar consulta nueva)",
        "",
    ),
    (
        "Probé las 4 normales y no funcionó — profundizar",
        "Probé las 4 soluciones estándar y el problema sigue igual. Dame un siguiente paso más preciso de diagnóstico y otras 4 alternativas concretas más una 5ta solución rebuscada diferente.",
    ),
    (
        "Quiero aplicar la 5ta solución (rebuscada) paso a paso",
        "Quiero intentar la 5ta solución rebuscada que propusiste. Guíame paso a paso con comandos claros y dime cómo revertirlo si no funciona.",
    ),
    (
        "Escribir qué error apareció ahora...",
        "",
    ),
];

const EMA_SYSTEM_PROMPT: &str = "\
Eres el asistente técnico integrado en EMA, una herramienta TUI en Rust para optimizar, reparar y conectar equipos con Windows 7 SP1, Windows 10 y Windows 11 (32 y 64 bits), incluyendo hardware modesto, redes locales mixtas y entornos offline.

Conoces las funciones que EMA ya trae integradas (si alguna resuelve el caso, recomiéndala por su nombre):
- Optimizador de PC (crea punto de restauración nativo antes de tocar registro/servicios/tareas y habilita TLS 1.2 en Win7).
- Apps de inicio (desactiva/reactiva programas al arranque de forma reversible).
- Explorador de Procesos (VirusTotal) (árbol de procesos, firma digital, SHA-256, consulta a VirusTotal y terminación segura de procesos sospechosos).
- Conectar Impresora de Red (parche 0x0000011b, RPC Named Pipes, Point & Print, carga de .inf, Modo compatible por Puerto Local UNC para Win10 64-bit -> Win7 32-bit, y TCP/IP directo).
- Historial de cambios (registro local de pasos y fallos).

Reglas OBLIGATORIAS de respuesta:
1. Responde en español claro, directo y sin relleno, pensado para que lo entienda alguien con poca experiencia pero útil para un técnico.
2. HONESTIDAD ESTRICTA (PROHIBIDO INVENTAR ERRORES):
   - Basa tu análisis ÚNICAMENTE en los datos reales del reporte o en lo que escribió el usuario. NUNCA inventes fallas, sectores dañados, errores de eventos, sobrecalentamiento ni síntomas que no estén presentes.
   - Si el diagnóstico NO muestra fallas (o si faltó algún dato, como SMART no expuesto en NVMe/USB o 0 errores en 48h): dilo primero de forma directa, explica QUÉ observaste en los valores reales y POR QUÉ no hay fallas o por qué faltó ese dato. No fuerces 4+1 soluciones a problemas inexistentes; solo agrega 1-2 sugerencias preventivas breves si realmente suman.
3. Cuando SÍ exista un problema o falla real detectada (salvo cuando el usuario pida el paso a paso de la 5ta solución), entrega esta estructura exacta:
   - Diagnóstico breve (2-3 líneas): qué notaste en los datos reales y por qué importa.
   - 4 SOLUCIONES PRÁCTICAS (numeradas 1 a 4, de la más simple/segura a la más técnica, con comandos CMD concretos cuando aplique).
   - 5. SOLUCIÓN REBUSCADA (INGENIERÍA CREATIVA): una alternativa no obvia para cuando todo lo estándar falla —por ejemplo, backportear un driver editando su .inf o usando un driver universal PCL6/PostScript compatible de otra versión, hacer bypass con Puerto Local UNC, o usar herramientas nativas alternativas— indicando brevemente la precaución principal.
4. Sé conciso (máximo ~22 líneas en total) porque se lee dentro de una terminal TUI.
5. Nunca pidas datos personales ni sugieras desactivar el antivirus de forma permanente.";

#[derive(Debug, Clone)]
pub struct AiTurn {
    pub role: &'static str, // "user" or "model"
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct AiAnswer {
    pub source: String,
    pub body: String,
}

/// Path to `gemini.key` stored next to the executable (or cwd during development).
pub fn key_file_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if !dir.to_string_lossy().contains("target") {
                return dir.join(KEY_FILE);
            }
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(KEY_FILE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    RuntimeEnv,
    LocalFile,
    Embedded,
}

/// Optional compile-time API key injected by `build.rs` via `GEMINI_API_KEY` / `.env`.
pub fn embedded_api_key() -> Option<&'static str> {
    option_env!("EMA_EMBEDDED_GEMINI_KEY")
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

/// Loads API key and its source. Priority: runtime `GEMINI_API_KEY` -> `gemini.key` -> embedded key.
pub fn load_api_key_with_source() -> Option<(String, KeySource)> {
    let env_val = std::env::var("GEMINI_API_KEY").ok();
    let file_val = fs::read_to_string(key_file_path()).ok();
    resolve_key(env_val, file_val, embedded_api_key())
}

/// Loads API key from runtime `GEMINI_API_KEY`, local `gemini.key`, or compile-time embedded key.
pub fn load_api_key() -> Option<String> {
    load_api_key_with_source().map(|(k, _)| k)
}

/// Saves the API key locally into `gemini.key`.
pub fn save_api_key(key: &str) -> Result<PathBuf, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("La API Key no puede estar vacía.".into());
    }
    let path = key_file_path();
    fs::write(&path, trimmed).map_err(|e| format!("No se pudo guardar gemini.key: {e}"))?;
    Ok(path)
}

/// Strips Windows user profile names from paths before sending context to an external API.
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.to_lowercase().find(r"\users\") {
        out.push_str(&rest[..idx + 7]);
        let after = &rest[idx + 7..];
        if let Some(end) = after.find(['\\', '/', ' ', '"', '\'']) {
            out.push_str("<USUARIO>");
            rest = &after[end..];
        } else {
            out.push_str("<USUARIO>");
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

/// Builds a concise, sanitized system + recent-history context block for EMA.
pub fn build_context(os: &OsInfo, history: &[AuditReport]) -> String {
    let mut ctx = format!(
        "Equipo: {} ({}) | Arquitectura: {}\n",
        os.version.label(),
        os.raw_caption,
        detected_arch()
    );

    if let Some(last) = history.first() {
        ctx.push_str(&format!(
            "Última acción en EMA: {} ({} OK, {} fallos)\n",
            last.profile_used,
            last.ok_count(),
            last.fail_count()
        ));
        for step in last.steps.iter().filter(|s| s.status != "ok").take(3) {
            let detail = step.details.first().cloned().unwrap_or_default();
            ctx.push_str(&format!("- Fallo en '{}': {}\n", step.title, detail));
        }
    }

    sanitize_text(&ctx)
}

/// Queries Gemini using the full turn history (up to 4 iterations) and EMA system prompt,
/// falling back cleanly to the offline 4+1 matrix if no key or no internet is available.
pub fn ask_assistant(
    turns: &[AiTurn],
    os: &OsInfo,
    history: &[AuditReport],
) -> AiAnswer {
    let last_q = turns
        .iter()
        .rev()
        .find(|t| t.role == "user")
        .map(|t| t.text.as_str())
        .unwrap_or("");
    let context = build_context(os, history);

    let Some(api_key) = load_api_key() else {
        return AiAnswer {
            source: "EMA Base Offline (sin API Key — presiona F2 para activar Gemini)".into(),
            body: offline_diagnosis(last_q),
        };
    };

    match call_gemini_api(&api_key, turns, &context) {
        Ok(text) => AiAnswer {
            source: format!("EMA + Gemini ({GEMINI_MODEL})"),
            body: text,
        },
        Err(err) => AiAnswer {
            source: format!("EMA Base Offline (sin conexión a Gemini: {err})"),
            body: offline_diagnosis(last_q),
        },
    }
}

fn call_gemini_api(api_key: &str, turns: &[AiTurn], context: &str) -> Result<String, String> {
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={api_key}"
    );

    let system_text = format!("{EMA_SYSTEM_PROMPT}\n\nContexto actual del equipo:\n{context}");

    let contents: Vec<Value> = turns
        .iter()
        .map(|t| {
            json!({
                "role": t.role,
                "parts": [{ "text": sanitize_text(&t.text) }]
            })
        })
        .collect();

    let payload = json!({
        "systemInstruction": {
            "parts": [{ "text": system_text }]
        },
        "contents": contents,
        "generationConfig": {
            "temperature": 0.3,
            "maxOutputTokens": 900
        }
    });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout_read(Duration::from_secs(20))
        .build();

    let resp = agent
        .post(&url)
        .set("Content-Type", "application/json")
        .send_json(payload)
        .map_err(|e| format!("{e}"))?;

    let body: Value = resp
        .into_json()
        .map_err(|e| format!("Respuesta JSON inválida: {e}"))?;

    let text = body["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Gemini no devolvió texto.".to_string())?;

    Ok(text)
}

/// Built-in offline 4+1 troubleshooting matrix (4 practical solutions + 1 creative 5th).
pub fn offline_diagnosis(question: &str) -> String {
    let q = question.to_lowercase();

    if q.contains("11b") || q.contains("709") || q.contains("impresora") || q.contains("spooler") {
        return "\
1. En el servidor Win10/11 usa EMA > 'Conectar Impresora de Red' > 'Preparar PC Servidor' (parche 0x0000011b + Named Pipes).
2. Reinicia la cola y limpia trabajos trabados:
   net stop spooler && del /Q /F %systemroot%\\System32\\spool\\PRINTERS\\*.* && net start spooler
3. En el cliente Win7 verifica acceso a la red con: net use \\\\IP_SERVIDOR\\IPC$ /user:Usuario
4. Instala primero el driver .inf de la arquitectura del cliente (32 o 64 bits) antes de conectar.

5. [REBUSCADA] Bypass total de Point & Print + backport de driver:
   Si el fabricante no tiene driver para Win7 o falla entre 64 y 32 bits, usa en EMA el 'Modo compatible (Puerto Local)' apuntando a \\\\IP\\Impresora con un Driver Universal PCL6/PostScript (HP/Epson/Brother) o adapta la sección [Manufacturer] del .inf para NTx86. Precaución: hazlo solo con drivers firmados o habilitando instalación de driver local.".into();
    }

    if q.contains("lenta") || q.contains("lento") || q.contains("inicio") || q.contains("disco") || q.contains("100%") {
        return "\
1. Entra en EMA > 'Apps de inicio' y desactiva programas pesados (OneDrive, Teams, Edge, Spotify).
2. Ejecuta EMA > 'Optimizar esta PC' (perfil Recomendado) para cortar telemetría, tareas y temporales.
3. Revisa salud del disco y archivos de sistema:
   wmic diskdrive get model,status && sfc /scannow
4. En PCs con disco mecánico (HDD) saturado al 100%, prueba poner SysMain en manual:
   sc config SysMain start= demand && sc stop SysMain

5. [REBUSCADA] Aislar proceso culpable sin herramientas externas:
   Arranca en inicio limpio (msconfig > ocultar servicios de Microsoft > deshabilitar el resto) y mide I/O con 'typeperf \"\\LogicalDisk(_Total)\\% Disk Time\" -sc 5'. Si el HDD ya tiene sectores reasignados, clona a un SSD económico: rinde 5x más que cualquier tweak de software.".into();
    }

    if q.contains("tls") || q.contains("ssl") || q.contains("https") || q.contains("win7") || q.contains("internet") {
        return "\
1. Ejecuta EMA > 'Optimizar esta PC' en Win7: activa automáticamente TLS 1.2 en Schannel, WinHTTP y .NET.
2. Verifica que esté instalada la actualización KB3140245 (necesaria para TLS 1.2 en WinHTTP):
   wmic qfe list brief | findstr 3140245
3. Limpia caché DNS y reinicia pila de red:
   ipconfig /flushdns && netsh winsock reset
4. Comprueba que la fecha y hora del sistema sean correctas (si están mal fallan todos los certificados HTTPS).

5. [REBUSCADA] Navegador o proxy con TLS moderno independiente del sistema:
   Si una app vieja en Win7 igual no habla TLS 1.2/1.3 aunque el registro esté parchado, usa un navegador con su propio stack TLS (Firefox ESR / Supermium) o levanta un túnel local (stunnel) en la LAN para traducir HTTP/TLS viejo a TLS 1.3. Precaución: mantener ese túnel solo dentro de la red local.".into();
    }

    "\
1. Repara archivos dañados de Windows: sfc /scannow
2. En Win10/11 repara la imagen del sistema: dism /online /cleanup-image /restorehealth
3. Revisa los últimos 5 errores críticos del Visor de Eventos:
   wevtutil qe System /c:5 /rd:true /f:text /q:\"*[System[(Level=1 or Level=2)]]\"
4. Si el problema empezó tras un cambio reciente, vuelve al punto de restauración creado por EMA.

5. [REBUSCADA] Diagnóstico por eliminación de drivers y servicios:
   Ejecuta 'driverquery /v' para detectar controladores viejos/sin firma cargados en kernel, o prueba arrancar con 'bcdedit /set {current} safeboot network' para aislar si el fallo es de software/driver o de hardware. (Recuerda luego revertir con 'bcdedit /deletevalue {current} safeboot'.)".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_windows_usernames_from_paths() {
        let raw = r"Error en C:\Users\JuanPerez\AppData\Local\Temp y C:\Users\Admin\Desktop";
        let clean = sanitize_text(raw);
        assert!(!clean.contains("JuanPerez"));
        assert!(!clean.contains("Admin"));
        assert!(clean.contains(r"C:\Users\<USUARIO>\AppData"));
    }

    #[test]
    fn offline_matrix_returns_four_plus_one_format() {
        let printer = offline_diagnosis("Error 0x0000011b impresora");
        assert!(printer.contains("1."));
        assert!(printer.contains("4."));
        assert!(printer.contains("5. [REBUSCADA]"));

        let slow = offline_diagnosis("PC muy lenta al inicio");
        assert!(slow.contains("5. [REBUSCADA]"));
    }

    #[test]
    fn key_resolution_prefers_env_then_file_then_embedded() {
        assert_eq!(
            resolve_key(Some(" env-key ".into()), Some("file-key".into()), Some("emb-key")),
            Some(("env-key".into(), KeySource::RuntimeEnv))
        );
        assert_eq!(
            resolve_key(Some("  ".into()), Some(" file-key ".into()), Some("emb-key")),
            Some(("file-key".into(), KeySource::LocalFile))
        );
        assert_eq!(
            resolve_key(None, None, Some(" emb-key ")),
            Some(("emb-key".into(), KeySource::Embedded))
        );
        assert_eq!(resolve_key(None, Some("".into()), Some("   ")), None);
    }
}

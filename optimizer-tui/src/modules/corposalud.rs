//! CORPOSALUD Workstation Audit & Automation Module (ADM / RRHH / SALUD).
//!
//! Audits and automates all Windows-native configuration steps required by
//! Oracle 10g Client + Centura 1.5 / 2.1 workstations without bundling any
//! proprietary installers or institutional credentials.

use crate::utils::registry::{apply_registry, is_wow64, needs_reg64_flag, system_tool, RegValueType, RegistryEntry};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const EXPECTED_NLS_LANG: &str = "LATIN AMERICAN SPANISH_AMERICA.WE8ISO8859P1";
pub const DEFAULT_SERVER_IP: &str = "10.34.0.1";
const DEFAULT_ORACLE_HOME: &str = r"C:\Oracle\product\10.1.0\Client_1";
const CENTURA_15_DIR: &str = r"C:\Centura";
const CENTURA_21_DIR_X64: &str = r"C:\Program Files (x86)\Centura";
const CENTURA_21_DIR_X86: &str = r"C:\Program Files\Centura";

const ENV_REG_PATH: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const ORACLE_WOW64_REG_PATH: &str = r"HKLM\SOFTWARE\WOW6432Node\ORACLE\KEY_OraClient10g_home1";
const ORACLE_NATIVE_REG_PATH: &str = r"HKLM\SOFTWARE\ORACLE\KEY_OraClient10g_home1";
const REGIONAL_REG_PATH: &str = r"HKCU\Control Panel\International";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Missing,
    Conflict,
    Warning,
}

impl CheckStatus {
    pub fn badge(&self) -> &'static str {
        match self {
            CheckStatus::Ok => "[ OK ]",
            CheckStatus::Missing => "[FALTA]",
            CheckStatus::Conflict => "[CONF.]",
            CheckStatus::Warning => "[AVISO]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CorpoCheck {
    pub title: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub recommendation: String,
    pub auto_fixable: bool,
    pub needs_package: bool,
}

#[derive(Debug, Clone)]
pub struct CorpoActionResult {
    pub title: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CorpoReport {
    pub oracle_home: Option<String>,
    pub centura_dirs: Vec<String>,
    pub checks: Vec<CorpoCheck>,
}

impl CorpoReport {
    pub fn ok_count(&self) -> usize {
        self.checks.iter().filter(|c| c.status == CheckStatus::Ok).count()
    }

    pub fn issue_count(&self) -> usize {
        self.checks.len().saturating_sub(self.ok_count())
    }

    /// Produces a compact grounded summary for EMA's Gemini Assistant.
    pub fn to_ai_prompt(&self) -> String {
        let mut out = format!(
            "Auditoría CORPOSALUD (ADM/RRHH/SALUD) — {} OK, {} pendientes/alertas:\n- Oracle Home: {}\n- Carpetas Centura: {}\n",
            self.ok_count(),
            self.issue_count(),
            self.oracle_home.as_deref().unwrap_or("No detectado"),
            if self.centura_dirs.is_empty() {
                "Ninguna".to_string()
            } else {
                self.centura_dirs.join(", ")
            }
        );
        for c in &self.checks {
            out.push_str(&format!("- {} {}: {}\n", c.status.badge(), c.title, c.detail));
        }
        if self.issue_count() == 0 {
            out.push_str(
                "Todos los puntos del checklist CORPOSALUD dieron OK. Explica qué se verificó y NO inventes fallas.",
            );
        } else {
            out.push_str(
                "Analiza SOLO los puntos marcados como [FALTA], [CONF.] o [AVISO] (sin inventar otros errores). Explica qué notaste y da el orden exacto para resolverlos.",
            );
        }
        out
    }
}

/// Runs the full read-only CORPOSALUD workstation audit.
pub fn inspect_corposalud(dry_run: bool) -> CorpoReport {
    if dry_run || !cfg!(target_os = "windows") {
        return simulated_report();
    }

    let oracle_home = detect_oracle_home();
    let centura_dirs = detect_centura_dirs();

    let mut checks = Vec::with_capacity(11);
    checks.push(check_netfx3());
    checks.push(check_oracle_client(oracle_home.as_deref()));
    checks.push(check_tnsnames(oracle_home.as_deref()));
    checks.push(check_nls_lang(oracle_home.is_some()));
    checks.push(check_centura_15());
    checks.push(check_centura_21());
    checks.push(check_oci32_conflict(&centura_dirs));
    checks.push(check_smb1());
    checks.push(check_regional());
    checks.push(check_companion_apps());
    checks.push(check_server_connectivity(DEFAULT_SERVER_IP));

    CorpoReport {
        oracle_home,
        centura_dirs,
        checks,
    }
}

/// Applies all safe Windows-native CORPOSALUD fixes (no ISO or package folder required).
pub fn apply_auto_fixes(dry_run: bool) -> Vec<CorpoActionResult> {
    let mut results = Vec::new();

    // 1. Enable .NET Framework 3.5
    results.push(run_dism_feature(
        "Activar .NET Framework 3.5",
        &["/online", "/enable-feature", "/featurename:NetFx3", "/all", "/norestart"],
        dry_run,
    ));

    // 2. System NLS_LANG environment variable
    let env_entry = RegistryEntry {
        path: ENV_REG_PATH,
        name: "NLS_LANG",
        value: EXPECTED_NLS_LANG,
        value_type: RegValueType::String,
    };
    results.push(match apply_registry(&env_entry, dry_run) {
        Ok(msg) => CorpoActionResult {
            title: "Variable de sistema NLS_LANG".into(),
            ok: true,
            detail: msg,
        },
        Err(e) => CorpoActionResult {
            title: "Variable de sistema NLS_LANG".into(),
            ok: false,
            detail: e,
        },
    });

    // 3. Oracle WOW6432Node NLS_LANG (when Oracle key exists or in dry-run)
    let oracle_reg_path = if dry_run || reg_key_exists(ORACLE_WOW64_REG_PATH) {
        Some(ORACLE_WOW64_REG_PATH)
    } else if reg_key_exists(ORACLE_NATIVE_REG_PATH) {
        Some(ORACLE_NATIVE_REG_PATH)
    } else {
        None
    };

    if let Some(reg_path) = oracle_reg_path {
        let entry = RegistryEntry {
            path: reg_path,
            name: "NLS_LANG",
            value: EXPECTED_NLS_LANG,
            value_type: RegValueType::String,
        };
        results.push(match apply_registry(&entry, dry_run) {
            Ok(msg) => CorpoActionResult {
                title: "Registro Oracle NLS_LANG (WOW6432Node)".into(),
                ok: true,
                detail: msg,
            },
            Err(e) => CorpoActionResult {
                title: "Registro Oracle NLS_LANG (WOW6432Node)".into(),
                ok: false,
                detail: e,
            },
        });
    } else {
        results.push(CorpoActionResult {
            title: "Registro Oracle NLS_LANG (WOW6432Node)".into(),
            ok: true,
            detail: "Clave Oracle aún no existe (se omitió; re-ejecuta tras instalar Oracle 10g).".into(),
        });
    }

    // 4. Neutralize ociw32.dll -> ociw32.dll.bak in detected Centura folders
    results.push(neutralize_oci32(dry_run));

    // 5. SMB 1.0/CIFS Client + Server enabled & auto-removal disabled
    results.push(run_dism_feature(
        "Activar SMB 1.0/CIFS (Cliente y Servidor)",
        &[
            "/online",
            "/enable-feature",
            "/featurename:SMB1Protocol-Client",
            "/featurename:SMB1Protocol-Server",
            "/all",
            "/norestart",
        ],
        dry_run,
    ));
    results.push(run_dism_feature(
        "Desactivar eliminación automática SMB 1.0",
        &[
            "/online",
            "/disable-feature",
            "/featurename:SMB1Protocol-Deprecation",
            "/norestart",
        ],
        dry_run,
    ));

    // 6. Regional format (Venezuela / LatAm: dd/MM/yyyy, decimal ",", miles ".")
    let regional_entries = [
        ("sDecimal", ","),
        ("sThousand", "."),
        ("sShortDate", "dd/MM/yyyy"),
    ];
    let mut reg_ok = true;
    let mut reg_msgs = Vec::new();
    for (name, val) in regional_entries {
        let entry = RegistryEntry {
            path: REGIONAL_REG_PATH,
            name,
            value: val,
            value_type: RegValueType::String,
        };
        match apply_registry(&entry, dry_run) {
            Ok(m) => reg_msgs.push(m),
            Err(e) => {
                reg_ok = false;
                reg_msgs.push(e);
            }
        }
    }
    results.push(CorpoActionResult {
        title: "Formato regional (dd/MM/yyyy, coma decimal)".into(),
        ok: reg_ok,
        detail: if reg_ok {
            if dry_run || !cfg!(target_os = "windows") {
                "[SIMULADO] sDecimal=',', sThousand='.', sShortDate='dd/MM/yyyy'".into()
            } else {
                "Configurado sDecimal=',', sThousand='.', sShortDate='dd/MM/yyyy'.".into()
            }
        } else {
            reg_msgs.join(" | ")
        },
    });

    results
}

/// Deploys `tnsnames.ora`, `SQL.INI`, and `ADMON` fonts from a local CORPOSALUD package folder or USB.
pub fn deploy_package_files(pkg_dir: &str, dry_run: bool) -> Vec<CorpoActionResult> {
    let trimmed = pkg_dir.trim().trim_matches('"');
    if trimmed.is_empty() {
        return vec![CorpoActionResult {
            title: "Ruta del paquete CORPOSALUD".into(),
            ok: false,
            detail: "Debes indicar la carpeta donde están SQL Y TNSNAME y ADMON.".into(),
        }];
    }

    if dry_run || !cfg!(target_os = "windows") {
        return vec![
            CorpoActionResult {
                title: "Desplegar tnsnames.ora".into(),
                ok: true,
                detail: format!("[SIMULADO] Copiar tnsnames.ora desde {trimmed} -> {DEFAULT_ORACLE_HOME}\\NETWORK\\ADMIN"),
            },
            CorpoActionResult {
                title: "Desplegar SQL.INI".into(),
                ok: true,
                detail: format!("[SIMULADO] Copiar SQL.INI desde {trimmed} -> C:\\Centura y C:\\Program Files (x86)\\Centura"),
            },
            CorpoActionResult {
                title: "Instalar fuentes ADMON".into(),
                ok: true,
                detail: format!("[SIMULADO] Registrar fuentes .ttf/.otf desde {trimmed}\\ADMON en C:\\Windows\\Fonts"),
            },
        ];
    }

    let root = PathBuf::from(trimmed);
    if !root.exists() {
        return vec![CorpoActionResult {
            title: "Ruta del paquete CORPOSALUD".into(),
            ok: false,
            detail: format!("No existe la carpeta '{trimmed}'."),
        }];
    }

    let mut results = Vec::new();
    let sql_dir = find_subdir_ci(&root, &["SQL Y TNSNAME", "SQL_Y_TNSNAME", "SQL"]).unwrap_or_else(|| root.clone());

    // 1. Deploy tnsnames.ora
    let tns_src = find_file_ci(&sql_dir, &["tnsnames.ora", "tsname.ora", "tnsnames"])
        .or_else(|| find_file_ci(&root, &["tnsnames.ora", "tsname.ora"]));
    match (detect_oracle_home(), tns_src) {
        (Some(ora_home), Some(src)) => {
            let dest_dir = PathBuf::from(&ora_home).join("NETWORK").join("ADMIN");
            let dest = dest_dir.join("tnsnames.ora");
            results.push(backup_and_copy("Desplegar tnsnames.ora", &src, &dest));
        }
        (None, _) => results.push(CorpoActionResult {
            title: "Desplegar tnsnames.ora".into(),
            ok: false,
            detail: "Oracle 10g no detectado. Instala Oracle primero.".into(),
        }),
        (_, None) => results.push(CorpoActionResult {
            title: "Desplegar tnsnames.ora".into(),
            ok: false,
            detail: format!("No se encontró tnsnames.ora ni TSNAME.ORA en {}", sql_dir.display()),
        }),
    }

    // 2. Deploy SQL.INI to all detected Centura folders
    let sql_src = find_file_ci(&sql_dir, &["sql.ini"]).or_else(|| find_file_ci(&root, &["sql.ini"]));
    let centura_dirs = detect_centura_dirs();
    if centura_dirs.is_empty() {
        results.push(CorpoActionResult {
            title: "Desplegar SQL.INI".into(),
            ok: false,
            detail: "No se detectó Centura 1.5 ni 2.1 instalado.".into(),
        });
    } else if let Some(src) = sql_src {
        for dir in &centura_dirs {
            let dest = PathBuf::from(dir).join("SQL.INI");
            results.push(backup_and_copy(
                &format!("Desplegar SQL.INI ({dir})"),
                &src,
                &dest,
            ));
        }
    } else {
        results.push(CorpoActionResult {
            title: "Desplegar SQL.INI".into(),
            ok: false,
            detail: format!("No se encontró SQL.INI en {}", sql_dir.display()),
        });
    }

    // 3. Install fonts from ADMON
    let fonts_src = find_subdir_ci(&root, &["ADMON", "FUENTES", "FONTS"]);
    if let Some(fdir) = fonts_src {
        results.push(install_fonts_from_dir(&fdir));
    } else {
        results.push(CorpoActionResult {
            title: "Instalar fuentes ADMON".into(),
            ok: true,
            detail: "Carpeta ADMON no encontrada en esa ruta (omitido).".into(),
        });
    }

    results
}

fn backup_and_copy(title: &str, src: &Path, dest: &Path) -> CorpoActionResult {
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if dest.exists() {
        let bak = dest.with_extension("bak");
        let _ = fs::copy(dest, &bak);
    }
    match fs::copy(src, dest) {
        Ok(_) => CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("Copiado a {} (respaldo .bak si existía).", dest.display()),
        },
        Err(e) => CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: format!("Error copiando a {}: {e}", dest.display()),
        },
    }
}

fn install_fonts_from_dir(dir: &Path) -> CorpoActionResult {
    let win_fonts = PathBuf::from(
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
    )
    .join("Fonts");

    let mut installed = 0usize;
    let mut failed = 0usize;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "ttf" && ext != "otf" {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let dest = win_fonts.join(file_name);
            if fs::copy(&path, &dest).is_ok() {
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(file_name);
                let reg_name = if ext == "otf" {
                    format!("{stem} (OpenType)")
                } else {
                    format!("{stem} (TrueType)")
                };
                let mut cmd = Command::new(system_tool("reg.exe"));
                cmd.args([
                    "add",
                    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts",
                    "/v",
                    &reg_name,
                    "/t",
                    "REG_SZ",
                    "/d",
                    file_name,
                    "/f",
                ]);
                if is_wow64() {
                    cmd.arg("/reg:64");
                }
                if cmd.output().map(|o| o.status.success()).unwrap_or(false) {
                    installed += 1;
                } else {
                    failed += 1;
                }
            } else {
                failed += 1;
            }
        }
    }

    if installed == 0 && failed == 0 {
        CorpoActionResult {
            title: "Instalar fuentes ADMON".into(),
            ok: true,
            detail: format!("No se encontraron archivos .ttf/.otf en {}.", dir.display()),
        }
    } else {
        CorpoActionResult {
            title: "Instalar fuentes ADMON".into(),
            ok: failed == 0,
            detail: format!("{installed} fuente(s) instaladas, {failed} con error (reinicia sesión si no aparecen)."),
        }
    }
}

fn neutralize_oci32(dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: "Neutralizar ociw32.dll (OCI32)".into(),
            ok: true,
            detail: "[SIMULADO] Renombraría ociw32.dll -> ociw32.dll.bak en carpetas de Centura.".into(),
        };
    }

    let dirs = detect_centura_dirs();
    let mut renamed = Vec::new();
    let mut errors = Vec::new();

    for dir in &dirs {
        let p = PathBuf::from(dir);
        if let Some(oci) = find_file_ci(&p, &["ociw32.dll", "oci32.dll"]) {
            let bak = oci.with_extension("dll.bak");
            match fs::rename(&oci, &bak) {
                Ok(()) => renamed.push(oci.display().to_string()),
                Err(e) => errors.push(format!("{}: {e}", oci.display())),
            }
        }
    }

    if !errors.is_empty() {
        CorpoActionResult {
            title: "Neutralizar ociw32.dll (OCI32)".into(),
            ok: false,
            detail: errors.join(" | "),
        }
    } else if renamed.is_empty() {
        CorpoActionResult {
            title: "Neutralizar ociw32.dll (OCI32)".into(),
            ok: true,
            detail: "Sin conflicto: no se encontró ociw32.dll en las carpetas de Centura.".into(),
        }
    } else {
        CorpoActionResult {
            title: "Neutralizar ociw32.dll (OCI32)".into(),
            ok: true,
            detail: format!("Renombrado a .bak: {}", renamed.join(", ")),
        }
    }
}

fn run_dism_feature(title: &str, args: &[&str], dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("[SIMULADO] dism {}", args.join(" ")),
        };
    }
    match Command::new(system_tool("dism.exe")).args(args).output() {
        Ok(out) if out.status.success() => CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: "Aplicado correctamente (puede requerir reinicio).".into(),
        },
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            // 3010 = ERROR_SUCCESS_REBOOT_REQUIRED
            if code == 3010 {
                CorpoActionResult {
                    title: title.into(),
                    ok: true,
                    detail: "Aplicado correctamente (requiere reiniciar Windows).".into(),
                }
            } else {
                let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let short = msg.lines().last().unwrap_or("Error en DISM").to_string();
                CorpoActionResult {
                    title: title.into(),
                    ok: false,
                    detail: format!("DISM código {code}: {short}"),
                }
            }
        }
        Err(e) => CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: format!("No se pudo ejecutar dism.exe: {e}"),
        },
    }
}

// ---------------------------------------------------------------------------
// Individual read-only checks
// ---------------------------------------------------------------------------

fn reg_query_value(path: &str, value_name: &str) -> Option<String> {
    let mut cmd = Command::new(system_tool("reg.exe"));
    cmd.args(["query", path, "/v", value_name]);
    if needs_reg64_flag(path, is_wow64()) {
        cmd.arg("/reg:64");
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_reg_query_value(&stdout, value_name)
}

fn reg_key_exists(path: &str) -> bool {
    let mut cmd = Command::new(system_tool("reg.exe"));
    cmd.args(["query", path]);
    if needs_reg64_flag(path, is_wow64()) {
        cmd.arg("/reg:64");
    }
    cmd.output().map(|o| o.status.success()).unwrap_or(false)
}

/// Extracts the value portion from `reg query` output for a given value name.
pub fn parse_reg_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let needle = value_name.to_ascii_lowercase();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.to_ascii_lowercase().starts_with(&needle) {
            // Format: <Name>    REG_<TYPE>    <Data>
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

fn detect_oracle_home() -> Option<String> {
    for reg_path in [ORACLE_WOW64_REG_PATH, ORACLE_NATIVE_REG_PATH] {
        if let Some(val) = reg_query_value(reg_path, "ORACLE_HOME") {
            if !val.is_empty() && Path::new(&val).exists() {
                return Some(val);
            }
        }
    }
    if Path::new(DEFAULT_ORACLE_HOME).exists() {
        return Some(DEFAULT_ORACLE_HOME.to_string());
    }
    None
}

fn detect_centura_dirs() -> Vec<String> {
    let mut dirs = Vec::new();
    for candidate in [CENTURA_15_DIR, CENTURA_21_DIR_X64, CENTURA_21_DIR_X86] {
        if Path::new(candidate).exists() {
            dirs.push(candidate.to_string());
        }
    }
    dirs
}

fn check_netfx3() -> CorpoCheck {
    let installed = reg_query_value(
        r"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5",
        "Install",
    )
    .map(|v| v == "0x1" || v == "1")
    .unwrap_or(false);

    if installed {
        CorpoCheck {
            title: ".NET Framework 3.5 (2.0 / 3.0)",
            status: CheckStatus::Ok,
            detail: "Instalado y activo en Windows.".into(),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: ".NET Framework 3.5 (2.0 / 3.0)",
            status: CheckStatus::Missing,
            detail: "No está habilitado (requerido antes de Oracle 10g).".into(),
            recommendation: "Presiona A (Auto-configurar) para activarlo con DISM.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    }
}

fn check_oracle_client(oracle_home: Option<&str>) -> CorpoCheck {
    if let Some(home) = oracle_home {
        CorpoCheck {
            title: "Oracle 10g Client (Administrador)",
            status: CheckStatus::Ok,
            detail: format!("Detectado en {home}"),
            recommendation: "Verifica que la instalación sea tipo 'Administrador'.".into(),
            auto_fixable: false,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: "Oracle 10g Client (Administrador)",
            status: CheckStatus::Missing,
            detail: format!("No encontrado en {DEFAULT_ORACLE_HOME} ni en registro."),
            recommendation: "Instalar manualmente desde la ISO de Oracle 10g (tipo Administrador).".into(),
            auto_fixable: false,
            needs_package: false,
        }
    }
}

fn check_tnsnames(oracle_home: Option<&str>) -> CorpoCheck {
    let Some(home) = oracle_home else {
        return CorpoCheck {
            title: "Archivo tnsnames.ora",
            status: CheckStatus::Missing,
            detail: "Oracle 10g aún no está instalado.".into(),
            recommendation: "Instala Oracle 10g y luego presiona P para desplegar tnsnames.ora.".into(),
            auto_fixable: false,
            needs_package: true,
        };
    };

    let admin_dir = PathBuf::from(home).join("NETWORK").join("ADMIN");
    let tns = find_file_ci(&admin_dir, &["tnsnames.ora"]);
    if let Some(path) = tns {
        let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len > 20 {
            return CorpoCheck {
                title: "Archivo tnsnames.ora",
                status: CheckStatus::Ok,
                detail: format!("Presente en {} ({len} bytes).", path.display()),
                recommendation: "Puedes sobrescribirlo desde el paquete con la tecla P si cambió el servidor.".into(),
                auto_fixable: false,
                needs_package: true,
            };
        }
    }

    CorpoCheck {
        title: "Archivo tnsnames.ora",
        status: CheckStatus::Missing,
        detail: format!("No encontrado o vacío en {}", admin_dir.display()),
        recommendation: "Presiona P y apunta a la carpeta del paquete CORPOSALUD (SQL Y TNSNAME).".into(),
        auto_fixable: false,
        needs_package: true,
    }
}

fn check_nls_lang(oracle_installed: bool) -> CorpoCheck {
    let env_val = reg_query_value(ENV_REG_PATH, "NLS_LANG");
    let ora_val = reg_query_value(ORACLE_WOW64_REG_PATH, "NLS_LANG")
        .or_else(|| reg_query_value(ORACLE_NATIVE_REG_PATH, "NLS_LANG"));

    let env_ok = env_val.as_deref() == Some(EXPECTED_NLS_LANG);
    let ora_ok = !oracle_installed || ora_val.as_deref() == Some(EXPECTED_NLS_LANG);

    if env_ok && ora_ok {
        CorpoCheck {
            title: "NLS_LANG (Sistema + WOW6432Node)",
            status: CheckStatus::Ok,
            detail: format!("Correcto: {EXPECTED_NLS_LANG}"),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    } else {
        let status = if env_val.is_some() || ora_val.is_some() {
            CheckStatus::Conflict
        } else {
            CheckStatus::Missing
        };
        CorpoCheck {
            title: "NLS_LANG (Sistema + WOW6432Node)",
            status,
            detail: format!(
                "Sistema: {} | Oracle WOW6432Node: {}",
                env_val.as_deref().unwrap_or("NO DEFINIDA"),
                ora_val.as_deref().unwrap_or("NO DEFINIDA")
            ),
            recommendation: "Presiona A para corregir automáticamente en Sistema y WOW6432Node.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    }
}

fn check_centura_15() -> CorpoCheck {
    let dir = Path::new(CENTURA_15_DIR);
    if !dir.exists() {
        return CorpoCheck {
            title: "Centura 1.5 (Salud)",
            status: CheckStatus::Missing,
            detail: "No encontrado en C:\\Centura.".into(),
            recommendation: "Instalar desde Corposalud.iso (Custom + PTF4) si esta PC usa módulos de Salud.".into(),
            auto_fixable: false,
            needs_package: true,
        };
    }
    if find_file_ci(dir, &["sql.ini"]).is_some() {
        CorpoCheck {
            title: "Centura 1.5 (Salud)",
            status: CheckStatus::Ok,
            detail: "Detectado en C:\\Centura con SQL.INI presente.".into(),
            recommendation: "Usa P si necesitas reemplazar SQL.INI con el del paquete.".into(),
            auto_fixable: false,
            needs_package: true,
        }
    } else {
        CorpoCheck {
            title: "Centura 1.5 (Salud)",
            status: CheckStatus::Warning,
            detail: "Carpeta C:\\Centura detectada, pero falta SQL.INI.".into(),
            recommendation: "Presiona P para copiar SQL.INI desde la carpeta SQL Y TNSNAME.".into(),
            auto_fixable: false,
            needs_package: true,
        }
    }
}

fn check_centura_21() -> CorpoCheck {
    let dir = [CENTURA_21_DIR_X64, CENTURA_21_DIR_X86]
        .into_iter()
        .find(|p| Path::new(p).exists());

    let Some(path_str) = dir else {
        return CorpoCheck {
            title: "Centura 2.1 (ADM / RRHH)",
            status: CheckStatus::Missing,
            detail: "No encontrado en Program Files (x86)\\Centura.".into(),
            recommendation: "Instalar desde Corposalud.iso + PTF4 + Deploy si esta PC usa ADM/RRHH.".into(),
            auto_fixable: false,
            needs_package: true,
        };
    };

    if find_file_ci(Path::new(path_str), &["sql.ini"]).is_some() {
        CorpoCheck {
            title: "Centura 2.1 (ADM / RRHH)",
            status: CheckStatus::Ok,
            detail: format!("Detectado en {path_str} con SQL.INI presente."),
            recommendation: "Recuerda que en 2.1 son obligatorios PTF4 y Deploy.".into(),
            auto_fixable: false,
            needs_package: true,
        }
    } else {
        CorpoCheck {
            title: "Centura 2.1 (ADM / RRHH)",
            status: CheckStatus::Warning,
            detail: format!("Carpeta {path_str} detectada, pero falta SQL.INI."),
            recommendation: "Presiona P para copiar SQL.INI desde la carpeta SQL Y TNSNAME.".into(),
            auto_fixable: false,
            needs_package: true,
        }
    }
}

fn check_oci32_conflict(centura_dirs: &[String]) -> CorpoCheck {
    if centura_dirs.is_empty() {
        return CorpoCheck {
            title: "Conflicto ociw32.dll (OCI32)",
            status: CheckStatus::Ok,
            detail: "Sin carpetas de Centura aún (volver a revisar tras instalar Centura).".into(),
            recommendation: "Una vez instalado Centura, verifica que no quede ociw32.dll.".into(),
            auto_fixable: true,
            needs_package: false,
        };
    }

    let mut found = Vec::new();
    for dir in centura_dirs {
        if let Some(oci) = find_file_ci(Path::new(dir), &["ociw32.dll", "oci32.dll"]) {
            found.push(oci.display().to_string());
        }
    }

    if found.is_empty() {
        CorpoCheck {
            title: "Conflicto ociw32.dll (OCI32)",
            status: CheckStatus::Ok,
            detail: "Limpio: no existe ociw32.dll en las carpetas de Centura.".into(),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: "Conflicto ociw32.dll (OCI32)",
            status: CheckStatus::Conflict,
            detail: format!("Presente en: {} (causa fallos de conexión Oracle).", found.join(", ")),
            recommendation: "Presiona A para renombrarlo a ociw32.dll.bak de forma segura.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    }
}

fn check_smb1() -> CorpoCheck {
    let start = reg_query_value(r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");
    // Start != 0x4 (Disabled) means SMB 1.0 client driver is enabled
    let enabled = start
        .as_deref()
        .map(|v| v != "0x4" && v != "4")
        .unwrap_or(false);

    if enabled {
        CorpoCheck {
            title: "SMB 1.0 / CIFS (Conexión Samba)",
            status: CheckStatus::Ok,
            detail: "Controlador SMB 1.0 (mrxsmb10) habilitado.".into(),
            recommendation: "Presiona A si quieres asegurar que 'Eliminación automática' esté desactivada.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: "SMB 1.0 / CIFS (Conexión Samba)",
            status: CheckStatus::Missing,
            detail: "SMB 1.0 deshabilitado (puede impedir entrar al servidor Samba).".into(),
            recommendation: "Presiona A para activar Cliente/Servidor SMB 1.0 y desactivar auto-eliminación.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    }
}

fn check_regional() -> CorpoCheck {
    let dec = reg_query_value(REGIONAL_REG_PATH, "sDecimal").unwrap_or_default();
    let date = reg_query_value(REGIONAL_REG_PATH, "sShortDate").unwrap_or_default();
    let locale = reg_query_value(REGIONAL_REG_PATH, "LocaleName").unwrap_or_else(|| "N/D".into());

    let ok = dec == "," && date.to_ascii_lowercase().starts_with("dd/mm");
    if ok {
        CorpoCheck {
            title: "Configuración regional (es-VE / LatAm)",
            status: CheckStatus::Ok,
            detail: format!("Locale: {locale} | Fecha: {date} | Decimal: '{dec}'"),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: "Configuración regional (es-VE / LatAm)",
            status: CheckStatus::Warning,
            detail: format!("Locale: {locale} | Fecha: '{date}' | Decimal: '{dec}' (esperado dd/MM/yyyy y ',')"),
            recommendation: "Presiona A para ajustar fecha dd/MM/yyyy y separador decimal ','.".into(),
            auto_fixable: true,
            needs_package: false,
        }
    }
}

fn check_companion_apps() -> CorpoCheck {
    let dopdf = [
        r"C:\Program Files\Softland\doPDF",
        r"C:\Program Files (x86)\Softland\doPDF",
        r"C:\Program Files\Softland\doPDF 11",
        r"C:\Program Files (x86)\Softland\doPDF 11",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
        || reg_uninstall_contains("dopdf");

    let adobe = [
        r"C:\Program Files\Adobe\Acrobat DC",
        r"C:\Program Files (x86)\Adobe\Acrobat Reader DC",
        r"C:\Program Files (x86)\Adobe\Reader 11.0",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
        || reg_uninstall_contains("adobe acrobat")
        || reg_uninstall_contains("adobe reader");

    match (dopdf, adobe) {
        (true, true) => CorpoCheck {
            title: "Complementarios (doPDF + Adobe Reader)",
            status: CheckStatus::Ok,
            detail: "doPDF: instalado | Adobe Reader: instalado.".into(),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: false,
            needs_package: false,
        },
        (d, a) => CorpoCheck {
            title: "Complementarios (doPDF + Adobe Reader)",
            status: CheckStatus::Missing,
            detail: format!(
                "doPDF: {} | Adobe Reader: {}",
                if d { "OK" } else { "FALTA" },
                if a { "OK" } else { "FALTA" }
            ),
            recommendation: "Instalar doPDF (Softland) y/o Adobe Acrobat Reader manualmente.".into(),
            auto_fixable: false,
            needs_package: false,
        },
    }
}

fn reg_uninstall_contains(needle: &str) -> bool {
    let roots = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    let n = needle.to_ascii_lowercase();
    for root in roots {
        let mut cmd = Command::new(system_tool("reg.exe"));
        cmd.args(["query", root, "/s", "/f", needle, "/d"]);
        if needs_reg64_flag(root, is_wow64()) {
            cmd.arg("/reg:64");
        }
        if let Ok(out) = cmd.output() {
            if out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .to_ascii_lowercase()
                    .contains(&n)
            {
                return true;
            }
        }
    }
    false
}

fn check_server_connectivity(ip: &str) -> CorpoCheck {
    let smb_ok = tcp_reachable(ip, 445);
    let ora_ok = tcp_reachable(ip, 1521);

    if smb_ok && ora_ok {
        CorpoCheck {
            title: "Red hacia servidor (10.34.0.1)",
            status: CheckStatus::Ok,
            detail: format!("{ip}: SMB (445) OK | Oracle Listener (1521) OK."),
            recommendation: "Conectividad de red correcta hacia el servidor de sistemas.".into(),
            auto_fixable: false,
            needs_package: false,
        }
    } else if smb_ok || ora_ok {
        CorpoCheck {
            title: "Red hacia servidor (10.34.0.1)",
            status: CheckStatus::Warning,
            detail: format!(
                "{ip}: SMB (445) {} | Oracle (1521) {}",
                if smb_ok { "OK" } else { "SIN RESPUESTA" },
                if ora_ok { "OK" } else { "SIN RESPUESTA" }
            ),
            recommendation: "Verifica firewall o puerto Oracle/Samba en la LAN de CORPOSALUD.".into(),
            auto_fixable: false,
            needs_package: false,
        }
    } else {
        CorpoCheck {
            title: "Red hacia servidor (10.34.0.1)",
            status: CheckStatus::Warning,
            detail: format!("Sin respuesta en {ip} (puertos 445 y 1521, timeout 800ms)."),
            recommendation: "Verifica que la PC esté conectada a la red interna de CORPOSALUD.".into(),
            auto_fixable: false,
            needs_package: false,
        }
    }
}

fn tcp_reachable(ip: &str, port: u16) -> bool {
    let Ok(addr) = format!("{ip}:{port}").parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok()
}

pub fn find_file_ci(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                let lower = fname.to_ascii_lowercase();
                if names.iter().any(|target| lower == target.to_ascii_lowercase()) {
                    return Some(path);
                }
            }
        }
    }
    None
}

fn find_subdir_ci(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                let lower = fname.to_ascii_lowercase();
                if names.iter().any(|target| lower == target.to_ascii_lowercase()) {
                    return Some(path);
                }
            }
        }
    }
    None
}

fn simulated_report() -> CorpoReport {
    CorpoReport {
        oracle_home: Some(DEFAULT_ORACLE_HOME.into()),
        centura_dirs: vec![CENTURA_15_DIR.into(), CENTURA_21_DIR_X64.into()],
        checks: vec![
            CorpoCheck {
                title: ".NET Framework 3.5 (2.0 / 3.0)",
                status: CheckStatus::Ok,
                detail: "[Simulado] Instalado y activo.".into(),
                recommendation: "Sin acción requerida.".into(),
                auto_fixable: true,
                needs_package: false,
            },
            CorpoCheck {
                title: "Oracle 10g Client (Administrador)",
                status: CheckStatus::Ok,
                detail: format!("[Simulado] Detectado en {DEFAULT_ORACLE_HOME}"),
                recommendation: "Verifica instalación tipo Administrador.".into(),
                auto_fixable: false,
                needs_package: false,
            },
            CorpoCheck {
                title: "Archivo tnsnames.ora",
                status: CheckStatus::Missing,
                detail: "[Simulado] No encontrado en NETWORK\\ADMIN.".into(),
                recommendation: "Presiona P y apunta a la carpeta SQL Y TNSNAME.".into(),
                auto_fixable: false,
                needs_package: true,
            },
            CorpoCheck {
                title: "NLS_LANG (Sistema + WOW6432Node)",
                status: CheckStatus::Conflict,
                detail: "[Simulado] Sistema: NO DEFINIDA | WOW6432Node: AMERICAN_AMERICA.WE8MSWIN1252".into(),
                recommendation: "Presiona A para corregir automáticamente a LATIN AMERICAN SPANISH_AMERICA.WE8ISO8859P1.".into(),
                auto_fixable: true,
                needs_package: false,
            },
            CorpoCheck {
                title: "Centura 1.5 (Salud)",
                status: CheckStatus::Ok,
                detail: "[Simulado] C:\\Centura con SQL.INI presente.".into(),
                recommendation: "Usa P si deseas actualizar SQL.INI.".into(),
                auto_fixable: false,
                needs_package: true,
            },
            CorpoCheck {
                title: "Centura 2.1 (ADM / RRHH)",
                status: CheckStatus::Warning,
                detail: "[Simulado] C:\\Program Files (x86)\\Centura sin SQL.INI.".into(),
                recommendation: "Presiona P para copiar SQL.INI.".into(),
                auto_fixable: false,
                needs_package: true,
            },
            CorpoCheck {
                title: "Conflicto ociw32.dll (OCI32)",
                status: CheckStatus::Conflict,
                detail: "[Simulado] Encontrado C:\\Centura\\ociw32.dll (bloquea conexión Oracle).".into(),
                recommendation: "Presiona A para renombrarlo a ociw32.dll.bak.".into(),
                auto_fixable: true,
                needs_package: false,
            },
            CorpoCheck {
                title: "SMB 1.0 / CIFS (Conexión Samba)",
                status: CheckStatus::Missing,
                detail: "[Simulado] SMB 1.0 deshabilitado en Windows 10.".into(),
                recommendation: "Presiona A para activar SMB 1.0 y desactivar auto-eliminación.".into(),
                auto_fixable: true,
                needs_package: false,
            },
            CorpoCheck {
                title: "Configuración regional (es-VE / LatAm)",
                status: CheckStatus::Warning,
                detail: "[Simulado] Fecha: 'M/d/yyyy' | Decimal: '.'".into(),
                recommendation: "Presiona A para ajustar a dd/MM/yyyy y coma decimal.".into(),
                auto_fixable: true,
                needs_package: false,
            },
            CorpoCheck {
                title: "Complementarios (doPDF + Adobe Reader)",
                status: CheckStatus::Missing,
                detail: "[Simulado] doPDF: FALTA | Adobe Reader: OK".into(),
                recommendation: "Instalar doPDF (Softland) manualmente.".into(),
                auto_fixable: false,
                needs_package: false,
            },
            CorpoCheck {
                title: "Red hacia servidor (10.34.0.1)",
                status: CheckStatus::Warning,
                detail: "[Simulado] Modo simulación: prueba TCP desactivada.".into(),
                recommendation: "En Windows real verifica alcance a 10.34.0.1:445 y :1521.".into(),
                auto_fixable: false,
                needs_package: false,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_query_output_cleanly() {
        let sample = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\ORACLE\\KEY_OraClient10g_home1\r\n    NLS_LANG    REG_SZ    LATIN AMERICAN SPANISH_AMERICA.WE8ISO8859P1\r\n";
        assert_eq!(
            parse_reg_query_value(sample, "NLS_LANG").as_deref(),
            Some(EXPECTED_NLS_LANG)
        );
        assert_eq!(parse_reg_query_value(sample, "MISSING"), None);
    }

    #[test]
    fn dry_run_audit_and_autofixes_succeed() {
        let report = inspect_corposalud(true);
        assert_eq!(report.checks.len(), 11);
        assert!(report.issue_count() > 0);
        let prompt = report.to_ai_prompt();
        assert!(prompt.contains("CORPOSALUD"));
        assert!(prompt.contains("sin inventar otros errores"));

        let fixes = apply_auto_fixes(true);
        assert!(fixes.len() >= 6);
        assert!(fixes.iter().all(|r| r.ok));

        let deploy = deploy_package_files(r"D:\CORPOSALUD", true);
        assert_eq!(deploy.len(), 3);
        assert!(deploy.iter().all(|r| r.ok));
    }
}

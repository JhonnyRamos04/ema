//! CORPOSALUD Workstation Audit & Automation Module (ADM / RRHH / SALUD).
//!
//! Audits and automates all Windows-native configuration steps required by
//! Oracle 10g Client + Centura 1.5 / 2.1 workstations without bundling any
//! proprietary installers or institutional credentials.

use crate::utils::registry::{
    apply_registry, hidden_command, is_wow64, needs_reg64_flag, system_tool, RegValueType,
    RegistryEntry,
};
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
const ORACLE_WOW64_ROOT_REG: &str = r"HKLM\SOFTWARE\WOW6432Node\ORACLE";
const ORACLE_NATIVE_ROOT_REG: &str = r"HKLM\SOFTWARE\ORACLE";
const ORACLE_ROOT_DIR: &str = r"C:\Oracle";
const ORACLE_INVENTORY_X64: &str = r"C:\Program Files\Oracle";
const ORACLE_INVENTORY_X86: &str = r"C:\Program Files (x86)\Oracle";
const CENTURA_HKCU_REG: &str = r"HKCU\Software\Centura";
const CENTURA_HKLM_REG: &str = r"HKLM\SOFTWARE\Centura";
const CENTURA_WOW64_REG: &str = r"HKLM\SOFTWARE\WOW6432Node\Centura";
const REGIONAL_REG_PATH: &str = r"HKCU\Control Panel\International";
const DEFAULT_CORPO_FONTS: &[&str] = &["barcoding.ttf", "BOD_CR.TTF"];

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
}

#[derive(Debug, Clone)]
pub struct CorpoActionResult {
    pub title: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CorpoPackageInfo {
    pub root: PathBuf,
    pub oracle_zip: Option<PathBuf>,
    pub oracle_iso: Option<PathBuf>,
    pub centura_15_zip: Option<PathBuf>,
    pub centura_21_zip: Option<PathBuf>,
    pub tnsnames: Option<PathBuf>,
    pub sql_ini_15: Option<PathBuf>,
    pub sql_ini_21: Option<PathBuf>,
    pub reg_files: Vec<PathBuf>,
    pub font_files: Vec<PathBuf>,
    pub dll_files: Vec<PathBuf>,
    pub extra_installers: Vec<PathBuf>,
}

impl CorpoPackageInfo {
    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        if self.oracle_zip.is_some() {
            parts.push("Oracle 10g ZIP".to_string());
        } else if self.oracle_iso.is_some() {
            parts.push("Oracle 10g ISO".to_string());
        }
        if self.centura_15_zip.is_some() {
            parts.push("Centura 1.5".to_string());
        }
        if self.centura_21_zip.is_some() {
            parts.push("Centura 2.1".to_string());
        }
        if self.tnsnames.is_some() {
            parts.push("tnsnames.ora".to_string());
        }
        if !self.font_files.is_empty() {
            parts.push(format!("{} fuentes", self.font_files.len()));
        }
        if !self.dll_files.is_empty() {
            parts.push(format!("{} DLLs", self.dll_files.len()));
        }
        if !self.extra_installers.is_empty() {
            parts.push(format!("{} extras", self.extra_installers.len()));
        }
        if parts.is_empty() {
            "Paquete vacío".to_string()
        } else {
            parts.join(" + ")
        }
    }
}

#[derive(Debug, Clone)]
pub struct CorpoReport {
    pub oracle_home: Option<String>,
    pub centura_dirs: Vec<String>,
    pub package: Option<CorpoPackageInfo>,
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

    let mut checks = Vec::with_capacity(12);
    checks.push(check_netfx3());
    checks.push(check_oracle_client(oracle_home.as_deref()));
    checks.push(check_tnsnames(oracle_home.as_deref()));
    checks.push(check_nls_lang(oracle_home.is_some()));
    checks.push(check_centura_15());
    checks.push(check_centura_21());
    checks.push(check_centura_runtime_dlls(&centura_dirs));
    checks.push(check_oci32_conflict(&centura_dirs));
    checks.push(check_smb1());
    checks.push(check_regional());
    checks.push(check_companion_apps());
    checks.push(check_server_connectivity(DEFAULT_SERVER_IP));

    CorpoReport {
        oracle_home,
        centura_dirs,
        package: detect_package(),
        checks,
    }
}

/// Auto-detects the external `corposalud_pkg` folder next to `ema.exe`, in cwd,
/// in parent directory, or via `EMA_CORPO_PKG`.
pub fn detect_package() -> Option<CorpoPackageInfo> {
    let mut candidates = Vec::new();
    if let Ok(env_path) = std::env::var("EMA_CORPO_PKG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("corposalud_pkg"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("corposalud_pkg"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("corposalud_pkg"));
        if let Some(parent) = cwd.parent() {
            candidates.push(parent.join("corposalud_pkg"));
        }
    }

    for root in candidates {
        if let Some(info) = inspect_package_dir(&root) {
            return Some(info);
        }
    }
    None
}

pub fn inspect_package_dir(root: &Path) -> Option<CorpoPackageInfo> {
    if !root.is_dir() {
        return None;
    }
    let oracle_zip = find_file_ci(root, &["oracle_10g.zip", "ORACLE_10G.zip"]);
    let oracle_iso = find_file_ci(root, &["ORACLE10G.iso", "oracle10g.iso"]);
    let centura_15_zip = find_file_ci(root, &["centura_15.zip"]);
    let centura_21_zip = find_file_ci(root, &["centura_21.zip"]);

    let cfg_dir = root.join("config");
    let tnsnames = find_file_ci(&cfg_dir, &["tnsnames.ora"])
        .or_else(|| find_file_ci(root, &["tnsnames.ora"]));
    let sql_ini_15 = find_file_ci(&cfg_dir, &["SQL_15.INI", "SQL.INI"])
        .or_else(|| find_file_ci(root, &["SQL.INI"]));
    let sql_ini_21 = find_file_ci(&cfg_dir, &["SQL_21.INI", "SQL.INI"])
        .or_else(|| find_file_ci(root, &["SQL.INI"]));

    let reg_files = collect_files_with_ext(&root.join("reg"), &["reg"]);
    let font_files = collect_files_with_ext(&root.join("fonts"), &["ttf", "otf", "fon"]);
    let dll_files = collect_files_with_ext(&root.join("dlls"), &["dll"]);
    let extra_installers = collect_files_with_ext(&root.join("extras"), &["exe", "msi"]);

    let has_any = oracle_zip.is_some()
        || oracle_iso.is_some()
        || centura_15_zip.is_some()
        || centura_21_zip.is_some()
        || tnsnames.is_some()
        || !font_files.is_empty()
        || !dll_files.is_empty()
        || !extra_installers.is_empty();

    if !has_any {
        return None;
    }

    Some(CorpoPackageInfo {
        root: root.to_path_buf(),
        oracle_zip,
        oracle_iso,
        centura_15_zip,
        centura_21_zip,
        tnsnames,
        sql_ini_15,
        sql_ini_21,
        reg_files,
        font_files,
        dll_files,
        extra_installers,
    })
}

fn collect_files_with_ext(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if exts.iter().any(|wanted| ext.eq_ignore_ascii_case(wanted)) {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

/// Executes the full CORPOSALUD Zero-Touch deployment from `corposalud_pkg`:
/// 1. Windows prerequisites (.NET 3.5, SMB 1.0, regional, NLS_LANG)
/// 2. Silent Oracle 10g Client (Administrator) from `ORACLE10G.iso` (if not installed)
/// 3. `tnsnames.ora` + Oracle `NLS_LANG` (`WOW6432Node`)
/// 4. Centura 1.5 + 2.1 extraction, `SQL.INI`, `ociw32.dll` neutralization
/// 5. Centura registry import + Machine `PATH` update
/// 6. Fonts installation (`C:\Windows\Fonts` + registry)
/// 7. Optional extras (`doPDF`, `Adobe Reader`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOptions {
    pub oracle: bool,
    pub centura_15: bool,
    pub centura_21: bool,
    pub runtime_dlls: bool,
    pub fonts_and_reg: bool,
    pub windows_config: bool,
    pub smb1: bool,
    pub netfx3: bool,
    pub extras: bool,
}

#[derive(Debug, Clone)]
pub struct DeployOptionRow {
    pub label: String,
    pub status_hint: &'static str,
    pub selected: bool,
    pub available: bool,
}

impl DeployOptions {
    pub fn all_for_package(pkg: &CorpoPackageInfo) -> Self {
        Self {
            oracle: pkg.oracle_zip.is_some() || pkg.oracle_iso.is_some(),
            centura_15: pkg.centura_15_zip.is_some(),
            centura_21: pkg.centura_21_zip.is_some(),
            runtime_dlls: !pkg.dll_files.is_empty(),
            fonts_and_reg: !pkg.font_files.is_empty() || !pkg.reg_files.is_empty(),
            windows_config: true,
            smb1: true,
            netfx3: false,
            extras: !pkg.extra_installers.is_empty(),
        }
    }

    /// Pre-selects only missing/pending components and skips already-installed ones
    /// (and keeps slow DISM `.NET 3.5` unchecked when using `oracle_10g.zip` or already OK).
    pub fn smart_defaults(report: Option<&CorpoReport>, pkg: &CorpoPackageInfo) -> Self {
        let is_ok = |needle: &str| -> bool {
            report
                .map(|r| {
                    r.checks
                        .iter()
                        .any(|c| c.title.contains(needle) && c.status == CheckStatus::Ok)
                })
                .unwrap_or(false)
        };
        let has_oracle = pkg.oracle_zip.is_some() || pkg.oracle_iso.is_some();
        let netfx3_ok = is_ok(".NET Framework 3.5");
        Self {
            oracle: has_oracle && !is_ok("Oracle 10g"),
            centura_15: pkg.centura_15_zip.is_some() && !is_ok("Centura 1.5"),
            centura_21: pkg.centura_21_zip.is_some() && !is_ok("Centura 2.1"),
            runtime_dlls: !pkg.dll_files.is_empty() && !is_ok("DLLs runtime"),
            fonts_and_reg: !pkg.font_files.is_empty() || !pkg.reg_files.is_empty(),
            windows_config: true,
            smb1: !is_ok("SMB 1.0"),
            // .NET 3.5 via DISM can stall on slow networks/proxies and is NOT required for oracle_10g.zip
            netfx3: !netfx3_ok && pkg.oracle_zip.is_none() && pkg.oracle_iso.is_some(),
            extras: !pkg.extra_installers.is_empty(),
        }
    }

    pub fn any_selected(&self) -> bool {
        self.oracle
            || self.centura_15
            || self.centura_21
            || self.runtime_dlls
            || self.fonts_and_reg
            || self.windows_config
            || self.smb1
            || self.netfx3
            || self.extras
    }

    pub fn rows(&self, report: Option<&CorpoReport>, pkg: &CorpoPackageInfo) -> Vec<DeployOptionRow> {
        let is_ok = |needle: &str| -> bool {
            report
                .map(|r| {
                    r.checks
                        .iter()
                        .any(|c| c.title.contains(needle) && c.status == CheckStatus::Ok)
                })
                .unwrap_or(false)
        };
        let has_oracle = pkg.oracle_zip.is_some() || pkg.oracle_iso.is_some();
        let ora_src = if pkg.oracle_zip.is_some() {
            "Oracle 10g Client (oracle_10g.zip + tnsnames.ora)"
        } else {
            "Oracle 10g Client (ORACLE10G.iso + tnsnames.ora)"
        };
        vec![
            DeployOptionRow {
                label: ora_src.into(),
                status_hint: if !has_oracle {
                    "no en paquete"
                } else if is_ok("Oracle 10g") {
                    "ya instalado"
                } else {
                    "pendiente"
                },
                selected: self.oracle && has_oracle,
                available: has_oracle,
            },
            DeployOptionRow {
                label: "Centura 1.5 — Salud (C:\\Centura + SQL.INI)".into(),
                status_hint: if pkg.centura_15_zip.is_none() {
                    "no en paquete"
                } else if is_ok("Centura 1.5") {
                    "ya instalado"
                } else {
                    "pendiente"
                },
                selected: self.centura_15 && pkg.centura_15_zip.is_some(),
                available: pkg.centura_15_zip.is_some(),
            },
            DeployOptionRow {
                label: "Centura 2.1 — ADM / RRHH (Program Files + SQL.INI)".into(),
                status_hint: if pkg.centura_21_zip.is_none() {
                    "no en paquete"
                } else if is_ok("Centura 2.1") {
                    "ya instalado"
                } else {
                    "pendiente"
                },
                selected: self.centura_21 && pkg.centura_21_zip.is_some(),
                available: pkg.centura_21_zip.is_some(),
            },
            DeployOptionRow {
                label: format!("DLLs runtime 32-bit ({} archivos: MSVCP50/VC++)", pkg.dll_files.len()),
                status_hint: if pkg.dll_files.is_empty() {
                    "no en paquete"
                } else if is_ok("DLLs runtime") {
                    "ya presentes"
                } else {
                    "pendiente"
                },
                selected: self.runtime_dlls && !pkg.dll_files.is_empty(),
                available: !pkg.dll_files.is_empty(),
            },
            DeployOptionRow {
                label: format!(
                    "Fuentes ({}) + Registro (.reg) + limpiar ociw32.dll",
                    pkg.font_files.len()
                ),
                status_hint: "rápido",
                selected: self.fonts_and_reg,
                available: true,
            },
            DeployOptionRow {
                label: "Configuración Windows (NLS_LANG, PATH, regional)".into(),
                status_hint: "rápido",
                selected: self.windows_config,
                available: true,
            },
            DeployOptionRow {
                label: "SMB 1.0 / CIFS (acceso Samba, DISM)".into(),
                status_hint: if is_ok("SMB 1.0") { "ya activo" } else { "pendiente" },
                selected: self.smb1,
                available: true,
            },
            DeployOptionRow {
                label: ".NET Framework 3.5 (DISM — opcional, puede tardar)".into(),
                status_hint: if is_ok(".NET Framework 3.5") {
                    "ya instalado"
                } else {
                    "opcional"
                },
                selected: self.netfx3,
                available: true,
            },
            DeployOptionRow {
                label: format!("Complementarios en extras/ ({})", pkg.extra_installers.len()),
                status_hint: if pkg.extra_installers.is_empty() {
                    "sin archivos"
                } else {
                    "opcional"
                },
                selected: self.extras && !pkg.extra_installers.is_empty(),
                available: !pkg.extra_installers.is_empty(),
            },
        ]
    }

    pub fn toggle(&mut self, idx: usize, pkg: &CorpoPackageInfo) {
        match idx {
            0 if pkg.oracle_zip.is_some() || pkg.oracle_iso.is_some() => self.oracle = !self.oracle,
            1 if pkg.centura_15_zip.is_some() => self.centura_15 = !self.centura_15,
            2 if pkg.centura_21_zip.is_some() => self.centura_21 = !self.centura_21,
            3 if !pkg.dll_files.is_empty() => self.runtime_dlls = !self.runtime_dlls,
            4 => self.fonts_and_reg = !self.fonts_and_reg,
            5 => self.windows_config = !self.windows_config,
            6 => self.smb1 = !self.smb1,
            7 => self.netfx3 = !self.netfx3,
            8 if !pkg.extra_installers.is_empty() => self.extras = !self.extras,
            _ => {}
        }
    }
}

/// Executes the full CORPOSALUD Zero-Touch deployment from `corposalud_pkg`.
#[cfg(test)]
pub fn deploy_zero_touch_package(pkg: &CorpoPackageInfo, dry_run: bool) -> Vec<CorpoActionResult> {
    let opts = DeployOptions::all_for_package(pkg);
    deploy_zero_touch_package_with_options(pkg, &opts, dry_run, |_, _, _| {})
}

/// Executes selected CORPOSALUD Zero-Touch components while streaming live step progress.
pub fn deploy_zero_touch_package_with_options<F: FnMut(usize, usize, &str)>(
    pkg: &CorpoPackageInfo,
    opts: &DeployOptions,
    dry_run: bool,
    mut on_progress: F,
) -> Vec<CorpoActionResult> {
    let mut results = Vec::new();

    let run_oracle = opts.oracle && (pkg.oracle_zip.is_some() || pkg.oracle_iso.is_some());
    let run_c15 = opts.centura_15 && pkg.centura_15_zip.is_some();
    let run_c21 = opts.centura_21 && pkg.centura_21_zip.is_some();
    let run_dlls = opts.runtime_dlls && !pkg.dll_files.is_empty();
    let run_extras = opts.extras && !pkg.extra_installers.is_empty();

    // Estimate total steps for the progress bar
    let mut total = usize::from(opts.netfx3)
        + if opts.windows_config { 3 } else { 0 } // NLS_LANG env, oracle reg, regional
        + if opts.smb1 { 2 } else { 0 } // SMB1 enable + deprecation disable
        + usize::from(run_oracle)
        + usize::from((run_oracle || opts.windows_config) && pkg.tnsnames.is_some())
        + usize::from(run_c15)
        + usize::from(run_c15 && pkg.sql_ini_15.is_some())
        + usize::from(run_c21)
        + usize::from(run_c21 && pkg.sql_ini_21.is_some())
        + usize::from(opts.fonts_and_reg || run_c15 || run_c21) // neutralize_oci32
        + usize::from(opts.fonts_and_reg && !pkg.reg_files.is_empty())
        + usize::from(opts.windows_config || run_oracle || run_c15 || run_c21) // PATH
        + usize::from(opts.fonts_and_reg && !pkg.font_files.is_empty())
        + usize::from(run_dlls)
        + if run_extras { pkg.extra_installers.len() } else { 0 };
    if total == 0 {
        total = 1;
    }

    let mut done = 0usize;
    let push_res = |res: CorpoActionResult,
                    results: &mut Vec<CorpoActionResult>,
                    done: &mut usize,
                    on_progress: &mut F| {
        *done += 1;
        let tag = if res.ok { "[OK]" } else { "[ERROR]" };
        on_progress(*done, total, &format!("{tag} {} — {}", res.title, res.detail));
        results.push(res);
    };

    // 1. Optional slow DISM features (.NET 3.5 & SMB 1.0) — skipped if already active
    if opts.netfx3 {
        on_progress(done, total, "[..] Verificando / activando .NET Framework 3.5...");
        let r = enable_netfx3_if_needed(dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }
    if opts.smb1 {
        on_progress(done, total, "[..] Verificando / activando SMB 1.0/CIFS...");
        let r = enable_smb1_if_needed(dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);

        on_progress(done, total, "[..] Desactivando eliminación automática de SMB 1.0...");
        let r = run_dism_feature(
            "Desactivar eliminación automática SMB 1.0",
            &[
                "/online",
                "/disable-feature",
                "/featurename:SMB1Protocol-Deprecation",
                "/norestart",
            ],
            dry_run,
        );
        push_res(r, &mut results, &mut done, &mut on_progress);
    }

    // 2. Oracle 10g Client (prefer pre-captured oracle_10g.zip over legacy 2004 ISO installer)
    if run_oracle {
        if let Some(ora_zip) = &pkg.oracle_zip {
            on_progress(done, total, "[..] Desplegando Oracle 10g Client desde oracle_10g.zip...");
            let r = deploy_oracle_from_zip(ora_zip, dry_run);
            push_res(r, &mut results, &mut done, &mut on_progress);
        } else if let Some(iso) = &pkg.oracle_iso {
            on_progress(done, total, "[..] Instalando Oracle 10g Client (silencioso, puede tardar 1-3 min)...");
            let r = install_oracle_silent_from_iso(iso, dry_run);
            push_res(r, &mut results, &mut done, &mut on_progress);
        }
    }

    // 3. Copy tnsnames.ora (when Oracle deployed or Windows config selected)
    if (run_oracle || opts.windows_config) && pkg.tnsnames.is_some() {
        if let Some(tns_src) = &pkg.tnsnames {
            on_progress(done, total, "[..] Copiando tnsnames.ora en Oracle NETWORK\\ADMIN...");
            let r = deploy_tnsnames(tns_src, dry_run);
            push_res(r, &mut results, &mut done, &mut on_progress);
        }
    }

    // 4. Deploy Centura 1.5 & 2.1
    let mut deployed_centura_dirs = Vec::new();
    if run_c15 {
        if let Some(zip15) = &pkg.centura_15_zip {
            on_progress(done, total, "[..] Descomprimiendo Centura 1.5 en C:\\Centura...");
            let res = extract_zip_to(zip15, Path::new(CENTURA_15_DIR), "Desplegar Centura 1.5", dry_run);
            if res.ok {
                deployed_centura_dirs.push(CENTURA_15_DIR.to_string());
            }
            push_res(res, &mut results, &mut done, &mut on_progress);
            if let Some(sql15) = &pkg.sql_ini_15 {
                on_progress(done, total, "[..] Copiando SQL.INI en Centura 1.5...");
                let r = copy_config_file(
                    sql15,
                    &PathBuf::from(CENTURA_15_DIR).join("SQL.INI"),
                    "Copiar SQL.INI (Centura 1.5)",
                    dry_run,
                );
                push_res(r, &mut results, &mut done, &mut on_progress);
            }
        }
    }

    if run_c21 {
        if let Some(zip21) = &pkg.centura_21_zip {
            let target21 = target_centura_21_dir();
            on_progress(done, total, &format!("[..] Descomprimiendo Centura 2.1 en {target21}..."));
            let res = extract_zip_to(zip21, Path::new(target21), "Desplegar Centura 2.1", dry_run);
            if res.ok {
                deployed_centura_dirs.push(target21.to_string());
            }
            push_res(res, &mut results, &mut done, &mut on_progress);
            if let Some(sql21) = &pkg.sql_ini_21 {
                on_progress(done, total, "[..] Copiando SQL.INI en Centura 2.1...");
                let r = copy_config_file(
                    sql21,
                    &PathBuf::from(target21).join("SQL.INI"),
                    "Copiar SQL.INI (Centura 2.1)",
                    dry_run,
                );
                push_res(r, &mut results, &mut done, &mut on_progress);
            }
        }
    }

    // 5. Fonts, Registry (.reg) & ociw32.dll neutralization
    if opts.fonts_and_reg && !pkg.reg_files.is_empty() {
        on_progress(done, total, "[..] Importando registro de Oracle/Centura...");
        let r = import_centura_reg_files(&pkg.reg_files, dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }
    if opts.fonts_and_reg || run_c15 || run_c21 {
        on_progress(done, total, "[..] Verificando limpieza de ociw32.dll...");
        let r = neutralize_oci32(dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }
    if opts.fonts_and_reg && !pkg.font_files.is_empty() {
        on_progress(done, total, "[..] Instalando fuentes CORPOSALUD...");
        let r = install_fonts(&pkg.font_files, dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }

    // 6. Fast Windows configuration (NLS_LANG system + Oracle reg, regional, PATH)
    if opts.windows_config {
        on_progress(done, total, "[..] Configurando variable de sistema NLS_LANG...");
        let env_entry = RegistryEntry {
            path: ENV_REG_PATH,
            name: "NLS_LANG",
            value: EXPECTED_NLS_LANG,
            value_type: RegValueType::String,
        };
        let r = match apply_registry(&env_entry, dry_run) {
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
        };
        push_res(r, &mut results, &mut done, &mut on_progress);

        on_progress(done, total, "[..] Configurando NLS_LANG en registro de Oracle...");
        let r = ensure_oracle_reg_nls_lang(dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);

        on_progress(done, total, "[..] Ajustando formato regional (dd/MM/yyyy, coma decimal)...");
        let r = apply_regional_format(dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }

    if opts.windows_config || run_oracle || run_c15 || run_c21 {
        on_progress(done, total, "[..] Actualizando PATH del sistema (Oracle + Centura)...");
        let mut path_dirs = Vec::new();
        let ora_home = if dry_run || !cfg!(target_os = "windows") {
            DEFAULT_ORACLE_HOME.to_string()
        } else {
            detect_oracle_home().unwrap_or_else(|| DEFAULT_ORACLE_HOME.to_string())
        };
        path_dirs.push(format!(r"{ora_home}\bin"));
        if deployed_centura_dirs.is_empty() {
            path_dirs.extend(detect_centura_dirs());
        } else {
            path_dirs.extend(deployed_centura_dirs.iter().cloned());
        }
        let r = ensure_machine_path_entries(&path_dirs, dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }

    // 7. Deploy 32-bit legacy runtime DLLs (MSVCP50, MSVCP60, CTL3D32, VC++ legacy)
    if run_dlls {
        on_progress(done, total, "[..] Instalando DLLs de runtime 32-bit (MSVCP50/VC++)...");
        let r = deploy_runtime_dlls(&pkg.dll_files, dry_run);
        push_res(r, &mut results, &mut done, &mut on_progress);
    }

    // 8. Install optional extras (doPDF, Adobe Reader, etc.)
    if run_extras {
        for installer in &pkg.extra_installers {
            let name = installer.file_name().and_then(|n| n.to_str()).unwrap_or("extra");
            on_progress(done, total, &format!("[..] Instalando complemento {name}..."));
            let r = run_extra_installer(installer, dry_run);
            push_res(r, &mut results, &mut done, &mut on_progress);
        }
    }

    results
}

/// Removes the entire CORPOSALUD stack (Oracle 10g Client, Centura 1.5/2.1,
/// registry keys, NLS_LANG, Machine PATH entries, CORPOSALUD fonts, and SMB 1.0)
/// while preserving .NET 3.5, regional settings, and third-party apps.
#[cfg(test)]
pub fn uninstall_corposalud(
    pkg: Option<&CorpoPackageInfo>,
    dry_run: bool,
) -> Vec<CorpoActionResult> {
    uninstall_corposalud_with_log(pkg, dry_run, |_, _, _| {})
}

/// Removes the entire CORPOSALUD stack while streaming live step progress.
pub fn uninstall_corposalud_with_log<F: FnMut(usize, usize, &str)>(
    pkg: Option<&CorpoPackageInfo>,
    dry_run: bool,
    mut on_progress: F,
) -> Vec<CorpoActionResult> {
    let mut results = Vec::new();
    let total = 9usize;
    let mut done = 0usize;

    let oracle_home = if dry_run || !cfg!(target_os = "windows") {
        Some(DEFAULT_ORACLE_HOME.to_string())
    } else {
        detect_oracle_home()
    };

    let push_res = |res: CorpoActionResult,
                    results: &mut Vec<CorpoActionResult>,
                    done: &mut usize,
                    on_progress: &mut F| {
        *done += 1;
        let tag = if res.ok { "[OK]" } else { "[ERROR]" };
        on_progress(*done, total, &format!("{tag} {} — {}", res.title, res.detail));
        results.push(res);
    };

    // 1. Stop running Oracle/Centura processes and Oracle Windows services
    on_progress(done, total, "[..] Deteniendo procesos y servicios de Oracle y Centura...");
    let r = stop_corposalud_processes_and_services(oracle_home.as_deref(), dry_run);
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 2. Remove Oracle 10g Client files, inventory, and Start Menu shortcuts
    on_progress(done, total, "[..] Eliminando archivos e inventario de Oracle 10g Client...");
    let r = remove_oracle_files(oracle_home.as_deref(), dry_run);
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 3. Remove Oracle registry keys (native + WOW6432Node)
    on_progress(done, total, "[..] Eliminando claves de registro de Oracle...");
    let r = delete_reg_keys(
        "Limpiar registro de Oracle",
        &[ORACLE_WOW64_ROOT_REG, ORACLE_NATIVE_ROOT_REG],
        dry_run,
    );
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 4. Remove Centura 1.5 directory
    on_progress(done, total, "[..] Eliminando Centura 1.5 (C:\\Centura)...");
    let r = remove_directories(
        "Eliminar Centura 1.5 (C:\\Centura)",
        &[CENTURA_15_DIR],
        dry_run,
    );
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 5. Remove Centura 2.1 directory
    on_progress(done, total, "[..] Eliminando Centura 2.1 (Program Files\\Centura)...");
    let r = remove_directories(
        "Eliminar Centura 2.1 (Program Files\\Centura)",
        &[CENTURA_21_DIR_X64, CENTURA_21_DIR_X86],
        dry_run,
    );
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 6. Remove Centura registry keys (HKCU + HKLM + WOW6432Node)
    on_progress(done, total, "[..] Eliminando claves de registro de Centura...");
    let r = delete_reg_keys(
        "Limpiar registro de Centura",
        &[CENTURA_HKCU_REG, CENTURA_HKLM_REG, CENTURA_WOW64_REG],
        dry_run,
    );
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 7. Remove NLS_LANG system env var & clean Oracle/Centura from Machine PATH
    on_progress(done, total, "[..] Limpiando NLS_LANG y entradas de PATH del sistema...");
    let r = clean_env_and_path(oracle_home.as_deref(), dry_run);
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 8. Uninstall CORPOSALUD fonts
    on_progress(done, total, "[..] Eliminando fuentes CORPOSALUD...");
    let r = uninstall_fonts(pkg, dry_run);
    push_res(r, &mut results, &mut done, &mut on_progress);

    // 9. Disable SMB 1.0/CIFS (restore Windows security default)
    on_progress(done, total, "[..] Desactivando SMB 1.0/CIFS...");
    let r = run_dism_feature(
        "Desactivar SMB 1.0/CIFS",
        &[
            "/online",
            "/disable-feature",
            "/featurename:SMB1Protocol-Client",
            "/featurename:SMB1Protocol-Server",
            "/norestart",
        ],
        dry_run,
    );
    push_res(r, &mut results, &mut done, &mut on_progress);

    results
}

fn stop_corposalud_processes_and_services(
    oracle_home: Option<&str>,
    dry_run: bool,
) -> CorpoActionResult {
    let title = "Detener procesos y servicios Oracle/Centura".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: "[SIMULADO] Detendría servicios Oracle* y procesos en carpetas de Oracle/Centura."
                .into(),
        };
    }

    let mut prefixes = vec![
        CENTURA_15_DIR.to_string(),
        CENTURA_21_DIR_X64.to_string(),
        CENTURA_21_DIR_X86.to_string(),
        ORACLE_ROOT_DIR.to_string(),
    ];
    if let Some(home) = oracle_home {
        if !prefixes.iter().any(|p| p.eq_ignore_ascii_case(home)) {
            prefixes.push(home.to_string());
        }
    }
    let prefixes_ps = prefixes
        .iter()
        .map(|p| ps_quote(p))
        .collect::<Vec<_>>()
        .join(",");

    let script = format!(
        r#"$ErrorActionPreference='SilentlyContinue';
$svcs = Get-Service -Name 'Oracle*' -ErrorAction SilentlyContinue;
foreach ($s in $svcs) {{
  Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue;
  & sc.exe delete $s.Name | Out-Null;
}}
$prefixes = @({prefixes_ps});
Get-Process | ForEach-Object {{
  $p = $_.Path;
  if ($p) {{
    foreach ($pref in $prefixes) {{
      if ($p.StartsWith($pref, [System.StringComparison]::OrdinalIgnoreCase)) {{
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue;
        break;
      }}
    }}
  }}
}}"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => CorpoActionResult {
            title,
            ok: true,
            detail: "Procesos y servicios Oracle/Centura detenidos y limpiados.".into(),
        },
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CorpoActionResult {
                title,
                ok: false,
                detail: err
                    .lines()
                    .next()
                    .unwrap_or("Error al detener procesos/servicios")
                    .to_string(),
            }
        }
        Err(e) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell: {e}"),
        },
    }
}

fn remove_oracle_files(oracle_home: Option<&str>, dry_run: bool) -> CorpoActionResult {
    let title = "Eliminar Oracle 10g Client (archivos e inventario)".to_string();
    let mut dirs = vec![
        ORACLE_ROOT_DIR.to_string(),
        ORACLE_INVENTORY_X64.to_string(),
        ORACLE_INVENTORY_X86.to_string(),
    ];
    if let Some(home) = oracle_home {
        if !dirs.iter().any(|d| d.eq_ignore_ascii_case(home)) {
            dirs.insert(0, home.to_string());
        }
    }

    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "[SIMULADO] Eliminaría {} y accesos directos de Oracle en Menú Inicio.",
                dirs.join(", ")
            ),
        };
    }

    let dirs_ps = dirs.iter().map(|d| ps_quote(d)).collect::<Vec<_>>().join(",");
    let script = format!(
        r#"$ErrorActionPreference='Stop';
$removed = @();
foreach ($d in @({dirs_ps})) {{
  if (Test-Path -LiteralPath $d) {{
    Remove-Item -LiteralPath $d -Recurse -Force;
    $removed += $d;
  }}
}}
$startMenu = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs';
if (Test-Path -LiteralPath $startMenu) {{
  Get-ChildItem -LiteralPath $startMenu -Filter 'Oracle*' -ErrorAction SilentlyContinue | ForEach-Object {{
    Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue;
    $removed += $_.Name;
  }}
}}
Write-Output ($removed -join ', ')"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if stdout.is_empty() {
                "No se encontraron carpetas de Oracle (ya eliminado).".into()
            } else {
                format!("Eliminado: {stdout}")
            };
            CorpoActionResult {
                title,
                ok: true,
                detail,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CorpoActionResult {
                title,
                ok: false,
                detail: err
                    .lines()
                    .next()
                    .unwrap_or("Error eliminando carpetas de Oracle (cierra apps y reintenta)")
                    .to_string(),
            }
        }
        Err(e) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell: {e}"),
        },
    }
}

fn remove_directories(title: &str, dirs: &[&str], dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("[SIMULADO] Eliminaría {}", dirs.join(", ")),
        };
    }

    let existing: Vec<&str> = dirs
        .iter()
        .copied()
        .filter(|d| Path::new(d).exists())
        .collect();
    if existing.is_empty() {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: "No encontrado (ya eliminado).".into(),
        };
    }

    let dirs_ps = existing
        .iter()
        .map(|d| ps_quote(d))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        r#"$ErrorActionPreference='Stop';
foreach ($d in @({dirs_ps})) {{
  if (Test-Path -LiteralPath $d) {{
    Remove-Item -LiteralPath $d -Recurse -Force;
  }}
}}"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("Eliminado: {}", existing.join(", ")),
        },
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CorpoActionResult {
                title: title.into(),
                ok: false,
                detail: err
                    .lines()
                    .next()
                    .unwrap_or("Error eliminando carpeta")
                    .to_string(),
            }
        }
        Err(e) => CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell: {e}"),
        },
    }
}

fn delete_reg_keys(title: &str, keys: &[&str], dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("[SIMULADO] Eliminaría claves: {}", keys.join(", ")),
        };
    }

    let mut deleted = Vec::new();
    let mut errors = Vec::new();

    for key in keys {
        if !reg_key_exists(key) {
            continue;
        }
        let mut cmd = hidden_command(system_tool("reg.exe"));
        cmd.args(["delete", key, "/f"]);
        if needs_reg64_flag(key, is_wow64()) {
            cmd.arg("/reg:64");
        }
        match cmd.output() {
            Ok(out) if out.status.success() => deleted.push(*key),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                errors.push(format!("{key}: {err}"));
            }
            Err(e) => errors.push(format!("{key}: {e}")),
        }
    }

    if !errors.is_empty() {
        CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: errors.join(" | "),
        }
    } else if deleted.is_empty() {
        CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: "Sin claves presentes (ya limpio).".into(),
        }
    } else {
        CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("Claves eliminadas: {}", deleted.join(", ")),
        }
    }
}

/// Filters out Oracle and Centura entries from a Windows semicolon-separated PATH string.
pub fn filter_corposalud_path_entries(path_var: &str, oracle_home: Option<&str>) -> (String, usize) {
    let mut removed = 0usize;
    let oracle_lower = oracle_home.map(|h| h.trim_end_matches('\\').to_ascii_lowercase());
    let kept: Vec<&str> = path_var
        .split(';')
        .filter(|entry| !entry.trim().is_empty())
        .filter(|entry| {
            let norm = entry.trim().trim_end_matches('\\').to_ascii_lowercase();
            let is_centura = norm == CENTURA_15_DIR.to_ascii_lowercase()
                || norm == CENTURA_21_DIR_X64.to_ascii_lowercase()
                || norm == CENTURA_21_DIR_X86.to_ascii_lowercase();
            let is_oracle = norm.starts_with(r"c:\oracle")
                || oracle_lower
                    .as_ref()
                    .map(|oh| norm == *oh || norm.starts_with(&format!("{oh}\\")))
                    .unwrap_or(false);
            if is_centura || is_oracle {
                removed += 1;
                false
            } else {
                true
            }
        })
        .collect();
    (kept.join(";"), removed)
}

fn clean_env_and_path(oracle_home: Option<&str>, dry_run: bool) -> CorpoActionResult {
    let title = "Limpiar NLS_LANG y PATH del sistema".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: "[SIMULADO] Eliminaría NLS_LANG y entradas de Oracle/Centura del PATH del sistema."
                .into(),
        };
    }

    let mut notes = Vec::new();
    let mut errors = Vec::new();

    // 1. Delete NLS_LANG system env var if present
    if reg_query_value(ENV_REG_PATH, "NLS_LANG").is_some() {
        let mut cmd = hidden_command(system_tool("reg.exe"));
        cmd.args(["delete", ENV_REG_PATH, "/v", "NLS_LANG", "/f"]);
        if needs_reg64_flag(ENV_REG_PATH, is_wow64()) {
            cmd.arg("/reg:64");
        }
        match cmd.output() {
            Ok(out) if out.status.success() => notes.push("NLS_LANG eliminado".to_string()),
            Ok(out) => errors.push(format!(
                "NLS_LANG: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => errors.push(format!("NLS_LANG: {e}")),
        }
    } else {
        notes.push("NLS_LANG ya no existía".to_string());
    }

    // 2. Clean Oracle/Centura entries from Machine PATH
    let read_script = "[Environment]::GetEnvironmentVariable('Path','Machine')";
    match run_powershell_script(read_script) {
        Ok(out) if out.status.success() => {
            let current_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let (cleaned, removed) = filter_corposalud_path_entries(&current_path, oracle_home);
            if removed > 0 {
                let cleaned_q = ps_quote(&cleaned);
                let write_script = format!(
                    "$ErrorActionPreference='Stop'; [Environment]::SetEnvironmentVariable('Path', {cleaned_q}, 'Machine')"
                );
                match run_powershell_script(&write_script) {
                    Ok(wout) if wout.status.success() => {
                        notes.push(format!("{removed} entrada(s) removidas de PATH"));
                    }
                    Ok(wout) => errors.push(format!(
                        "PATH: {}",
                        String::from_utf8_lossy(&wout.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("PATH: {e}")),
                }
            } else {
                notes.push("PATH sin entradas de Oracle/Centura".to_string());
            }
        }
        Ok(out) => errors.push(format!(
            "Leer PATH: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => errors.push(format!("Leer PATH: {e}")),
    }

    if errors.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: notes.join(" | "),
        }
    } else {
        CorpoActionResult {
            title,
            ok: false,
            detail: errors.join(" | "),
        }
    }
}

fn collect_corposalud_font_names(pkg: Option<&CorpoPackageInfo>) -> Vec<String> {
    let mut names: Vec<String> = DEFAULT_CORPO_FONTS.iter().map(|s| (*s).to_string()).collect();
    if let Some(p) = pkg {
        for f in &p.font_files {
            if let Some(fname) = f.file_name().and_then(|n| n.to_str()) {
                if !names.iter().any(|existing| existing.eq_ignore_ascii_case(fname)) {
                    names.push(fname.to_string());
                }
            }
        }
    }
    names
}

fn uninstall_fonts(pkg: Option<&CorpoPackageInfo>, dry_run: bool) -> CorpoActionResult {
    let title = "Eliminar fuentes CORPOSALUD".to_string();
    let font_names = collect_corposalud_font_names(pkg);

    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "[SIMULADO] Eliminaría {} fuente(s): {}",
                font_names.len(),
                font_names.join(", ")
            ),
        };
    }

    let win_fonts = PathBuf::from(r"C:\Windows\Fonts");
    let fonts_reg = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
    let mut removed = 0usize;
    let mut locked = Vec::new();

    for fname in &font_names {
        let stem = Path::new(fname)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(fname);
        let reg_name = format!("{stem} (TrueType)");

        if reg_query_value(fonts_reg, &reg_name).is_some() {
            let mut cmd = hidden_command(system_tool("reg.exe"));
            cmd.args(["delete", fonts_reg, "/v", &reg_name, "/f"]);
            if is_wow64() {
                cmd.arg("/reg:64");
            }
            let _ = cmd.output();
        }

        let dest = win_fonts.join(fname);
        if dest.exists() {
            match fs::remove_file(&dest) {
                Ok(()) => removed += 1,
                Err(_) => locked.push(fname.clone()),
            }
        }
    }

    if !locked.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "{removed} fuente(s) eliminadas; desregistradas pero en uso hasta reiniciar: {}",
                locked.join(", ")
            ),
        }
    } else if removed == 0 {
        CorpoActionResult {
            title,
            ok: true,
            detail: "Sin fuentes CORPOSALUD presentes (ya limpio).".into(),
        }
    } else {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!("{removed} fuente(s) eliminadas y desregistradas."),
        }
    }
}

fn target_centura_21_dir() -> &'static str {
    if is_wow64() || cfg!(target_pointer_width = "64") || Path::new(r"C:\Program Files (x86)").exists() {
        CENTURA_21_DIR_X64
    } else {
        CENTURA_21_DIR_X86
    }
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Runs a PowerShell script using native 64-bit `WindowsPowerShell\v1.0\powershell.exe`
/// under WOW64, falling back to `powershell.exe` on PATH.
fn run_powershell_script(script: &str) -> std::io::Result<std::process::Output> {
    let ps_path = system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
    let args = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script];
    match hidden_command(&ps_path).args(args).output() {
        Ok(out) => Ok(out),
        Err(_) => hidden_command("powershell.exe").args(args).output(),
    }
}

fn deploy_oracle_from_zip(zip_path: &Path, dry_run: bool) -> CorpoActionResult {
    let title = "Desplegar Oracle 10g Client (ZIP)".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "[SIMULADO] Extraería {} -> {DEFAULT_ORACLE_HOME} y registraría ORACLE_HOME en WOW6432Node",
                zip_path.display()
            ),
        };
    }

    let extract_res = extract_zip_to(
        zip_path,
        Path::new(DEFAULT_ORACLE_HOME),
        &title,
        false,
    );
    if !extract_res.ok {
        return extract_res;
    }

    if !is_valid_oracle_home(DEFAULT_ORACLE_HOME) {
        return CorpoActionResult {
            title,
            ok: false,
            detail: format!(
                "Se extrajo {} pero falta bin\\ociw32.dll en {DEFAULT_ORACLE_HOME}.",
                zip_path.display()
            ),
        };
    }

    // Ensure Oracle home registry values exist even if no oracle_*.reg was bundled
    let reg_key = if is_wow64()
        || cfg!(target_pointer_width = "64")
        || Path::new(r"C:\Windows\SysWOW64").exists()
    {
        ORACLE_WOW64_REG_PATH
    } else {
        ORACLE_NATIVE_REG_PATH
    };
    let _ = reg_set_sz(reg_key, "ORACLE_HOME", DEFAULT_ORACLE_HOME, false);
    let _ = reg_set_sz(reg_key, "ORACLE_HOME_NAME", "OraClient10g_home1", false);
    let _ = reg_set_sz(reg_key, "NLS_LANG", EXPECTED_NLS_LANG, false);

    CorpoActionResult {
        title,
        ok: true,
        detail: format!(
            "Oracle 10g Client desplegado y verificado (bin\\ociw32.dll OK) en {DEFAULT_ORACLE_HOME}."
        ),
    }
}

fn install_oracle_silent_from_iso(iso_path: &Path, dry_run: bool) -> CorpoActionResult {
    let title = "Instalar Oracle 10g Client (silencioso)".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "[SIMULADO] Montaría {}, generaría admin.rsp silencioso (Administrator), esperaría a que termine OUI (javaw.exe) y verificaría bin\\ociw32.dll",
                iso_path.display()
            ),
        };
    }

    let iso_q = ps_quote(&iso_path.display().to_string());
    let home_q = ps_quote(DEFAULT_ORACLE_HOME);
    let script = format!(
        r#"$ErrorActionPreference='Stop';
$iso={iso_q};
$oraHome={home_q};
$ociCheck=Join-Path $oraHome 'bin\ociw32.dll';
if ((Test-Path -LiteralPath $oraHome) -and -not (Test-Path -LiteralPath $ociCheck)) {{
  Remove-Item -LiteralPath $oraHome -Recurse -Force -ErrorAction SilentlyContinue;
}}
$img=Mount-DiskImage -ImagePath $iso -PassThru;
try {{
  Start-Sleep -Seconds 2;
  $drv=(Get-Volume -DiskImage $img | Select-Object -First 1 -ExpandProperty DriveLetter);
  if (-not $drv) {{ throw 'No se pudo obtener la letra de unidad de la ISO.' }}
  $root="${{drv}}:\";
  $stagePath="${{drv}}:\stage\products.xml";
  $rspTmp=Join-Path $env:TEMP 'ema_oracle_admin.rsp';
  $rspContent=@"
RESPONSEFILE_VERSION=2.2.1.0.0
UNIX_GROUP_NAME=" "
FROM_LOCATION="$stagePath"
ORACLE_HOME="$oraHome"
ORACLE_HOME_NAME="OraClient10g_home1"
TOPLEVEL_COMPONENT={{"oracle.client","10.1.0.2.0"}}
DEINSTALL_LIST={{"oracle.client","10.1.0.2.0"}}
SHOW_SPLASH_SCREEN=false
SHOW_WELCOME_PAGE=false
SHOW_CUSTOM_TREE_PAGE=false
SHOW_COMPONENT_LOCATIONS_PAGE=false
SHOW_SUMMARY_PAGE=false
SHOW_INSTALL_PROGRESS_PAGE=false
SHOW_REQUIRED_CONFIG_TOOL_PAGE=false
SHOW_CONFIG_TOOL_PAGE=false
SHOW_XML_PREREQ_PAGE=false
SHOW_RELEASE_NOTES=false
SHOW_END_SESSION_PAGE=false
SHOW_EXIT_CONFIRMATION=false
NEXT_SESSION=false
NEXT_SESSION_ON_FAIL=false
ACCEPT_LICENSE_AGREEMENT=true
SELECTED_LANGUAGES={{"es_ES","en","es"}}
COMPONENT_LANGUAGES={{"en"}}
INSTALL_TYPE="Administrator"
oracle.networking.netca:OPTIONAL_CONFIG_TOOLS="{{}}"
"@;
  Set-Content -LiteralPath $rspTmp -Value $rspContent -Encoding ASCII;
  $setup=Join-Path $root 'install\setup.exe';
  if (-not (Test-Path $setup)) {{ $setup=Join-Path $root 'setup.exe' }}
  $beforePids=@(Get-Process -Name 'javaw','java','oui' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id);
  $p=Start-Process -FilePath $setup -ArgumentList @('-silent','-noconfig','-ignoreSysPrereqs','-responseFile',"`"$rspTmp`"") -PassThru;
  $p.WaitForExit();
  # Oracle 10.1 setup.exe spawns javaw.exe (OUI) and exits immediately; wait for OUI to finish BEFORE dismounting ISO!
  $ouiPids=@();
  for ($i=0; $i -lt 30; $i++) {{
    Start-Sleep -Seconds 1;
    $cand=@(Get-Process -Name 'javaw','java','oui' -ErrorAction SilentlyContinue | Where-Object {{ $beforePids -notcontains $_.Id }} | Select-Object -ExpandProperty Id);
    if ($cand.Count -gt 0) {{
      $ouiPids=$cand;
      break;
    }}
  }}
  $deadline=(Get-Date).AddMinutes(15);
  while ($ouiPids.Count -gt 0 -and (Get-Date) -lt $deadline) {{
    Start-Sleep -Seconds 3;
    $ouiPids=@(Get-Process -Id $ouiPids -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id);
  }}
  if (-not (Test-Path -LiteralPath $ociCheck)) {{
    throw "Oracle OUI termino pero falta $ociCheck (revisa %ProgramFiles%\Oracle\Inventory\logs)."
  }}
}} finally {{
  Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null
}}"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => CorpoActionResult {
            title,
            ok: true,
            detail: format!("Oracle 10g Client instalado y verificado en {DEFAULT_ORACLE_HOME}."),
        },
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let short = err.lines().next().unwrap_or("Error al instalar Oracle 10g").to_string();
            CorpoActionResult {
                title,
                ok: false,
                detail: short,
            }
        }
        Err(e) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell para Oracle 10g: {e}"),
        },
    }
}

fn reg_set_sz(path: &str, name: &str, value: &str, dry_run: bool) -> Result<String, String> {
    let preview = format!("reg add \"{path}\" /v \"{name}\" /t REG_SZ /d \"{value}\" /f");
    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!("[SIMULADO] {preview}"));
    }
    let mut cmd = hidden_command(system_tool("reg.exe"));
    cmd.args(["add", path, "/v", name, "/t", "REG_SZ", "/d", value, "/f"]);
    if needs_reg64_flag(path, is_wow64()) {
        cmd.arg("/reg:64");
    }
    match cmd.output() {
        Ok(out) if out.status.success() => Ok(format!("{path}\\{name} = {value}")),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                format!("Error escribiendo {path}\\{name}")
            } else {
                err
            })
        }
        Err(e) => Err(format!("No se pudo ejecutar reg.exe: {e}")),
    }
}

/// Parses `reg query <ORACLE_ROOT>` output to discover all Oracle home subkeys
/// (e.g. `KEY_OraClient10g_home1`, `KEY_OraClient10g_home2`, `HOME0`).
pub fn parse_oracle_subkeys(stdout: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let normalized = if let Some(rest) = line.strip_prefix("HKEY_LOCAL_MACHINE\\") {
            format!("HKLM\\{rest}")
        } else if line.starts_with("HKLM\\") {
            line.to_string()
        } else {
            continue;
        };
        if let Some(leaf) = normalized.rsplit('\\').next() {
            let upper = leaf.to_ascii_uppercase();
            if upper.starts_with("KEY_") || upper.starts_with("HOME") {
                if !keys.iter().any(|k: &String| k.eq_ignore_ascii_case(&normalized)) {
                    keys.push(normalized);
                }
            }
        }
    }
    keys
}

fn detect_oracle_reg_keys() -> Vec<String> {
    let mut keys = Vec::new();
    for root in [ORACLE_WOW64_ROOT_REG, ORACLE_NATIVE_ROOT_REG] {
        let mut cmd = hidden_command(system_tool("reg.exe"));
        cmd.args(["query", root]);
        if needs_reg64_flag(root, is_wow64()) {
            cmd.arg("/reg:64");
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for k in parse_oracle_subkeys(&stdout) {
                    if !keys.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&k)) {
                        keys.push(k);
                    }
                }
            }
        }
    }
    for fallback in [ORACLE_WOW64_REG_PATH, ORACLE_NATIVE_REG_PATH] {
        if reg_key_exists(fallback)
            && !keys.iter().any(|k| k.eq_ignore_ascii_case(fallback))
        {
            keys.push(fallback.to_string());
        }
    }
    keys
}

fn ensure_oracle_reg_nls_lang(dry_run: bool) -> CorpoActionResult {
    let title = "Registro Oracle NLS_LANG (WOW6432Node)".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!("[SIMULADO] NLS_LANG={EXPECTED_NLS_LANG} en clave Oracle"),
        };
    }

    let mut targets = detect_oracle_reg_keys();
    if targets.is_empty() && detect_oracle_home().is_some() {
        let default_key = if is_wow64()
            || cfg!(target_pointer_width = "64")
            || Path::new(r"C:\Windows\SysWOW64").exists()
        {
            ORACLE_WOW64_REG_PATH
        } else {
            ORACLE_NATIVE_REG_PATH
        };
        targets.push(default_key.to_string());
    }

    if targets.is_empty() {
        return CorpoActionResult {
            title,
            ok: true,
            detail: "Oracle 10g aún no está instalado (se omitió; re-ejecuta tras instalar Oracle).".into(),
        };
    }

    let mut applied = Vec::new();
    let mut errors = Vec::new();
    for key in &targets {
        match reg_set_sz(key, "NLS_LANG", EXPECTED_NLS_LANG, false) {
            Ok(_) => applied.push(key.clone()),
            Err(e) => errors.push(format!("{key}: {e}")),
        }
    }

    if errors.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!("NLS_LANG configurado en: {}", applied.join(", ")),
        }
    } else {
        CorpoActionResult {
            title,
            ok: false,
            detail: errors.join(" | "),
        }
    }
}

fn deploy_runtime_dlls(dll_files: &[PathBuf], dry_run: bool) -> CorpoActionResult {
    let title = "Instalar DLLs runtime 32-bit (MSVCP50 / VC++ legacy)".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "[SIMULADO] Copiaría {} DLL(s) a SysWOW64/System32",
                dll_files.len()
            ),
        };
    }

    let sys_dir = if Path::new(r"C:\Windows\SysWOW64").is_dir() {
        PathBuf::from(r"C:\Windows\SysWOW64")
    } else {
        PathBuf::from(r"C:\Windows\System32")
    };

    let mut copied = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for src in dll_files {
        let Some(fname) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case("ociw32.dll") || fname.eq_ignore_ascii_case("oci32.dll") {
            continue;
        }
        // cbtti15.dll belongs in C:\Centura as well as system dir
        if fname.eq_ignore_ascii_case("cbtti15.dll") && Path::new(CENTURA_15_DIR).is_dir() {
            let _ = fs::copy(src, PathBuf::from(CENTURA_15_DIR).join(fname));
        }

        let dest = sys_dir.join(fname);
        if dest.exists() {
            skipped += 1;
            continue;
        }
        match fs::copy(src, &dest) {
            Ok(_) => copied += 1,
            Err(e) => errors.push(format!("{fname}: {e}")),
        }
    }

    if errors.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!(
                "{copied} DLL(s) instaladas en {}, {skipped} ya presentes.",
                sys_dir.display()
            ),
        }
    } else {
        CorpoActionResult {
            title,
            ok: false,
            detail: errors.join(" | "),
        }
    }
}

fn deploy_tnsnames(src: &Path, dry_run: bool) -> CorpoActionResult {
    let title = "Copiar tnsnames.ora a Oracle".to_string();
    let oracle_home = if dry_run || !cfg!(target_os = "windows") {
        DEFAULT_ORACLE_HOME.to_string()
    } else {
        detect_oracle_home().unwrap_or_else(|| DEFAULT_ORACLE_HOME.to_string())
    };
    let dest = PathBuf::from(&oracle_home)
        .join("NETWORK")
        .join("ADMIN")
        .join("tnsnames.ora");
    copy_config_file(src, &dest, &title, dry_run)
}

fn copy_config_file(src: &Path, dest: &Path, title: &str, dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("[SIMULADO] {} -> {}", src.display(), dest.display()),
        };
    }
    if let Some(parent) = dest.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return CorpoActionResult {
                title: title.into(),
                ok: false,
                detail: format!("No se pudo crear {}: {e}", parent.display()),
            };
        }
    }
    match fs::copy(src, dest) {
        Ok(_) => CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("Copiado en {}", dest.display()),
        },
        Err(e) => CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: format!("Error copiando a {}: {e}", dest.display()),
        },
    }
}

fn extract_zip_to(zip_path: &Path, dest_dir: &Path, title: &str, dry_run: bool) -> CorpoActionResult {
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("[SIMULADO] Extraería {} -> {}", zip_path.display(), dest_dir.display()),
        };
    }

    let zip_q = ps_quote(&zip_path.display().to_string());
    let dest_q = ps_quote(&dest_dir.display().to_string());
    let script = format!(
        r#"$ErrorActionPreference='Stop';
Add-Type -AssemblyName System.IO.Compression.FileSystem;
$dest={dest_q};
New-Item -ItemType Directory -Path $dest -Force | Out-Null;
$zip=[System.IO.Compression.ZipFile]::OpenRead({zip_q});
try {{
  foreach ($entry in $zip.Entries) {{
    $target=Join-Path $dest $entry.FullName;
    if ([string]::IsNullOrEmpty($entry.Name)) {{
      New-Item -ItemType Directory -Path $target -Force | Out-Null;
    }} else {{
      $parent=Split-Path -Parent $target;
      if ($parent) {{ New-Item -ItemType Directory -Path $parent -Force | Out-Null; }}
      if (Test-Path -LiteralPath $target) {{ (Get-Item -LiteralPath $target -Force).Attributes='Normal'; }}
      [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$target,$true);
    }}
  }}
}} finally {{
  $zip.Dispose();
}}"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => CorpoActionResult {
            title: title.into(),
            ok: true,
            detail: format!("Extraído correctamente en {}", dest_dir.display()),
        },
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CorpoActionResult {
                title: title.into(),
                ok: false,
                detail: err.lines().next().unwrap_or("Error al descomprimir ZIP").to_string(),
            }
        }
        Err(e) => CorpoActionResult {
            title: title.into(),
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell: {e}"),
        },
    }
}

fn import_centura_reg_files(reg_files: &[PathBuf], dry_run: bool) -> CorpoActionResult {
    let title = "Importar registro de Centura".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!("[SIMULADO] Importaría {} archivo(s) .reg", reg_files.len()),
        };
    }

    let mut imported = 0usize;
    let mut errors = Vec::new();
    for rf in reg_files {
        let mut cmd = hidden_command(system_tool("reg.exe"));
        cmd.args(["import", &rf.display().to_string()]);
        if is_wow64() {
            cmd.arg("/reg:64");
        }
        match cmd.output() {
            Ok(out) if out.status.success() => imported += 1,
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                errors.push(format!("{}: {err}", rf.display()));
            }
            Err(e) => errors.push(format!("{}: {e}", rf.display())),
        }
    }

    if errors.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!("Importados {imported} archivo(s) de registro."),
        }
    } else {
        CorpoActionResult {
            title,
            ok: false,
            detail: errors.join(" | "),
        }
    }
}

fn ensure_machine_path_entries(dirs: &[String], dry_run: bool) -> CorpoActionResult {
    let title = "Agregar Centura al PATH del sistema".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!("[SIMULADO] PATH += {}", dirs.join(";")),
        };
    }

    let dirs_array = dirs
        .iter()
        .map(|d| ps_quote(d))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        r#"$ErrorActionPreference='Stop';
$cur=[Environment]::GetEnvironmentVariable('Path','Machine');
$parts=@($cur -split ';' | Where-Object {{ $_ -and $_.Trim() -ne '' }});
$changed=$false;
foreach ($d in @({dirs_array})) {{
  if (-not ($parts | Where-Object {{ $_.TrimEnd('\') -ieq $d.TrimEnd('\') }})) {{
    $parts += $d;
    $changed=$true;
  }}
}}
if ($changed) {{
  [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'Machine');
}}"#
    );

    match run_powershell_script(&script) {
        Ok(out) if out.status.success() => CorpoActionResult {
            title,
            ok: true,
            detail: format!("PATH verificado/actualizado: {}", dirs.join("; ")),
        },
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            CorpoActionResult {
                title,
                ok: false,
                detail: err.lines().next().unwrap_or("Error actualizando PATH").to_string(),
            }
        }
        Err(e) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("No se pudo ejecutar PowerShell: {e}"),
        },
    }
}

fn install_fonts(font_files: &[PathBuf], dry_run: bool) -> CorpoActionResult {
    let title = "Instalar fuentes CORPOSALUD".to_string();
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!("[SIMULADO] Instalaría {} fuente(s) en C:\\Windows\\Fonts", font_files.len()),
        };
    }

    let mut installed = 0usize;
    let mut errors = Vec::new();
    let win_fonts = PathBuf::from(r"C:\Windows\Fonts");
    for src in font_files {
        let Some(fname) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let dest = win_fonts.join(fname);
        if let Err(e) = fs::copy(src, &dest) {
            errors.push(format!("{fname}: {e}"));
            continue;
        }
        let reg_name = format!(
            "{} (TrueType)",
            src.file_stem().and_then(|s| s.to_str()).unwrap_or(fname)
        );
        let mut cmd = hidden_command(system_tool("reg.exe"));
        cmd.args([
            "add",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts",
            "/v",
            &reg_name,
            "/t",
            "REG_SZ",
            "/d",
            fname,
            "/f",
        ]);
        if is_wow64() {
            cmd.arg("/reg:64");
        }
        match cmd.output() {
            Ok(out) if out.status.success() => installed += 1,
            Ok(out) => errors.push(format!("{fname}: {}", String::from_utf8_lossy(&out.stderr).trim())),
            Err(e) => errors.push(format!("{fname}: {e}")),
        }
    }

    if errors.is_empty() {
        CorpoActionResult {
            title,
            ok: true,
            detail: format!("{installed} fuente(s) instaladas y registradas."),
        }
    } else {
        CorpoActionResult {
            title,
            ok: false,
            detail: errors.join(" | "),
        }
    }
}

fn run_extra_installer(path: &Path, dry_run: bool) -> CorpoActionResult {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("instalador")
        .to_string();
    let title = format!("Instalar complemento ({fname})");
    if dry_run || !cfg!(target_os = "windows") {
        return CorpoActionResult {
            title,
            ok: true,
            detail: format!("[SIMULADO] Ejecutaría instalador silencioso {}", path.display()),
        };
    }

    let lower = fname.to_ascii_lowercase();
    let status = if lower.ends_with(".msi") {
        hidden_command(system_tool("msiexec.exe"))
            .args(["/i", &path.display().to_string(), "/qn", "/norestart"])
            .output()
    } else if lower.contains("adobe") || lower.contains("acrobat") || lower.contains("reader") {
        hidden_command(path)
            .args(["/sAll", "/rs", "/rps", "/msi", "EULA_ACCEPT=YES"])
            .output()
    } else {
        // Inno Setup / doPDF standard silent flags
        hidden_command(path)
            .args(["/VERYSILENT", "/NORESTART"])
            .output()
    };

    match status {
        Ok(out) if out.status.success() || out.status.code() == Some(3010) => CorpoActionResult {
            title,
            ok: true,
            detail: "Instalado correctamente.".into(),
        },
        Ok(out) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("Código de salida: {}", out.status.code().unwrap_or(-1)),
        },
        Err(e) => CorpoActionResult {
            title,
            ok: false,
            detail: format!("No se pudo ejecutar {fname}: {e}"),
        },
    }
}

/// Applies all safe Windows-native CORPOSALUD fixes (no ISO or package folder required).
#[cfg(test)]
pub fn apply_auto_fixes(dry_run: bool) -> Vec<CorpoActionResult> {
    apply_auto_fixes_with_log(dry_run, |_, _, _| {})
}

/// Applies all safe Windows-native CORPOSALUD fixes while streaming progress updates.
pub fn apply_auto_fixes_with_log<F: FnMut(usize, usize, &str)>(
    dry_run: bool,
    mut on_progress: F,
) -> Vec<CorpoActionResult> {
    let mut results = Vec::new();
    let total = 7usize;
    let mut done = 0usize;

    let report_res = |res: CorpoActionResult,
                          results: &mut Vec<CorpoActionResult>,
                          done: &mut usize,
                          on_progress: &mut F| {
        *done += 1;
        let tag = if res.ok { "[OK]" } else { "[ERROR]" };
        on_progress(*done, total, &format!("{tag} {} — {}", res.title, res.detail));
        results.push(res);
    };

    // 1. Enable .NET Framework 3.5 (skip DISM instantly if already installed)
    on_progress(done, total, "[..] Verificando .NET Framework 3.5...");
    let r = enable_netfx3_if_needed(dry_run);
    report_res(r, &mut results, &mut done, &mut on_progress);

    // 2. System NLS_LANG environment variable
    on_progress(done, total, "[..] Configurando variable de sistema NLS_LANG...");
    let env_entry = RegistryEntry {
        path: ENV_REG_PATH,
        name: "NLS_LANG",
        value: EXPECTED_NLS_LANG,
        value_type: RegValueType::String,
    };
    let r = match apply_registry(&env_entry, dry_run) {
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
    };
    report_res(r, &mut results, &mut done, &mut on_progress);

    // 3. Oracle WOW6432Node NLS_LANG (auto-discovers all Oracle home keys)
    on_progress(done, total, "[..] Verificando NLS_LANG en registro Oracle...");
    let r = ensure_oracle_reg_nls_lang(dry_run);
    report_res(r, &mut results, &mut done, &mut on_progress);

    // 4. Neutralize ociw32.dll -> ociw32.dll.bak in detected Centura folders
    on_progress(done, total, "[..] Revisando conflicto ociw32.dll...");
    let r = neutralize_oci32(dry_run);
    report_res(r, &mut results, &mut done, &mut on_progress);

    // 5. SMB 1.0/CIFS Client + Server enabled & auto-removal disabled (skip enable if already active)
    on_progress(done, total, "[..] Verificando SMB 1.0/CIFS (Cliente y Servidor)...");
    let r = enable_smb1_if_needed(dry_run);
    report_res(r, &mut results, &mut done, &mut on_progress);

    on_progress(done, total, "[..] Desactivando eliminación automática de SMB 1.0...");
    let r = run_dism_feature(
        "Desactivar eliminación automática SMB 1.0",
        &[
            "/online",
            "/disable-feature",
            "/featurename:SMB1Protocol-Deprecation",
            "/norestart",
        ],
        dry_run,
    );
    report_res(r, &mut results, &mut done, &mut on_progress);

    // 6. Regional format (Venezuela / LatAm: dd/MM/yyyy, decimal ",", miles ".")
    on_progress(done, total, "[..] Ajustando formato regional (dd/MM/yyyy, coma decimal)...");
    let r = apply_regional_format(dry_run);
    report_res(r, &mut results, &mut done, &mut on_progress);

    results
}

fn is_netfx3_installed() -> bool {
    reg_query_value(
        r"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5",
        "Install",
    )
    .map(|v| v == "0x1" || v == "1")
    .unwrap_or(false)
}

fn is_smb1_enabled() -> bool {
    reg_query_value(r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
        .as_deref()
        .map(|v| v != "0x4" && v != "4")
        .unwrap_or(false)
}

fn enable_netfx3_if_needed(dry_run: bool) -> CorpoActionResult {
    if !dry_run && cfg!(target_os = "windows") && is_netfx3_installed() {
        return CorpoActionResult {
            title: "Activar .NET Framework 3.5".into(),
            ok: true,
            detail: "Ya está instalado y activo (se omitió DISM).".into(),
        };
    }
    run_dism_feature(
        "Activar .NET Framework 3.5",
        &["/online", "/enable-feature", "/featurename:NetFx3", "/all", "/norestart"],
        dry_run,
    )
}

fn enable_smb1_if_needed(dry_run: bool) -> CorpoActionResult {
    if !dry_run && cfg!(target_os = "windows") && is_smb1_enabled() {
        return CorpoActionResult {
            title: "Activar SMB 1.0/CIFS (Cliente y Servidor)".into(),
            ok: true,
            detail: "SMB 1.0 ya está habilitado (se omitió DISM).".into(),
        };
    }
    run_dism_feature(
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
    )
}

fn apply_regional_format(dry_run: bool) -> CorpoActionResult {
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
    CorpoActionResult {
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

fn is_valid_oracle_home(home: &str) -> bool {
    let bin = PathBuf::from(home).join("bin");
    find_file_ci(&bin, &["ociw32.dll", "oraclient10.dll"]).is_some()
}

fn detect_oracle_home() -> Option<String> {
    for reg_path in detect_oracle_reg_keys() {
        if let Some(val) = reg_query_value(&reg_path, "ORACLE_HOME") {
            if !val.is_empty() && is_valid_oracle_home(&val) {
                return Some(val);
            }
        }
    }
    if is_valid_oracle_home(DEFAULT_ORACLE_HOME) {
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
        }
    } else {
        CorpoCheck {
            title: ".NET Framework 3.5 (2.0 / 3.0)",
            status: CheckStatus::Missing,
            detail: "No está habilitado (requerido antes de Oracle 10g).".into(),
            recommendation: "Presiona A (Auto-configurar) para activarlo con DISM.".into(),
            auto_fixable: true,
        }
    }
}

fn check_oracle_client(oracle_home: Option<&str>) -> CorpoCheck {
    if let Some(home) = oracle_home {
        CorpoCheck {
            title: "Oracle 10g Client (Administrador)",
            status: CheckStatus::Ok,
            detail: format!("Detectado en {home} (bin\\ociw32.dll verificado)."),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: false,
        }
    } else if Path::new(DEFAULT_ORACLE_HOME).exists() {
        CorpoCheck {
            title: "Oracle 10g Client (Administrador)",
            status: CheckStatus::Conflict,
            detail: format!("Instalación incompleta en {DEFAULT_ORACLE_HOME} (falta bin\\ociw32.dll)."),
            recommendation: "Presiona D para limpiar la instalación incompleta y reinstalar Oracle 10g completo.".into(),
            auto_fixable: false,
        }
    } else {
        CorpoCheck {
            title: "Oracle 10g Client (Administrador)",
            status: CheckStatus::Missing,
            detail: format!("No encontrado en {DEFAULT_ORACLE_HOME} ni en registro."),
            recommendation: "Presiona D (Desplegar Zero-Touch) para instalar Oracle 10g Client desde la ISO.".into(),
            auto_fixable: false,
        }
    }
}

fn check_tnsnames(oracle_home: Option<&str>) -> CorpoCheck {
    let Some(home) = oracle_home else {
        return CorpoCheck {
            title: "Archivo tnsnames.ora",
            status: CheckStatus::Missing,
            detail: "Oracle 10g aún no está instalado.".into(),
            recommendation: "Instala Oracle 10g y luego copia tnsnames.ora en NETWORK\\ADMIN.".into(),
            auto_fixable: false,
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
                recommendation: "Sin acción requerida (reemplázalo manualmente solo si cambia el servidor).".into(),
                auto_fixable: false,
            };
        }
    }

    CorpoCheck {
        title: "Archivo tnsnames.ora",
        status: CheckStatus::Missing,
        detail: format!("No encontrado o vacío en {}", admin_dir.display()),
        recommendation: "Copia tnsnames.ora desde SQL Y TNSNAME hacia NETWORK\\ADMIN.".into(),
        auto_fixable: false,
    }
}

fn check_nls_lang(oracle_installed: bool) -> CorpoCheck {
    let env_val = reg_query_value(ENV_REG_PATH, "NLS_LANG");
    let ora_keys = detect_oracle_reg_keys();
    let ora_val = ora_keys
        .iter()
        .find_map(|k| reg_query_value(k, "NLS_LANG"))
        .or_else(|| reg_query_value(ORACLE_WOW64_REG_PATH, "NLS_LANG"))
        .or_else(|| reg_query_value(ORACLE_NATIVE_REG_PATH, "NLS_LANG"));

    let env_ok = env_val.as_deref() == Some(EXPECTED_NLS_LANG);
    let ora_ok = !oracle_installed
        || (!ora_keys.is_empty()
            && ora_keys
                .iter()
                .all(|k| reg_query_value(k, "NLS_LANG").as_deref() == Some(EXPECTED_NLS_LANG)))
        || ora_val.as_deref() == Some(EXPECTED_NLS_LANG);

    if env_ok && ora_ok {
        CorpoCheck {
            title: "NLS_LANG (Sistema + WOW6432Node)",
            status: CheckStatus::Ok,
            detail: format!("Correcto: {EXPECTED_NLS_LANG}"),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: true,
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
        }
    }
}

fn check_centura_runtime_dlls(centura_dirs: &[String]) -> CorpoCheck {
    const REQUIRED_DLLS: &[&str] = &[
        "msvcp50.dll",
        "msvcp60.dll",
        "ctl3d32.dll",
        "mfc42.dll",
        "msvcirt.dll",
        "msvcrt40.dll",
    ];
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if Path::new(r"C:\Windows\SysWOW64").is_dir() {
        search_dirs.push(PathBuf::from(r"C:\Windows\SysWOW64"));
    }
    search_dirs.push(PathBuf::from(r"C:\Windows\System32"));
    for d in centura_dirs {
        search_dirs.push(PathBuf::from(d));
    }

    let mut missing = Vec::new();
    for dll in REQUIRED_DLLS {
        let found = search_dirs
            .iter()
            .any(|dir| find_file_ci(dir, &[dll]).is_some());
        if !found {
            missing.push(*dll);
        }
    }

    if missing.is_empty() {
        CorpoCheck {
            title: "DLLs runtime Centura (MSVCP50 / VC++)",
            status: CheckStatus::Ok,
            detail: "Todas las DLLs 32-bit de runtime (msvcp50, msvcp60, ctl3d32, VC++) presentes.".into(),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: false,
        }
    } else {
        CorpoCheck {
            title: "DLLs runtime Centura (MSVCP50 / VC++)",
            status: CheckStatus::Missing,
            detail: format!("Faltan en SysWOW64/System32: {}", missing.join(", ")),
            recommendation: "Incluye corposalud_pkg/dlls/ (capturado con capture_corposalud_pkg.ps1) y presiona D.".into(),
            auto_fixable: false,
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
        };
    }
    if find_file_ci(dir, &["sql.ini"]).is_some() {
        CorpoCheck {
            title: "Centura 1.5 (Salud)",
            status: CheckStatus::Ok,
            detail: "Detectado en C:\\Centura con SQL.INI presente.".into(),
            recommendation: "Sin acción requerida.".into(),
            auto_fixable: false,
        }
    } else {
        CorpoCheck {
            title: "Centura 1.5 (Salud)",
            status: CheckStatus::Warning,
            detail: "Carpeta C:\\Centura detectada, pero falta SQL.INI.".into(),
            recommendation: "Copia SQL.INI desde SQL Y TNSNAME hacia la carpeta de Centura.".into(),
            auto_fixable: false,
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
        };
    };

    if find_file_ci(Path::new(path_str), &["sql.ini"]).is_some() {
        CorpoCheck {
            title: "Centura 2.1 (ADM / RRHH)",
            status: CheckStatus::Ok,
            detail: format!("Detectado en {path_str} con SQL.INI presente."),
            recommendation: "Recuerda que en 2.1 son obligatorios PTF4 y Deploy.".into(),
            auto_fixable: false,
        }
    } else {
        CorpoCheck {
            title: "Centura 2.1 (ADM / RRHH)",
            status: CheckStatus::Warning,
            detail: format!("Carpeta {path_str} detectada, pero falta SQL.INI."),
            recommendation: "Copia SQL.INI desde SQL Y TNSNAME hacia la carpeta de Centura.".into(),
            auto_fixable: false,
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
        }
    } else {
        CorpoCheck {
            title: "Conflicto ociw32.dll (OCI32)",
            status: CheckStatus::Conflict,
            detail: format!("Presente en: {} (causa fallos de conexión Oracle).", found.join(", ")),
            recommendation: "Presiona A para renombrarlo a ociw32.dll.bak de forma segura.".into(),
            auto_fixable: true,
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
        }
    } else {
        CorpoCheck {
            title: "SMB 1.0 / CIFS (Conexión Samba)",
            status: CheckStatus::Missing,
            detail: "SMB 1.0 deshabilitado (puede impedir entrar al servidor Samba).".into(),
            recommendation: "Presiona A para activar Cliente/Servidor SMB 1.0 y desactivar auto-eliminación.".into(),
            auto_fixable: true,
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
        }
    } else {
        CorpoCheck {
            title: "Configuración regional (es-VE / LatAm)",
            status: CheckStatus::Warning,
            detail: format!("Locale: {locale} | Fecha: '{date}' | Decimal: '{dec}' (esperado dd/MM/yyyy y ',')"),
            recommendation: "Presiona A para ajustar fecha dd/MM/yyyy y separador decimal ','.".into(),
            auto_fixable: true,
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
        }
    } else {
        CorpoCheck {
            title: "Red hacia servidor (10.34.0.1)",
            status: CheckStatus::Warning,
            detail: format!("Sin respuesta en {ip} (puertos 445 y 1521, timeout 800ms)."),
            recommendation: "Verifica que la PC esté conectada a la red interna de CORPOSALUD.".into(),
            auto_fixable: false,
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

fn simulated_report() -> CorpoReport {
    CorpoReport {
        oracle_home: Some(DEFAULT_ORACLE_HOME.into()),
        centura_dirs: vec![CENTURA_15_DIR.into(), CENTURA_21_DIR_X64.into()],
        package: detect_package(),
        checks: vec![
            CorpoCheck {
                title: ".NET Framework 3.5 (2.0 / 3.0)",
                status: CheckStatus::Ok,
                detail: "[Simulado] Instalado y activo.".into(),
                recommendation: "Sin acción requerida.".into(),
                auto_fixable: true,
            },
            CorpoCheck {
                title: "Oracle 10g Client (Administrador)",
                status: CheckStatus::Ok,
                detail: format!("[Simulado] Detectado en {DEFAULT_ORACLE_HOME}"),
                recommendation: "Verifica instalación tipo Administrador.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "Archivo tnsnames.ora",
                status: CheckStatus::Missing,
                detail: "[Simulado] No encontrado en NETWORK\\ADMIN.".into(),
                recommendation: "Copia tnsnames.ora desde SQL Y TNSNAME hacia NETWORK\\ADMIN.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "NLS_LANG (Sistema + WOW6432Node)",
                status: CheckStatus::Conflict,
                detail: "[Simulado] Sistema: NO DEFINIDA | WOW6432Node: AMERICAN_AMERICA.WE8MSWIN1252".into(),
                recommendation: "Presiona A para corregir automáticamente a LATIN AMERICAN SPANISH_AMERICA.WE8ISO8859P1.".into(),
                auto_fixable: true,
            },
            CorpoCheck {
                title: "Centura 1.5 (Salud)",
                status: CheckStatus::Ok,
                detail: "[Simulado] C:\\Centura con SQL.INI presente.".into(),
                recommendation: "Sin acción requerida.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "Centura 2.1 (ADM / RRHH)",
                status: CheckStatus::Warning,
                detail: "[Simulado] C:\\Program Files (x86)\\Centura sin SQL.INI.".into(),
                recommendation: "Copia SQL.INI desde SQL Y TNSNAME hacia la carpeta de Centura.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "DLLs runtime Centura (MSVCP50 / VC++)",
                status: CheckStatus::Missing,
                detail: "[Simulado] Faltan en SysWOW64/System32: msvcp50.dll".into(),
                recommendation: "Incluye corposalud_pkg/dlls/ y presiona D.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "Conflicto ociw32.dll (OCI32)",
                status: CheckStatus::Conflict,
                detail: "[Simulado] Encontrado C:\\Centura\\ociw32.dll (bloquea conexión Oracle).".into(),
                recommendation: "Presiona A para renombrarlo a ociw32.dll.bak.".into(),
                auto_fixable: true,
            },
            CorpoCheck {
                title: "SMB 1.0 / CIFS (Conexión Samba)",
                status: CheckStatus::Missing,
                detail: "[Simulado] SMB 1.0 deshabilitado en Windows 10.".into(),
                recommendation: "Presiona A para activar SMB 1.0 y desactivar auto-eliminación.".into(),
                auto_fixable: true,
            },
            CorpoCheck {
                title: "Configuración regional (es-VE / LatAm)",
                status: CheckStatus::Warning,
                detail: "[Simulado] Fecha: 'M/d/yyyy' | Decimal: '.'".into(),
                recommendation: "Presiona A para ajustar a dd/MM/yyyy y coma decimal.".into(),
                auto_fixable: true,
            },
            CorpoCheck {
                title: "Complementarios (doPDF + Adobe Reader)",
                status: CheckStatus::Missing,
                detail: "[Simulado] doPDF: FALTA | Adobe Reader: OK".into(),
                recommendation: "Instalar doPDF (Softland) manualmente.".into(),
                auto_fixable: false,
            },
            CorpoCheck {
                title: "Red hacia servidor (10.34.0.1)",
                status: CheckStatus::Warning,
                detail: "[Simulado] Modo simulación: prueba TCP desactivada.".into(),
                recommendation: "En Windows real verifica alcance a 10.34.0.1:445 y :1521.".into(),
                auto_fixable: false,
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
        assert_eq!(report.checks.len(), 12);
        assert!(report.issue_count() > 0);
        let prompt = report.to_ai_prompt();
        assert!(prompt.contains("CORPOSALUD"));
        assert!(prompt.contains("sin inventar otros errores"));

        let fixes = apply_auto_fixes(true);
        assert!(fixes.len() >= 6);
        assert!(fixes.iter().all(|r| r.ok));
    }

    #[test]
    fn parses_oracle_registry_subkeys_cleanly() {
        let sample = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\ORACLE\r\n    inst_loc    REG_SZ    C:\\Program Files\\Oracle\\Inventory\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\ORACLE\\KEY_OraClient10g_home1\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\ORACLE\\KEY_OraClient10g_home2\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\ORACLE\\ODP.NET\r\n";
        let keys = parse_oracle_subkeys(sample);
        assert_eq!(
            keys,
            vec![
                r"HKLM\SOFTWARE\WOW6432Node\ORACLE\KEY_OraClient10g_home1",
                r"HKLM\SOFTWARE\WOW6432Node\ORACLE\KEY_OraClient10g_home2",
            ]
        );
    }

    #[test]
    fn dry_run_zero_touch_deploy_runs_all_steps_cleanly() {
        let pkg = CorpoPackageInfo {
            root: PathBuf::from("/tmp/fake_pkg"),
            oracle_zip: Some(PathBuf::from("/tmp/fake_pkg/oracle_10g.zip")),
            oracle_iso: None,
            centura_15_zip: Some(PathBuf::from("/tmp/fake_pkg/centura_15.zip")),
            centura_21_zip: Some(PathBuf::from("/tmp/fake_pkg/centura_21.zip")),
            tnsnames: Some(PathBuf::from("/tmp/fake_pkg/config/tnsnames.ora")),
            sql_ini_15: Some(PathBuf::from("/tmp/fake_pkg/config/SQL_15.INI")),
            sql_ini_21: Some(PathBuf::from("/tmp/fake_pkg/config/SQL_21.INI")),
            reg_files: vec![PathBuf::from("/tmp/fake_pkg/reg/centura_hkcu.reg")],
            font_files: vec![
                PathBuf::from("/tmp/fake_pkg/fonts/BOD_CR.TTF"),
                PathBuf::from("/tmp/fake_pkg/fonts/barcoding.ttf"),
            ],
            dll_files: vec![
                PathBuf::from("/tmp/fake_pkg/dlls/msvcp50.dll"),
                PathBuf::from("/tmp/fake_pkg/dlls/ctl3d32.dll"),
            ],
            extra_installers: vec![],
        };
        assert!(pkg.summary_line().contains("Oracle 10g ZIP"));
        assert!(pkg.summary_line().contains("Centura 1.5"));
        assert!(pkg.summary_line().contains("Centura 2.1"));
        assert!(pkg.summary_line().contains("2 fuentes"));
        assert!(pkg.summary_line().contains("2 DLLs"));

        let res = deploy_zero_touch_package(&pkg, true);
        assert!(res.len() >= 14);
        assert!(res.iter().all(|r| r.ok));

        // Selective deploy: only Oracle + DLLs, skipping .NET 3.5, SMB1, Centura
        let mut partial = DeployOptions::all_for_package(&pkg);
        partial.centura_15 = false;
        partial.centura_21 = false;
        partial.smb1 = false;
        partial.netfx3 = false;
        partial.fonts_and_reg = false;
        partial.windows_config = false;
        let partial_res = deploy_zero_touch_package_with_options(&pkg, &partial, true, |_, _, _| {});
        assert!(partial_res.iter().any(|r| r.title.contains("Oracle")));
        assert!(partial_res.iter().any(|r| r.title.contains("DLLs")));
        assert!(!partial_res.iter().any(|r| r.title.contains(".NET")));
        assert!(!partial_res.iter().any(|r| r.title.contains("Centura 1.5")));
    }

    #[test]
    fn dry_run_uninstall_runs_all_steps_cleanly() {
        let res = uninstall_corposalud(None, true);
        assert_eq!(res.len(), 9);
        assert!(res.iter().all(|r| r.ok));
        assert!(res.iter().any(|r| r.title.contains("Oracle")));
        assert!(res.iter().any(|r| r.title.contains("Centura 1.5")));
        assert!(res.iter().any(|r| r.title.contains("Centura 2.1")));
        assert!(res.iter().any(|r| r.title.contains("SMB 1.0")));
    }

    #[test]
    fn filters_oracle_and_centura_entries_from_machine_path() {
        let path = r"C:\Windows\System32;C:\Oracle\product\10.1.0\Client_1\bin;C:\Centura;C:\Program Files (x86)\Centura;C:\Tools";
        let (cleaned, removed) =
            filter_corposalud_path_entries(path, Some(r"C:\Oracle\product\10.1.0\Client_1"));
        assert_eq!(removed, 3);
        assert_eq!(cleaned, r"C:\Windows\System32;C:\Tools");
    }
}

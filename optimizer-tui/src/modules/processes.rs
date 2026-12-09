//! Process Explorer + Heuristic Triage + Safe Termination.
//!
//! Uses native Win32 APIs (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`,
//! `K32GetProcessMemoryInfo`, `WinVerifyTrust` with offline flags) so it works on
//! Windows 7 SP1, Windows 10, and Windows 11 (32 & 64 bits) with zero PowerShell or `wmic`.

use crate::modules::gemini;
use crate::modules::virustotal::{self, VtReport, VtStatus};
use crate::utils::sha256;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureState {
    Signed,
    Unsigned,
    Invalid,
    Unavailable,
}

impl SignatureState {
    pub fn label(&self) -> &'static str {
        match self {
            SignatureState::Signed => "Firmado (válido)",
            SignatureState::Unsigned => "Sin firma digital",
            SignatureState::Invalid => "Firma INVÁLIDA / alterada",
            SignatureState::Unavailable => "No accesible (sistema)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Malicious,
    Suspicious,
    Unknown,
    Clean,
    Pending,
    System,
}

impl RiskLevel {
    pub fn badge(&self) -> &'static str {
        match self {
            RiskLevel::Malicious => "[PELIGRO]",
            RiskLevel::Suspicious => "[ALERTA]",
            RiskLevel::Unknown => "[DESCON]",
            RiskLevel::Clean => "[LIMPIO]",
            RiskLevel::Pending => "[PEND]",
            RiskLevel::System => "[SISTEMA]",
        }
    }

    pub fn severity_rank(&self) -> u8 {
        match self {
            RiskLevel::Malicious => 0,
            RiskLevel::Suspicious => 1,
            RiskLevel::Unknown => 2,
            RiskLevel::Pending => 3,
            RiskLevel::Clean => 4,
            RiskLevel::System => 5,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub ram_mb: u64,
    pub signature: SignatureState,
    pub sha256: Option<String>,
    pub heuristic_flags: Vec<String>,
    pub vt: VtStatus,
    pub depth: usize,
    pub parent_name: Option<String>,
    pub is_critical_system: bool,
}

impl ProcessEntry {
    pub fn risk_level(&self) -> RiskLevel {
        if let VtStatus::Checked(rep) = &self.vt {
            if rep.malicious > 0 {
                return RiskLevel::Malicious;
            }
            if rep.suspicious > 0 {
                return RiskLevel::Suspicious;
            }
            if rep.not_found {
                return if !self.heuristic_flags.is_empty()
                    || self.signature == SignatureState::Invalid
                {
                    RiskLevel::Suspicious
                } else {
                    RiskLevel::Unknown
                };
            }
            if !self.heuristic_flags.is_empty() || self.signature == SignatureState::Invalid {
                return RiskLevel::Suspicious;
            }
            return RiskLevel::Clean;
        }

        if self.signature == SignatureState::Invalid || !self.heuristic_flags.is_empty() {
            return RiskLevel::Suspicious;
        }
        if self.exe_path.is_none() {
            return RiskLevel::System;
        }
        if self.signature == SignatureState::Signed {
            return RiskLevel::Clean;
        }
        RiskLevel::Pending
    }

    /// Smart-scan target (Option 1): unsigned/invalid/unavailable-sig binaries or heuristic hits.
    pub fn should_smart_scan(&self) -> bool {
        self.exe_path.is_some()
            && (self.signature != SignatureState::Signed || !self.heuristic_flags.is_empty())
    }

    /// Produces a compact sanitized summary suitable for EMA's Gemini Assistant.
    pub fn to_ai_prompt(&self) -> String {
        let path_str = self.exe_path.as_deref().unwrap_or("<proceso protegido>");
        let hash_str = self.sha256.as_deref().unwrap_or("no calculado");
        let parent_str = self.parent_name.as_deref().unwrap_or("desconocido");

        let vt_str = match &self.vt {
            VtStatus::Checked(r) if r.not_found => {
                "VirusTotal: hash NO encontrado en base pública (404 / desconocido)".to_string()
            }
            VtStatus::Checked(r) => format!(
                "VirusTotal: {}/{} motores maliciosos, {} sospechosos{}",
                r.malicious,
                r.total_engines,
                r.suspicious,
                r.threat_label
                    .as_deref()
                    .map(|l| format!(" (amenaza: {l})"))
                    .unwrap_or_default()
            ),
            VtStatus::Error(e) => format!("VirusTotal: error ({e})"),
            _ => "VirusTotal: aún no consultado".to_string(),
        };

        let flags_str = if self.heuristic_flags.is_empty() {
            "Ninguna".to_string()
        } else {
            self.heuristic_flags.join(" | ")
        };

        let raw = format!(
            "Análisis de proceso sospechoso en EMA:\n\
             - Proceso: {} (PID {}, Padre: {} [PPID {}])\n\
             - Ruta: {}\n\
             - Firma digital: {}\n\
             - SHA-256: {}\n\
             - RAM: {} MB\n\
             - Alertas locales: {}\n\
             - {}\n\
             Explica si este proceso es legítimo o posible malware, cómo verificar su persistencia (inicio/tareas/servicios) y dame pasos seguros para eliminarlo.",
            self.name,
            self.pid,
            parent_str,
            self.ppid,
            path_str,
            self.signature.label(),
            hash_str,
            self.ram_mb,
            flags_str,
            vt_str
        );
        gemini::sanitize_text(&raw)
    }
}

const SYSTEM32_MASQUERADE_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "rundll32.exe",
    "conhost.exe",
];

const CRITICAL_SYSTEM_NAMES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
];

/// Runs offline heuristics to flag invalid signatures, system-name masquerading, and risky folders.
pub fn analyze_heuristics(
    name: &str,
    exe_path: Option<&str>,
    sig: SignatureState,
) -> Vec<String> {
    let mut flags = Vec::new();
    if sig == SignatureState::Invalid {
        flags.push("Firma digital inválida o alterada".into());
    }

    let Some(raw_path) = exe_path else {
        return flags;
    };
    let name_l = name.to_lowercase();
    let path_l = raw_path.replace('/', "\\").to_lowercase();

    if SYSTEM32_MASQUERADE_NAMES.contains(&name_l.as_str()) {
        let in_sys = path_l.contains(r"\windows\system32\")
            || path_l.contains(r"\windows\syswow64\");
        if !in_sys {
            flags.push(format!(
                "Posible suplantación: '{name}' ejecutándose fuera de System32/SysWOW64"
            ));
        }
    } else if name_l == "explorer.exe" && !path_l.ends_with(r"\windows\explorer.exe") {
        flags.push("Posible suplantación: 'explorer.exe' fuera de C:\\Windows".into());
    }

    if sig != SignatureState::Signed {
        if path_l.contains(r"\appdata\local\temp\") || path_l.contains(r"\windows\temp\") {
            flags.push("Binario sin firma ejecutándose desde carpeta Temp".into());
        } else if path_l.contains(r"\users\public\") {
            flags.push("Binario sin firma ejecutándose desde Usuarios\\Público".into());
        } else if path_l.contains(r"\programdata\") {
            flags.push("Binario sin firma ejecutándose desde ProgramData".into());
        } else if path_l.contains(r"\appdata\roaming\") || path_l.contains(r"\appdata\local\") {
            flags.push("Binario sin firma ejecutándose desde AppData".into());
        }
    }

    flags
}

/// Returns true for core Windows kernel/session processes that must never be killed.
/// Masquerading processes with system names outside System32 are NOT protected.
pub fn is_protected_system_process(pid: u32, name: &str, exe_path: Option<&str>) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let name_l = name.to_lowercase();
    if !CRITICAL_SYSTEM_NAMES.contains(&name_l.as_str()) {
        return false;
    }
    match exe_path {
        None => true,
        Some(p) => p.replace('/', "\\").to_lowercase().contains(r"\windows\system32\"),
    }
}

/// Links processes into a parent->child DFS tree, safely handling orphan roots and PID reuse cycles.
pub fn build_process_tree(mut entries: Vec<ProcessEntry>) -> Vec<ProcessEntry> {
    if entries.is_empty() {
        return entries;
    }

    let mut by_pid: HashMap<u32, ProcessEntry> = HashMap::with_capacity(entries.len());
    for entry in entries.drain(..) {
        by_pid.insert(entry.pid, entry);
    }

    let existing_pids: HashSet<u32> = by_pid.keys().copied().collect();
    let names_by_pid: HashMap<u32, String> = by_pid
        .iter()
        .map(|(&pid, e)| (pid, e.name.clone()))
        .collect();

    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut roots: Vec<u32> = Vec::new();

    for (&pid, entry) in &by_pid {
        if entry.ppid != pid && existing_pids.contains(&entry.ppid) {
            children.entry(entry.ppid).or_default().push(pid);
        } else {
            roots.push(pid);
        }
    }

    roots.sort_unstable();
    for list in children.values_mut() {
        list.sort_unstable();
    }

    let mut ordered = Vec::with_capacity(by_pid.len());
    let mut visited = HashSet::with_capacity(by_pid.len());

    fn visit(
        pid: u32,
        depth: usize,
        parent_name: Option<String>,
        by_pid: &mut HashMap<u32, ProcessEntry>,
        children: &HashMap<u32, Vec<u32>>,
        visited: &mut HashSet<u32>,
        ordered: &mut Vec<ProcessEntry>,
    ) {
        if !visited.insert(pid) {
            return;
        }
        if let Some(mut entry) = by_pid.remove(&pid) {
            entry.depth = depth;
            entry.parent_name = parent_name;
            let my_name = entry.name.clone();
            ordered.push(entry);

            if let Some(kids) = children.get(&pid) {
                for &kid in kids {
                    visit(
                        kid,
                        depth + 1,
                        Some(my_name.clone()),
                        by_pid,
                        children,
                        visited,
                        ordered,
                    );
                }
            }
        }
    }

    for root in roots {
        let p_name = by_pid
            .get(&root)
            .and_then(|e| names_by_pid.get(&e.ppid).cloned());
        visit(
            root,
            0,
            p_name,
            &mut by_pid,
            &children,
            &mut visited,
            &mut ordered,
        );
    }

    // Any remaining nodes formed a cycle via PID reuse: emit them as top-level nodes.
    let mut leftovers: Vec<u32> = by_pid.keys().copied().collect();
    leftovers.sort_unstable();
    for pid in leftovers {
        visit(
            pid,
            0,
            None,
            &mut by_pid,
            &children,
            &mut visited,
            &mut ordered,
        );
    }

    ordered
}

/// Enumerates active processes, digital signatures, local heuristics, and smart-scan SHA-256 hashes.
pub fn collect_processes(dry_run: bool) -> Vec<ProcessEntry> {
    let cache = virustotal::load_cache();
    let now = crate::utils::audit::now_unix();

    let mut entries = if dry_run || !cfg!(target_os = "windows") {
        simulated_processes()
    } else {
        #[cfg(windows)]
        {
            collect_windows_processes(&cache, now)
        }
        #[cfg(not(windows))]
        {
            simulated_processes()
        }
    };

    // Ensure dry-run / simulated entries also reflect cached VT hits and local heuristics.
    for entry in &mut entries {
        if entry.heuristic_flags.is_empty() {
            entry.heuristic_flags =
                analyze_heuristics(&entry.name, entry.exe_path.as_deref(), entry.signature);
        }
        entry.is_critical_system =
            is_protected_system_process(entry.pid, &entry.name, entry.exe_path.as_deref());
        if let Some(hash) = &entry.sha256 {
            if let Some(cached) = virustotal::get_cached(&cache, hash, now) {
                entry.vt = VtStatus::Checked(cached);
            }
        }
    }

    build_process_tree(entries)
}

/// Terminates a process after verifying it is not a protected core Windows process.
pub fn terminate_process(entry: &ProcessEntry, dry_run: bool) -> Result<String, String> {
    if entry.is_critical_system {
        return Err(format!(
            "Bloqueado: '{}' (PID {}) es un proceso crítico del sistema y no debe cerrarse.",
            entry.name, entry.pid
        ));
    }

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!(
            "[SIMULADO] Proceso '{}' (PID {}) terminado.",
            entry.name, entry.pid
        ));
    }

    #[cfg(windows)]
    {
        terminate_windows_process(entry)
    }
    #[cfg(not(windows))]
    {
        Ok(format!(
            "[SIMULADO] Proceso '{}' (PID {}) terminado.",
            entry.name, entry.pid
        ))
    }
}

/// Helper used by single-file VT lookups to populate `sha256` on demand.
pub fn compute_file_hash(path: &str) -> Result<String, String> {
    sha256::hash_file(Path::new(path))
}

#[allow(dead_code)]
fn apply_cached_vt(
    entry: &mut ProcessEntry,
    cache: &HashMap<String, VtReport>,
    now: u64,
) {
    if let Some(hash) = &entry.sha256 {
        if let Some(rep) = virustotal::get_cached(cache, hash, now) {
            entry.vt = VtStatus::Checked(rep);
        }
    }
}

fn simulated_processes() -> Vec<ProcessEntry> {
    let raw = vec![
        (4, 0, "System", None, 12, SignatureState::Unavailable, None),
        (
            512,
            4,
            "wininit.exe",
            Some(r"C:\Windows\System32\wininit.exe"),
            6,
            SignatureState::Signed,
            Some("1111111111111111111111111111111111111111111111111111111111111111"),
        ),
        (
            620,
            512,
            "services.exe",
            Some(r"C:\Windows\System32\services.exe"),
            14,
            SignatureState::Signed,
            Some("2222222222222222222222222222222222222222222222222222222222222222"),
        ),
        (
            744,
            620,
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            38,
            SignatureState::Signed,
            Some("3333333333333333333333333333333333333333333333333333333333333333"),
        ),
        (
            1840,
            4,
            "explorer.exe",
            Some(r"C:\Windows\explorer.exe"),
            96,
            SignatureState::Signed,
            Some("4444444444444444444444444444444444444444444444444444444444444444"),
        ),
        (
            2412,
            1840,
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            245,
            SignatureState::Signed,
            Some("5555555555555555555555555555555555555555555555555555555555555555"),
        ),
        (
            2580,
            2412,
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            184,
            SignatureState::Signed,
            Some("5555555555555555555555555555555555555555555555555555555555555555"),
        ),
        (
            3104,
            1840,
            "updater_tmp.exe",
            Some(r"C:\Users\Tecnico\AppData\Local\Temp\updater_tmp.exe"),
            22,
            SignatureState::Unsigned,
            Some("6666666666666666666666666666666666666666666666666666666666666666"),
        ),
        (
            3520,
            620,
            "svchost.exe",
            Some(r"C:\Users\Tecnico\AppData\Roaming\WinSvc\svchost.exe"),
            41,
            SignatureState::Unsigned,
            Some("7777777777777777777777777777777777777777777777777777777777777777"),
        ),
        (
            4112,
            1840,
            "crack_patch.exe",
            Some(r"C:\Users\Public\Downloads\crack_patch.exe"),
            19,
            SignatureState::Unsigned,
            Some("8888888888888888888888888888888888888888888888888888888888888888"),
        ),
        (
            4890,
            1840,
            "ema.exe",
            Some(r"C:\Tools\ema.exe"),
            11,
            SignatureState::Unsigned,
            Some("9999999999999999999999999999999999999999999999999999999999999999"),
        ),
    ];

    raw.into_iter()
        .map(|(pid, ppid, name, exe_path, ram_mb, signature, hash)| ProcessEntry {
            pid,
            ppid,
            name: name.to_string(),
            exe_path: exe_path.map(|s| s.to_string()),
            ram_mb,
            signature,
            sha256: hash.map(|s| s.to_string()),
            heuristic_flags: analyze_heuristics(name, exe_path, signature),
            vt: if exe_path.is_none() {
                VtStatus::SkippedSystem
            } else {
                VtStatus::NotChecked
            },
            depth: 0,
            parent_name: None,
            is_critical_system: is_protected_system_process(pid, name, exe_path),
        })
        .collect()
}

#[cfg(windows)]
fn collect_windows_processes(
    cache: &HashMap<String, VtReport>,
    now: u64,
) -> Vec<ProcessEntry> {
    use std::ffi::c_void;
    use std::mem;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    type GetProcessMemoryInfoFn =
        unsafe extern "system" fn(*mut c_void, *mut ProcessMemoryCounters, u32) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    // Resolve K32GetProcessMemoryInfo (kernel32 on Win7+) with fallback to psapi.dll.
    let mut psapi_module: *mut c_void = std::ptr::null_mut();
    let get_mem_info: Option<GetProcessMemoryInfoFn> = unsafe {
        let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let k32 = LoadLibraryW(k32_name.as_ptr());
        let ptr = if !k32.is_null() {
            let p = GetProcAddress(k32, b"K32GetProcessMemoryInfo\0".as_ptr());
            FreeLibrary(k32);
            p
        } else {
            std::ptr::null()
        };

        if !ptr.is_null() {
            Some(mem::transmute(ptr))
        } else {
            let psapi_name: Vec<u16> = "psapi.dll\0".encode_utf16().collect();
            psapi_module = LoadLibraryW(psapi_name.as_ptr());
            if !psapi_module.is_null() {
                let p = GetProcAddress(psapi_module, b"GetProcessMemoryInfo\0".as_ptr());
                if !p.is_null() {
                    Some(mem::transmute(p))
                } else {
                    None
                }
            } else {
                None
            }
        }
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        if !psapi_module.is_null() {
            unsafe { FreeLibrary(psapi_module) };
        }
        return Vec::new();
    }

    let mut pe: ProcessEntry32W = unsafe { mem::zeroed() };
    pe.dw_size = mem::size_of::<ProcessEntry32W>() as u32;

    let mut raw_list = Vec::new();
    let mut ok = unsafe { Process32FirstW(snapshot, &mut pe) } != 0;
    while ok {
        let end = pe
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(pe.sz_exe_file.len());
        let name = String::from_utf16_lossy(&pe.sz_exe_file[..end]);
        let pid = pe.th32_process_id;
        let ppid = pe.th32_parent_process_id;

        let mut exe_path: Option<String> = None;
        let mut ram_mb: u64 = 0;

        if pid > 4 {
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !handle.is_null() {
                let mut path_buf = [0u16; 1024];
                let mut len = path_buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut len) }
                    != 0
                    && len > 0
                {
                    exe_path = Some(String::from_utf16_lossy(&path_buf[..len as usize]));
                }

                if let Some(mem_fn) = get_mem_info {
                    let mut pmc: ProcessMemoryCounters = unsafe { mem::zeroed() };
                    pmc.cb = mem::size_of::<ProcessMemoryCounters>() as u32;
                    if unsafe { mem_fn(handle, &mut pmc, pmc.cb) } != 0 {
                        ram_mb = (pmc.working_set_size as u64) / (1024 * 1024);
                    }
                }

                unsafe { CloseHandle(handle) };
            }
        }

        raw_list.push((pid, ppid, name, exe_path, ram_mb));
        pe.dw_size = mem::size_of::<ProcessEntry32W>() as u32;
        ok = unsafe { Process32NextW(snapshot, &mut pe) } != 0;
    }

    unsafe { CloseHandle(snapshot) };
    if !psapi_module.is_null() {
        unsafe { FreeLibrary(psapi_module) };
    }

    // Deduplicate Authenticode signature checks and smart-scan SHA-256 hashes by lowercase path.
    let mut sig_cache: HashMap<String, SignatureState> = HashMap::new();
    let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();
    let wintrust = WinTrustVerifier::load();

    let mut entries = Vec::with_capacity(raw_list.len());
    for (pid, ppid, name, exe_path, ram_mb) in raw_list {
        let signature = match &exe_path {
            None => SignatureState::Unavailable,
            Some(path) => {
                let key = path.to_lowercase();
                if let Some(&cached_sig) = sig_cache.get(&key) {
                    cached_sig
                } else {
                    let computed = wintrust
                        .as_ref()
                        .map(|wt| wt.verify_file(path))
                        .unwrap_or(SignatureState::Unavailable);
                    sig_cache.insert(key, computed);
                    computed
                }
            }
        };

        let heuristic_flags = analyze_heuristics(&name, exe_path.as_deref(), signature);
        let is_critical_system = is_protected_system_process(pid, &name, exe_path.as_deref());

        let mut entry = ProcessEntry {
            pid,
            ppid,
            name,
            exe_path,
            ram_mb,
            signature,
            sha256: None,
            heuristic_flags,
            vt: VtStatus::NotChecked,
            depth: 0,
            parent_name: None,
            is_critical_system,
        };

        if entry.exe_path.is_none() {
            entry.vt = VtStatus::SkippedSystem;
        } else if entry.should_smart_scan() {
            let digest = entry.exe_path.as_ref().and_then(|path| {
                let key = path.to_lowercase();
                hash_cache
                    .entry(key)
                    .or_insert_with(|| sha256::hash_file(Path::new(path)).ok())
                    .clone()
            });
            entry.sha256 = digest;
            apply_cached_vt(&mut entry, cache, now);
        }

        entries.push(entry);
    }

    entries
}

#[cfg(windows)]
struct WinTrustVerifier {
    module: *mut std::ffi::c_void,
    verify_fn: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const WinTrustGuid,
        *mut WinTrustData,
    ) -> i32,
    free_lib_fn: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32,
}

#[cfg(windows)]
#[repr(C)]
struct WinTrustGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(windows)]
#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: *mut std::ffi::c_void,
    pg_known_subject: *const WinTrustGuid,
}

#[cfg(windows)]
#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut std::ffi::c_void,
    p_sip_client_data: *mut std::ffi::c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_file: *mut WinTrustFileInfo,
    dw_state_action: u32,
    h_wt_state_data: *mut std::ffi::c_void,
    pwsz_url_reference: *const u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
}

#[cfg(windows)]
impl WinTrustVerifier {
    fn load() -> Option<Self> {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
            fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        }

        let dll: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let proc_ptr = unsafe { GetProcAddress(module, b"WinVerifyTrust\0".as_ptr()) };
        if proc_ptr.is_null() {
            unsafe { FreeLibrary(module) };
            return None;
        }
        Some(Self {
            module,
            verify_fn: unsafe { std::mem::transmute(proc_ptr) },
            free_lib_fn: FreeLibrary,
        })
    }

    fn verify_file(&self, path: &str) -> SignatureState {
        use std::ffi::c_void;
        use std::mem;

        const WTD_UI_NONE: u32 = 2;
        const WTD_REVOKE_NONE: u32 = 0;
        const WTD_CHOICE_FILE: u32 = 1;
        const WTD_STATEACTION_VERIFY: u32 = 1;
        const WTD_STATEACTION_CLOSE: u32 = 2;
        const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
        const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
        const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

        // WINTRUST_ACTION_GENERIC_VERIFY_V2
        let action = WinTrustGuid {
            data1: 0x00AA_C56B,
            data2: 0xCD44,
            data3: 0x11D0,
            data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
        };

        let mut wide_path: Vec<u16> = path.encode_utf16().collect();
        wide_path.push(0);

        let mut file_info = WinTrustFileInfo {
            cb_struct: mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: wide_path.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null(),
        };

        let mut data = WinTrustData {
            cb_struct: mem::size_of::<WinTrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_FILE,
            p_file: &mut file_info,
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wt_state_data: std::ptr::null_mut(),
            pwsz_url_reference: std::ptr::null(),
            dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dw_ui_context: 0,
        };

        let status = unsafe { (self.verify_fn)(INVALID_HANDLE_VALUE, &action, &mut data) };
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        unsafe {
            (self.verify_fn)(INVALID_HANDLE_VALUE, &action, &mut data);
        }

        const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
        const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003u32 as i32;
        const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001u32 as i32;
        const TRUST_E_ACTION_UNKNOWN: i32 = 0x800B_0002u32 as i32;
        const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010u32 as i32;
        const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004u32 as i32;
        const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111u32 as i32;
        const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109u32 as i32;
        const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026u32 as i32;

        match status {
            0 => SignatureState::Signed,
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => SignatureState::Unsigned,
            TRUST_E_BAD_DIGEST
            | TRUST_E_SUBJECT_NOT_TRUSTED
            | TRUST_E_EXPLICIT_DISTRUST
            | CERT_E_UNTRUSTEDROOT
            | CRYPT_E_SECURITY_SETTINGS => SignatureState::Invalid,
            TRUST_E_PROVIDER_UNKNOWN | TRUST_E_ACTION_UNKNOWN => SignatureState::Unavailable,
            _ => SignatureState::Unsigned,
        }
    }
}

#[cfg(windows)]
impl Drop for WinTrustVerifier {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                (self.free_lib_fn)(self.module);
            }
        }
    }
}

#[cfg(windows)]
fn terminate_windows_process(entry: &ProcessEntry) -> Result<String, String> {
    use crate::utils::registry::system_tool;
    use std::ffi::c_void;
    use std::process::Command;

    const PROCESS_TERMINATE: u32 = 0x0001;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, entry.pid) };
    if !handle.is_null() {
        let ok = unsafe { TerminateProcess(handle, 1) } != 0;
        unsafe { CloseHandle(handle) };
        if ok {
            return Ok(format!(
                "Proceso '{}' (PID {}) terminado correctamente.",
                entry.name, entry.pid
            ));
        }
    }

    let pid_arg = entry.pid.to_string();
    let out = Command::new(system_tool("taskkill.exe"))
        .args(["/F", "/PID", &pid_arg])
        .output()
        .map_err(|e| format!("No se pudo ejecutar taskkill.exe: {e}"))?;

    if out.status.success() {
        Ok(format!(
            "Proceso '{}' (PID {}) terminado mediante taskkill.",
            entry.name, entry.pid
        ))
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !err.is_empty() { err } else { stdout };
        Err(format!(
            "No se pudo terminar '{}' (PID {}): {}",
            entry.name,
            entry.pid,
            if detail.is_empty() { "acceso denegado".into() } else { detail }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(pid: u32, ppid: u32, name: &str, exe_path: Option<&str>, sig: SignatureState) -> ProcessEntry {
        ProcessEntry {
            pid,
            ppid,
            name: name.into(),
            exe_path: exe_path.map(|s| s.into()),
            ram_mb: 10,
            signature: sig,
            sha256: None,
            heuristic_flags: analyze_heuristics(name, exe_path, sig),
            vt: VtStatus::NotChecked,
            depth: 0,
            parent_name: None,
            is_critical_system: is_protected_system_process(pid, name, exe_path),
        }
    }

    #[test]
    fn heuristics_flag_masquerading_and_risky_folders() {
        let legit = analyze_heuristics(
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            SignatureState::Signed,
        );
        assert!(legit.is_empty());

        let fake = analyze_heuristics(
            "svchost.exe",
            Some(r"C:\Users\Admin\AppData\Roaming\svchost.exe"),
            SignatureState::Unsigned,
        );
        assert_eq!(fake.len(), 2);
        assert!(fake[0].contains("suplantación"));
        assert!(fake[1].contains("AppData"));
    }

    #[test]
    fn protection_blocks_real_system_but_allows_masquerading_binary() {
        assert!(is_protected_system_process(4, "System", None));
        assert!(is_protected_system_process(
            500,
            "lsass.exe",
            Some(r"C:\Windows\System32\lsass.exe")
        ));
        assert!(!is_protected_system_process(
            4500,
            "lsass.exe",
            Some(r"C:\Users\Test\AppData\Local\Temp\lsass.exe")
        ));
    }

    #[test]
    fn smart_scan_targets_only_unsigned_or_flagged_binaries() {
        let signed_ok = mk_entry(
            100,
            1,
            "chrome.exe",
            Some(r"C:\Program Files\Chrome\chrome.exe"),
            SignatureState::Signed,
        );
        assert!(!signed_ok.should_smart_scan());

        let unsigned = mk_entry(
            200,
            1,
            "tool.exe",
            Some(r"C:\Tools\tool.exe"),
            SignatureState::Unsigned,
        );
        assert!(unsigned.should_smart_scan());

        let system = mk_entry(4, 0, "System", None, SignatureState::Unavailable);
        assert!(!system.should_smart_scan());
    }

    #[test]
    fn builds_dfs_tree_and_handles_cycles_safely() {
        let entries = vec![
            mk_entry(20, 10, "child.exe", Some(r"C:\a.exe"), SignatureState::Signed),
            mk_entry(10, 1, "parent.exe", Some(r"C:\b.exe"), SignatureState::Signed),
            mk_entry(30, 40, "cycle_a.exe", Some(r"C:\c.exe"), SignatureState::Unsigned),
            mk_entry(40, 30, "cycle_b.exe", Some(r"C:\d.exe"), SignatureState::Unsigned),
        ];
        let tree = build_process_tree(entries);
        assert_eq!(tree.len(), 4);
        assert_eq!(tree[0].pid, 10);
        assert_eq!(tree[0].depth, 0);
        assert_eq!(tree[1].pid, 20);
        assert_eq!(tree[1].depth, 1);
        assert_eq!(tree[1].parent_name.as_deref(), Some("parent.exe"));
    }

    #[test]
    fn simulated_snapshot_contains_smart_scan_and_protected_processes() {
        let list = collect_processes(true);
        assert!(list.len() >= 10);
        let fake_svchost = list
            .iter()
            .find(|p| p.name == "svchost.exe" && p.signature == SignatureState::Unsigned)
            .expect("simulated masquerading svchost");
        assert!(!fake_svchost.is_critical_system);
        assert!(fake_svchost.should_smart_scan());
        assert_eq!(fake_svchost.risk_level(), RiskLevel::Suspicious);
    }
}

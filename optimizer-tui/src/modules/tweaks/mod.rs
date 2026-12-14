pub mod win7;
pub mod win_modern;

use crate::modules::os_detect::WindowsVersion;
use crate::utils::registry::{
    self, RegValueType, RegistryEntry, ServiceAction, TweakAction,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    Safe,
    Moderate,
}

impl Risk {
    pub fn label(&self) -> &'static str {
        match self {
            Risk::Safe => "Seguro",
            Risk::Moderate => "Moderado",
        }
    }
}

/// One-click optimization profiles shown on the home screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Recommended,
    LowEnd,
    Safe,
    Custom,
}

impl Profile {
    pub const ALL: [Profile; 4] = [
        Profile::Recommended,
        Profile::LowEnd,
        Profile::Safe,
        Profile::Custom,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            Profile::Recommended => "Recomendado",
            Profile::LowEnd => "PC Modesta (4 GB / HDD)",
            Profile::Safe => "Básico (extra seguro)",
            Profile::Custom => "Personalizado",
        }
    }

    pub fn summary(&self) -> &'static str {
        match self {
            Profile::Recommended => "PC más rápida y más privacidad.",
            Profile::LowEnd => "Prioriza RAM libre y arranque rápido.",
            Profile::Safe => "Solo los cambios más seguros.",
            Profile::Custom => "Elige cada cambio (técnicos).",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TweakLiveState {
    Applied,
    Partial { applied: usize, total: usize },
    NotApplied,
    NotVerifiable,
}

impl TweakLiveState {
    pub fn detail_label(&self) -> String {
        match self {
            TweakLiveState::Applied => "Aplicado y activo en el sistema".to_string(),
            TweakLiveState::Partial { applied, total } => {
                format!("Parcial ({applied} de {total} ajustes activos — Windows pudo revertir parte)")
            }
            TweakLiveState::NotApplied => "Pendiente (no aplicado en el sistema)".to_string(),
            TweakLiveState::NotVerifiable => "Acción puntual (sin estado persistente)".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Tweak {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub risk: Risk,
    pub reversible: bool,
    pub needs_restart: bool,
    pub in_safe: bool,
    pub in_recommended: bool,
    pub in_low_end: bool,
    pub actions: Vec<TweakAction>,
}

/// Returns only the tweaks compatible with the detected OS.
pub fn catalog_for(os: WindowsVersion) -> Vec<Tweak> {
    match os {
        WindowsVersion::Windows7 => win7::catalog(),
        WindowsVersion::Windows10 => win_modern::catalog(false),
        WindowsVersion::Windows11 | WindowsVersion::Unknown => win_modern::catalog(true),
    }
}

/// Pre-selects tweaks for a profile. Custom starts from the Recommended set.
pub fn default_selection(tweaks: &[Tweak], profile: Profile) -> Vec<bool> {
    tweaks
        .iter()
        .map(|t| match profile {
            Profile::Safe => t.in_safe,
            Profile::LowEnd => t.in_low_end,
            Profile::Recommended | Profile::Custom => t.in_recommended,
        })
        .collect()
}

/// Inspects the live Windows state of a single tweak to verify whether its
/// registry keys, services, and scheduled tasks are currently applied.
pub fn inspect_tweak(tweak: &Tweak, dry_run: bool) -> TweakLiveState {
    let mut verifiable = 0usize;
    let mut applied = 0usize;

    for action in &tweak.actions {
        match action {
            TweakAction::Registry(_) | TweakAction::Service(_) | TweakAction::ScheduledTaskDisable(_) => {
                verifiable += 1;
            }
            TweakAction::Command(_) | TweakAction::CleanTempFiles => {}
        }
    }

    if verifiable == 0 {
        return TweakLiveState::NotVerifiable;
    }

    if dry_run || !cfg!(target_os = "windows") {
        // Deterministic preview for simulation mode / non-Windows development.
        return match tweak.id {
            "telemetry" | "consumer_features" | "delivery_optimization" => TweakLiveState::Applied,
            "telemetry_tasks" => TweakLiveState::Partial {
                applied: verifiable.saturating_sub(1).max(1),
                total: verifiable,
            },
            _ => TweakLiveState::NotApplied,
        };
    }

    for action in &tweak.actions {
        let ok = match action {
            TweakAction::Registry(entry) => registry::check_registry(entry),
            TweakAction::Service(svc) => registry::check_service(svc),
            TweakAction::ScheduledTaskDisable(task) => registry::check_scheduled_task_disabled(task),
            TweakAction::Command(_) | TweakAction::CleanTempFiles => continue,
        };
        if ok {
            applied += 1;
        }
    }

    if applied == verifiable {
        TweakLiveState::Applied
    } else if applied == 0 {
        TweakLiveState::NotApplied
    } else {
        TweakLiveState::Partial {
            applied,
            total: verifiable,
        }
    }
}

/// Inspects all tweaks in the catalog and returns their current live system states.
pub fn inspect_all_tweaks(tweaks: &[Tweak], dry_run: bool) -> Vec<TweakLiveState> {
    tweaks.iter().map(|t| inspect_tweak(t, dry_run)).collect()
}

/// Runs every action of a tweak. Continues on individual failures and
/// reports them together so one missing service does not abort the rest.
#[cfg(test)]
pub fn run_tweak(tweak: &Tweak, dry_run: bool) -> Result<Vec<String>, String> {
    run_tweak_with_log(tweak, dry_run, |_| {})
}

/// Runs every action of a tweak while emitting human-technical status lines
/// for the live activity tray.
pub fn run_tweak_with_log<F: FnMut(&str)>(
    tweak: &Tweak,
    dry_run: bool,
    mut on_log: F,
) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    let mut errors = Vec::new();

    for action in &tweak.actions {
        let tag = describe_action_short(action);
        on_log(&tag);
        let result = match action {
            TweakAction::Registry(entry) => registry::apply_registry(entry, dry_run),
            TweakAction::Service(svc) => registry::apply_service(svc, dry_run),
            TweakAction::ScheduledTaskDisable(task) => {
                registry::disable_scheduled_task(task, dry_run)
            }
            TweakAction::Command(cmd) => registry::run_native_command(cmd, dry_run),
            TweakAction::CleanTempFiles => registry::clean_temp_files(dry_run),
        };
        match result {
            Ok(line) => log.push(line),
            Err(err) => {
                on_log(&format!("[ERROR] {err}"));
                errors.push(err);
            }
        }
    }

    if errors.is_empty() {
        Ok(log)
    } else {
        Err(errors.join(" | "))
    }
}

fn describe_action_short(action: &TweakAction) -> String {
    match action {
        TweakAction::Registry(e) => format!("[REG] {} = {}", e.name, e.value),
        TweakAction::Service(s) => format!("[SVC] Servicio {} -> {}", s.name, s.start_mode),
        TweakAction::ScheduledTaskDisable(t) => {
            let short = t.rsplit('\\').next().unwrap_or(t);
            format!("[TAREA] Desactivando {short}")
        }
        TweakAction::Command(c) => format!("[CMD] Ejecutando {}...", c.label),
        TweakAction::CleanTempFiles => "[TEMP] Limpiando carpetas temporales...".into(),
    }
}

// ---- Small builders to keep the catalogs readable ----

pub(crate) fn reg_dword(path: &'static str, name: &'static str, value: &'static str) -> TweakAction {
    TweakAction::Registry(RegistryEntry {
        path,
        name,
        value,
        value_type: RegValueType::DWord,
    })
}

pub(crate) fn reg_sz(path: &'static str, name: &'static str, value: &'static str) -> TweakAction {
    TweakAction::Registry(RegistryEntry {
        path,
        name,
        value,
        value_type: RegValueType::String,
    })
}

pub(crate) fn svc(name: &'static str, start_mode: &'static str) -> TweakAction {
    TweakAction::Service(ServiceAction { name, start_mode })
}

pub(crate) fn task(path: &'static str) -> TweakAction {
    TweakAction::ScheduledTaskDisable(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_profile_is_subset_of_recommended() {
        for os in [
            WindowsVersion::Windows7,
            WindowsVersion::Windows10,
            WindowsVersion::Windows11,
        ] {
            let tweaks = catalog_for(os);
            assert!(!tweaks.is_empty());
            for t in &tweaks {
                if t.in_safe {
                    assert!(t.in_recommended, "{} is safe but not recommended", t.id);
                    assert!(t.in_low_end, "{} is safe but not in low_end", t.id);
                    assert_eq!(t.risk, Risk::Safe, "{} in safe profile must be Safe", t.id);
                }
            }
        }
    }

    #[test]
    fn low_end_profile_includes_ram_and_boot_tweaks() {
        let win10 = catalog_for(WindowsVersion::Windows10);
        let sel = default_selection(&win10, Profile::LowEnd);
        let active_ids: Vec<&str> = win10
            .iter()
            .zip(sel)
            .filter_map(|(t, on)| on.then_some(t.id))
            .collect();
        for expected in [
            "sysmain_hdd",
            "search_indexing",
            "uwp_background_apps",
            "visual_performance_modern",
            "browser_memory_saver",
            "idle_consumer_services",
        ] {
            assert!(
                active_ids.contains(&expected),
                "LowEnd profile on Win10 must include {expected}"
            );
        }

        let win7 = catalog_for(WindowsVersion::Windows7);
        let sel7 = default_selection(&win7, Profile::LowEnd);
        assert!(win7
            .iter()
            .zip(sel7)
            .any(|(t, on)| t.id == "visual_performance" && on));
    }

    #[test]
    fn dry_run_never_fails() {
        for t in catalog_for(WindowsVersion::Windows11) {
            let log = run_tweak(&t, true).expect("dry run must succeed");
            assert_eq!(log.len(), t.actions.len());
        }
    }

    #[test]
    fn win7_catalog_has_no_modern_only_tweaks() {
        let ids: Vec<_> = catalog_for(WindowsVersion::Windows7).iter().map(|t| t.id).collect();
        assert!(ids.contains(&"tls12"));
        assert!(!ids.contains(&"edge_background"));
        assert!(!ids.contains(&"windows_ai"));
        assert!(!ids.contains(&"widgets_weather"));
    }

    #[test]
    fn win10_and_win11_include_widgets_weather_tweak() {
        let win10 = catalog_for(WindowsVersion::Windows10);
        let win11 = catalog_for(WindowsVersion::Windows11);
        assert!(win10.iter().any(|t| t.id == "widgets_weather" && t.in_safe && t.in_recommended));
        assert!(win11.iter().any(|t| t.id == "widgets_weather" && t.in_safe && t.in_recommended));
    }

    #[test]
    fn inspect_all_tweaks_marks_temp_files_non_verifiable() {
        let tweaks = catalog_for(WindowsVersion::Windows11);
        let states = inspect_all_tweaks(&tweaks, true);
        assert_eq!(states.len(), tweaks.len());
        let temp_idx = tweaks.iter().position(|t| t.id == "temp_files").unwrap();
        assert_eq!(states[temp_idx], TweakLiveState::NotVerifiable);
    }
}

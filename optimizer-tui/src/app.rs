use crate::modules::corposalud::{self, CorpoActionResult, CorpoReport, DeployOptions};
use crate::modules::disks::{self, DiskReport};
use crate::modules::gemini::{
    self, AiAnswer, AiTurn, FOLLOWUP_OPTIONS, MAX_ITERATIONS, PRESET_PROBLEMS,
};
use crate::modules::hardware::{self, DiagnosticReport};
use crate::modules::network_printers::{self, PrinterConfig, PrinterMode, PrinterStep};
use crate::modules::office_profile::{self, OfficeProfile};
use crate::modules::os_detect::OsInfo;
use crate::modules::processes::{self, ProcessEntry, RiskLevel};
use crate::modules::repair::{self, RepairTask};
use crate::modules::startup::{self, StartupApp};
use crate::modules::tweaks::{self, Profile, Tweak, TweakLiveState};
use crate::modules::virustotal::{
    self, VtQueryError, VtReport, VtStatus, VT_RATE_LIMIT_COOLDOWN_SECS,
};
use crate::utils::audit::{
    load_history, now_unix, short_time_now, write_audit_report, AuditReport, AuditStepEntry,
};
use crate::utils::rollback;
use crate::utils::tweak_undo::{self, UndoSnapshot};
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const VT_PARALLEL_WORKERS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiStage {
    PickProblem,
    TypeCustom,
    ShowAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFilter {
    All,
    SmartTargets,
    ThreatsOnly,
}

impl ProcessFilter {
    pub fn label(&self) -> &'static str {
        match self {
            ProcessFilter::All => "Todos",
            ProcessFilter::SmartTargets => "Sin firma / Alertas",
            ProcessFilter::ThreatsOnly => "Sospechosos / Peligro",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            ProcessFilter::All => ProcessFilter::SmartTargets,
            ProcessFilter::SmartTargets => ProcessFilter::ThreatsOnly,
            ProcessFilter::ThreatsOnly => ProcessFilter::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessViewMode {
    Tree,
    RiskList,
}

impl ProcessViewMode {
    pub fn label(&self) -> &'static str {
        match self {
            ProcessViewMode::Tree => "Árbol",
            ProcessViewMode::RiskList => "Lista por riesgo",
        }
    }

    pub fn toggle(&self) -> Self {
        match self {
            ProcessViewMode::Tree => ProcessViewMode::RiskList,
            ProcessViewMode::RiskList => ProcessViewMode::Tree,
        }
    }
}

pub enum VtScanMsg {
    Status(String),
    Queued(String),
    Checking(String),
    HashComputed { exe_path_key: String, sha256: String },
    Result { exe_path_key: String, sha256: String, status: VtStatus },
    Finished { checked: usize, threats: usize, from_cache: usize, note: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpoDeployStep {
    None,
    ChooseMode,
    Customize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    MainMenu,
    Home,
    Custom,
    Confirm,
    Running,
    Done,
    Startup,
    Diagnostics,
    Disks,
    Processes,
    History,
    AiAssistant,
    PrinterMode,
    PrinterForm,
    PrinterConfirm,
    PrinterRunning,
    PrinterDone,
    Corposalud,
    Repair,
    OfficeProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinterField {
    Target,
    LocalPortBypass,
    PrinterName,
    DriverInf,
    DriverModel,
    Username,
    Password,
}

impl PrinterField {
    pub fn label(&self, mode: PrinterMode) -> &'static str {
        match (self, mode) {
            (PrinterField::Target, PrinterMode::ConnectTcpIp) => "IP de la impresora",
            (PrinterField::Target, _) => "Ruta compartida (UNC)",
            (PrinterField::LocalPortBypass, _) => "Modo compatible (Puerto Local)",
            (PrinterField::PrinterName, _) => "Nombre de la impresora",
            (PrinterField::DriverInf, PrinterMode::PrepareServer) => {
                "Archivo .inf del driver (opcional)"
            }
            (PrinterField::DriverInf, _) => "Archivo .inf del driver (opcional)",
            (PrinterField::DriverModel, PrinterMode::PrepareServer) => {
                "Modelo / Driver (opcional, F2 para elegir)"
            }
            (PrinterField::DriverModel, _) => "Driver / Modelo (F2 o ←/→ para elegir)",
            (PrinterField::Username, _) => "Usuario del servidor (opcional)",
            (PrinterField::Password, _) => "Contraseña del servidor (opcional)",
        }
    }

    pub fn placeholder(&self, mode: PrinterMode) -> &'static str {
        match (self, mode) {
            (PrinterField::Target, PrinterMode::ConnectTcpIp) => "192.168.1.50",
            (PrinterField::Target, _) => r"\\192.168.1.10\HP_Oficina",
            (PrinterField::LocalPortBypass, _) => "Espacio para activar o desactivar",
            (PrinterField::PrinterName, _) => "HP Oficina",
            (PrinterField::DriverInf, _) => r"C:\Drivers\hp\hpcu250u.inf",
            (PrinterField::DriverModel, _) => "HP Universal Printing PCL 6",
            (PrinterField::Username, _) => r"SERVIDOR\Usuario",
            (PrinterField::Password, _) => "Dejar vacío si no tiene clave",
        }
    }

    pub fn help(&self, mode: PrinterMode) -> &'static str {
        match (self, mode) {
            (PrinterField::Target, PrinterMode::ConnectTcpIp) => {
                "Dirección IP fija de la impresora en la red local."
            }
            (PrinterField::Target, _) => {
                "Nombre o IP del servidor y nombre compartido (o escribe solo la IP y presiona F3 para descubrir impresoras)."
            }
            (PrinterField::LocalPortBypass, _) => {
                "Actívalo con Espacio cuando la PC principal es Windows 10 (64 bits) y esta PC es Windows 7 (32 bits), o si Windows da error al bajar el driver por red."
            }
            (PrinterField::PrinterName, _) => {
                "Nombre con el que aparecerá la impresora en esta PC."
            }
            (PrinterField::DriverInf, PrinterMode::PrepareServer) => {
                "Si quieres precargar un driver (32 o 64 bits) desde una carpeta o USB, pega aquí la ruta al archivo .inf. Si solo quieres arreglar 0x0000011b, déjalo vacío."
            }
            (PrinterField::DriverInf, _) => {
                "Opcional: solo si necesitas cargar un .inf externo desde carpeta o USB. Déjalo vacío para usar un driver ya instalado o universal."
            }
            (PrinterField::DriverModel, _) => {
                "Presiona F2 (o ←/→) para elegir un driver ya instalado en Windows. Por defecto se selecciona un Driver Universal (PCL6) listo para probar."
            }
            (PrinterField::Username, _) => {
                "Solo si la PC que comparte la impresora pide usuario y contraseña al entrar por red."
            }
            (PrinterField::Password, _) => {
                "Contraseña del usuario de la PC principal. Se guarda solo para autenticar la sesión de red."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Running,
    Ok,
    Failed(String),
}

enum ProgressMsg {
    Log(String),
    RestoreStarted,
    RestoreFinished(Result<String, String>),
    StepStarted(usize),
    StepFinished(usize, Result<Vec<String>, String>),
    Finished(Option<String>),
}

enum PrinterProgressMsg {
    Log(String),
    StepStarted(usize),
    StepFinished(usize, Result<Vec<String>, String>),
    Finished(Option<String>),
}

enum CorpoWorkerMsg {
    Progress {
        done: usize,
        total: usize,
        line: String,
    },
    Report(CorpoReport),
    ActionDone {
        label: String,
        results: Vec<CorpoActionResult>,
        refreshed: CorpoReport,
    },
}

enum RepairWorkerMsg {
    Log(String),
    StepStarted(usize),
    StepFinished(usize, Result<Vec<String>, String>),
    Finished,
}

#[derive(Debug, Default)]
pub struct RunState {
    pub plan: Vec<usize>,
    pub statuses: Vec<StepStatus>,
    pub restore: Option<StepStatus>,
    pub activity_log: Vec<String>,
    pub aborted: Option<String>,
    pub audit_path: Option<String>,
    pub finished: bool,
}

impl RunState {
    pub fn completed_units(&self) -> usize {
        let restore_done = matches!(self.restore, Some(StepStatus::Ok) | Some(StepStatus::Failed(_)));
        let steps_done = self
            .statuses
            .iter()
            .filter(|s| matches!(s, StepStatus::Ok | StepStatus::Failed(_)))
            .count();
        steps_done + usize::from(restore_done)
    }

    pub fn total_units(&self) -> usize {
        self.plan.len() + 1
    }

    pub fn failures(&self) -> usize {
        self.statuses
            .iter()
            .filter(|s| matches!(s, StepStatus::Failed(_)))
            .count()
    }
}

#[derive(Debug, Default)]
pub struct PrinterRunState {
    pub titles: Vec<String>,
    pub statuses: Vec<StepStatus>,
    pub activity_log: Vec<String>,
    pub audit_path: Option<String>,
    pub finished: bool,
}

impl PrinterRunState {
    pub fn completed(&self) -> usize {
        self.statuses
            .iter()
            .filter(|s| matches!(s, StepStatus::Ok | StepStatus::Failed(_)))
            .count()
    }

    pub fn failures(&self) -> usize {
        self.statuses
            .iter()
            .filter(|s| matches!(s, StepStatus::Failed(_)))
            .count()
    }
}

pub struct App {
    pub os: OsInfo,
    pub is_admin: bool,
    pub dry_run: bool,
    pub screen: Screen,
    pub menu_index: usize,
    pub profile_index: usize,
    pub tweaks: Vec<Tweak>,
    pub tweak_states: Vec<Option<TweakLiveState>>,
    pub tweak_scan_loading: bool,
    pub selected: Vec<bool>,
    pub cursor: usize,
    pub notice: Option<String>,
    pub run: RunState,
    pub startup_apps: Vec<StartupApp>,
    pub startup_cursor: usize,
    pub diag_loading: bool,
    pub diag_report: Option<DiagnosticReport>,
    pub disks_loading: bool,
    pub disk_report: Option<DiskReport>,
    pub disk_cursor: usize,
    pub proc_loading: bool,
    pub processes: Vec<ProcessEntry>,
    pub proc_cursor: usize,
    pub proc_filter: ProcessFilter,
    pub proc_view: ProcessViewMode,
    pub proc_vt_running: bool,
    pub proc_vt_status: Option<String>,
    pub proc_vt_editing_key: bool,
    pub proc_vt_key_input: String,
    pub proc_confirm_kill: Option<u32>,
    pub history: Vec<AuditReport>,
    pub history_cursor: usize,
    pub ai_stage: AiStage,
    pub ai_choice: usize,
    pub ai_iteration: usize,
    pub ai_turns: Vec<AiTurn>,
    pub ai_input: String,
    pub ai_key_input: String,
    pub ai_editing_key: bool,
    pub ai_loading: bool,
    pub ai_answer: Option<AiAnswer>,
    pub ai_detected_proxy: Option<String>,
    pub printer_mode_index: usize,
    pub printer_cfg: PrinterConfig,
    pub printer_field_index: usize,
    pub printer_run: PrinterRunState,
    pub installed_drivers: Vec<String>,
    pub driver_picker_open: bool,
    pub driver_picker_cursor: usize,
    pub discovered_shares: Vec<String>,
    pub share_picker_open: bool,
    pub share_picker_cursor: usize,
    pub corpo_loading: bool,
    pub corpo_progress_title: String,
    pub corpo_progress_done: usize,
    pub corpo_progress_total: usize,
    pub corpo_activity_log: Vec<String>,
    pub corpo_confirm_uninstall: bool,
    pub corpo_deploy_step: CorpoDeployStep,
    pub corpo_deploy_mode_cursor: usize,
    pub corpo_deploy_opts: Option<DeployOptions>,
    pub corpo_deploy_cursor: usize,
    pub corpo_report: Option<CorpoReport>,
    pub corpo_cursor: usize,
    pub corpo_last_actions: Vec<CorpoActionResult>,
    pub repair_tasks: Vec<RepairTask>,
    pub repair_selected: Vec<bool>,
    pub repair_cursor: usize,
    pub repair_running: bool,
    pub repair_plan: Vec<usize>,
    pub repair_statuses: Vec<StepStatus>,
    pub repair_log: Vec<String>,
    pub undo_snapshot: Option<UndoSnapshot>,
    pub undo_confirm: bool,
    pub undo_running: bool,
    pub undo_log: Vec<String>,
    pub office_profile: Option<OfficeProfile>,
    pub office_cursor: usize,
    pub office_confirm_clone: bool,
    pub office_running: bool,
    pub office_log: Vec<String>,
    pub office_status: Option<String>,
    pub detail_scroll: u16,
    pub should_quit: bool,
    rx: Option<Receiver<ProgressMsg>>,
    tweak_scan_rx: Option<Receiver<Vec<TweakLiveState>>>,
    printer_rx: Option<Receiver<PrinterProgressMsg>>,
    ai_rx: Option<Receiver<AiAnswer>>,
    diag_rx: Option<Receiver<DiagnosticReport>>,
    disks_rx: Option<Receiver<DiskReport>>,
    corpo_rx: Option<Receiver<CorpoWorkerMsg>>,
    repair_rx: Option<Receiver<RepairWorkerMsg>>,
    undo_rx: Option<Receiver<UndoWorkerMsg>>,
    office_rx: Option<Receiver<OfficeWorkerMsg>>,
    proc_rx: Option<Receiver<Vec<ProcessEntry>>>,
    vt_rx: Option<Receiver<VtScanMsg>>,
    vt_cancel: Option<Arc<AtomicBool>>,
}

impl App {
    pub fn new(os: OsInfo, is_admin: bool, dry_run: bool) -> Self {
        let tweaks = tweaks::catalog_for(os.version);
        let tweak_states = vec![None; tweaks.len()];
        let selected = tweaks::default_selection(&tweaks, Profile::Recommended);
        let repair_tasks = repair::catalog_for(os.version);
        let repair_selected = vec![false; repair_tasks.len()];
        let repair_statuses = vec![StepStatus::Pending; repair_tasks.len()];
        Self {
            os,
            is_admin,
            dry_run,
            screen: Screen::MainMenu,
            menu_index: 0,
            profile_index: 0,
            tweaks,
            tweak_states,
            tweak_scan_loading: false,
            selected,
            cursor: 0,
            notice: None,
            run: RunState::default(),
            startup_apps: Vec::new(),
            startup_cursor: 0,
            diag_loading: false,
            diag_report: None,
            disks_loading: false,
            disk_report: None,
            disk_cursor: 0,
            proc_loading: false,
            processes: Vec::new(),
            proc_cursor: 0,
            proc_filter: ProcessFilter::All,
            proc_view: ProcessViewMode::Tree,
            proc_vt_running: false,
            proc_vt_status: None,
            proc_vt_editing_key: false,
            proc_vt_key_input: String::new(),
            proc_confirm_kill: None,
            history: Vec::new(),
            history_cursor: 0,
            ai_stage: AiStage::PickProblem,
            ai_choice: 0,
            ai_iteration: 0,
            ai_turns: Vec::new(),
            ai_input: String::new(),
            ai_key_input: String::new(),
            ai_editing_key: false,
            ai_loading: false,
            ai_answer: None,
            ai_detected_proxy: None,
            printer_mode_index: 0,
            printer_cfg: PrinterConfig::default(),
            printer_field_index: 0,
            printer_run: PrinterRunState::default(),
            installed_drivers: Vec::new(),
            driver_picker_open: false,
            driver_picker_cursor: 0,
            discovered_shares: Vec::new(),
            share_picker_open: false,
            share_picker_cursor: 0,
            corpo_loading: false,
            corpo_progress_title: String::new(),
            corpo_progress_done: 0,
            corpo_progress_total: 0,
            corpo_activity_log: Vec::new(),
            corpo_confirm_uninstall: false,
            corpo_deploy_step: CorpoDeployStep::None,
            corpo_deploy_mode_cursor: 0,
            corpo_deploy_opts: None,
            corpo_deploy_cursor: 0,
            corpo_report: None,
            corpo_cursor: 0,
            corpo_last_actions: Vec::new(),
            repair_tasks,
            repair_selected,
            repair_cursor: 0,
            repair_running: false,
            repair_plan: Vec::new(),
            repair_statuses,
            repair_log: Vec::new(),
            undo_snapshot: tweak_undo::load_undo_snapshot(),
            undo_confirm: false,
            undo_running: false,
            undo_log: Vec::new(),
            office_profile: office_profile::load_office_profile(),
            office_cursor: 0,
            office_confirm_clone: false,
            office_running: false,
            office_log: Vec::new(),
            office_status: None,
            detail_scroll: 0,
            should_quit: false,
            rx: None,
            tweak_scan_rx: None,
            printer_rx: None,
            ai_rx: None,
            diag_rx: None,
            disks_rx: None,
            corpo_rx: None,
            repair_rx: None,
            undo_rx: None,
            office_rx: None,
            proc_rx: None,
            vt_rx: None,
            vt_cancel: None,
        }
    }

    pub fn visible_process_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = self
            .processes
            .iter()
            .enumerate()
            .filter(|(_, p)| match self.proc_filter {
                ProcessFilter::All => true,
                ProcessFilter::SmartTargets => {
                    p.should_smart_scan()
                        || matches!(
                            p.risk_level(),
                            RiskLevel::Malicious | RiskLevel::Suspicious | RiskLevel::Unknown
                        )
                }
                ProcessFilter::ThreatsOnly => matches!(
                    p.risk_level(),
                    RiskLevel::Malicious | RiskLevel::Suspicious | RiskLevel::Unknown
                ),
            })
            .map(|(i, _)| i)
            .collect();

        if self.proc_view == ProcessViewMode::RiskList {
            indices.sort_by_key(|&i| {
                let p = &self.processes[i];
                (p.risk_level().severity_rank(), Reverse(p.ram_mb), p.pid)
            });
        }

        indices
    }

    pub fn selected_process(&self) -> Option<&ProcessEntry> {
        let visible = self.visible_process_indices();
        if visible.is_empty() {
            return None;
        }
        let idx = visible[self.proc_cursor.min(visible.len() - 1)];
        self.processes.get(idx)
    }

    pub fn profile(&self) -> Profile {
        Profile::ALL[self.profile_index]
    }

    pub fn selected_tweaks(&self) -> impl Iterator<Item = &Tweak> {
        self.tweaks
            .iter()
            .zip(&self.selected)
            .filter(|(_, on)| **on)
            .map(|(t, _)| t)
    }

    pub fn can_apply(&self) -> bool {
        self.dry_run || self.is_admin
    }

    pub fn printer_fields(&self) -> Vec<PrinterField> {
        match self.printer_cfg.mode {
            PrinterMode::PrepareServer => vec![PrinterField::DriverInf, PrinterField::DriverModel],
            PrinterMode::ConnectShared => vec![
                PrinterField::Target,
                PrinterField::LocalPortBypass,
                PrinterField::PrinterName,
                PrinterField::DriverInf,
                PrinterField::DriverModel,
                PrinterField::Username,
                PrinterField::Password,
            ],
            PrinterMode::ConnectTcpIp => vec![
                PrinterField::Target,
                PrinterField::PrinterName,
                PrinterField::DriverInf,
                PrinterField::DriverModel,
            ],
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        self.notice = None;
        let prev_screen = self.screen;

        // Global detail-pane scroll keys (ignored while typing free text).
        let typing = self.ai_editing_key
            || self.proc_vt_editing_key
            || (self.screen == Screen::AiAssistant && self.ai_stage == AiStage::TypeCustom)
            || self.screen == Screen::PrinterForm;
        if !typing {
            match key.code {
                KeyCode::PageUp => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(5);
                    return;
                }
                KeyCode::PageDown => {
                    self.detail_scroll = self.detail_scroll.saturating_add(5);
                    return;
                }
                KeyCode::Home => {
                    self.detail_scroll = 0;
                    return;
                }
                _ => {}
            }
        }

        match self.screen {
            Screen::MainMenu => self.on_key_main_menu(key.code),
            Screen::Home => self.on_key_home(key.code),
            Screen::Custom => self.on_key_custom(key.code),
            Screen::Confirm => self.on_key_confirm(key.code),
            Screen::Running | Screen::PrinterRunning => {} // Never interrupt active mutations.
            Screen::Done => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.detail_scroll = self.detail_scroll.saturating_add(1);
                }
                KeyCode::Enter | KeyCode::Esc => self.screen = Screen::MainMenu,
                KeyCode::Char('q') => self.should_quit = true,
                _ => {}
            },
            Screen::PrinterDone => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.detail_scroll = self.detail_scroll.saturating_add(1);
                }
                KeyCode::Char('p') | KeyCode::Char('P')
                    if self.printer_cfg.mode != PrinterMode::PrepareServer =>
                {
                    let target = if self.printer_cfg.mode == PrinterMode::ConnectTcpIp
                        || self.printer_cfg.use_local_port_bypass
                    {
                        self.printer_cfg.printer_name.clone()
                    } else {
                        self.printer_cfg.target.clone()
                    };
                    match network_printers::send_test_page(&target, self.dry_run) {
                        Ok(msg) => self.notice = Some(msg),
                        Err(err) => self.notice = Some(err),
                    }
                }
                KeyCode::Enter | KeyCode::Esc => self.screen = Screen::MainMenu,
                KeyCode::Char('q') => self.should_quit = true,
                _ => {}
            },
            Screen::Startup => self.on_key_startup(key.code),
            Screen::Diagnostics => self.on_key_diagnostics(key.code),
            Screen::Disks => self.on_key_disks(key.code),
            Screen::Processes => self.on_key_processes(key.code),
            Screen::History => self.on_key_history(key.code),
            Screen::AiAssistant => self.on_key_ai(key.code),
            Screen::PrinterMode => self.on_key_printer_mode(key.code),
            Screen::PrinterForm => self.on_key_printer_form(key.code),
            Screen::PrinterConfirm => self.on_key_printer_confirm(key.code),
            Screen::Corposalud => self.on_key_corposalud(key.code),
            Screen::Repair => self.on_key_repair(key.code),
            Screen::OfficeProfile => self.on_key_office_profile(key.code),
        }

        if self.screen != prev_screen {
            self.detail_scroll = 0;
        }
    }

    fn on_key_main_menu(&mut self, code: KeyCode) {
        const ITEMS: usize = 11;
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.menu_index = (self.menu_index + ITEMS - 1) % ITEMS,
            KeyCode::Down | KeyCode::Char('j') => self.menu_index = (self.menu_index + 1) % ITEMS,
            KeyCode::Char('1') => self.menu_index = 0,
            KeyCode::Char('2') => self.menu_index = 1,
            KeyCode::Char('3') => self.menu_index = 2,
            KeyCode::Char('4') => self.menu_index = 3,
            KeyCode::Char('5') => self.menu_index = 4,
            KeyCode::Char('6') => self.menu_index = 5,
            KeyCode::Char('7') => self.menu_index = 6,
            KeyCode::Char('8') => self.menu_index = 7,
            KeyCode::Char('9') => self.menu_index = 8,
            KeyCode::Char('0') => self.menu_index = 9,
            KeyCode::Char('c') | KeyCode::Char('C') => self.menu_index = 10,
            KeyCode::Enter => match self.menu_index {
                0 => {
                    self.undo_snapshot = tweak_undo::load_undo_snapshot();
                    self.undo_confirm = false;
                    self.screen = Screen::Home;
                    self.start_tweak_scan();
                }
                1 => {
                    self.startup_apps = startup::list_startup_apps(self.dry_run);
                    self.startup_cursor = 0;
                    self.screen = Screen::Startup;
                }
                2 => {
                    self.screen = Screen::Diagnostics;
                    self.start_diagnostics();
                }
                3 => {
                    self.screen = Screen::Disks;
                    self.start_disks_scan();
                }
                4 => {
                    self.screen = Screen::Processes;
                    self.start_processes_scan();
                }
                5 => self.screen = Screen::PrinterMode,
                6 => {
                    self.history = load_history();
                    self.ai_editing_key = false;
                    self.ai_detected_proxy = crate::utils::http::detect_system_proxy();
                    self.screen = Screen::AiAssistant;
                }
                7 => {
                    self.history = load_history();
                    self.undo_snapshot = tweak_undo::load_undo_snapshot();
                    self.undo_confirm = false;
                    self.history_cursor = 0;
                    self.screen = Screen::History;
                }
                8 => {
                    self.screen = Screen::Corposalud;
                    self.start_corposalud_scan();
                }
                9 => {
                    self.repair_cursor = 0;
                    self.screen = Screen::Repair;
                }
                _ => {
                    self.office_profile = office_profile::load_office_profile();
                    self.office_confirm_clone = false;
                    self.office_status = None;
                    self.office_cursor = 0;
                    self.screen = Screen::OfficeProfile;
                }
            },
            KeyCode::Esc | KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn on_key_home(&mut self, code: KeyCode) {
        if self.undo_running {
            return;
        }
        if self.undo_confirm {
            match code {
                KeyCode::Enter | KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.undo_confirm = false;
                    self.start_undo_last_run();
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.undo_confirm = false;
                }
                _ => {}
            }
            return;
        }

        let len = Profile::ALL.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.profile_index = (self.profile_index + len - 1) % len,
            KeyCode::Down | KeyCode::Char('j') => self.profile_index = (self.profile_index + 1) % len,
            KeyCode::Char('1') => self.profile_index = 0,
            KeyCode::Char('2') => self.profile_index = 1,
            KeyCode::Char('3') => self.profile_index = 2,
            KeyCode::Char('4') => self.profile_index = 3,
            KeyCode::Char('z') | KeyCode::Char('Z') => {
                if self.undo_snapshot.is_none() {
                    self.notice = Some("No hay optimización reciente guardada para deshacer.".into());
                } else if !self.can_apply() {
                    self.notice = Some("Se necesitan permisos de administrador para deshacer cambios.".into());
                } else {
                    self.undo_confirm = true;
                }
            }
            KeyCode::Enter => {
                let profile = self.profile();
                self.selected = tweaks::default_selection(&self.tweaks, profile);
                self.screen = if profile == Profile::Custom {
                    self.cursor = 0;
                    Screen::Custom
                } else {
                    Screen::Confirm
                };
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.start_tweak_scan();
            }
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn on_key_custom(&mut self, code: KeyCode) {
        let len = self.tweaks.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.cursor = (self.cursor + len - 1) % len,
            KeyCode::Down | KeyCode::Char('j') => self.cursor = (self.cursor + 1) % len,
            KeyCode::Char(' ') => self.selected[self.cursor] = !self.selected[self.cursor],
            KeyCode::Enter => {
                if self.selected.iter().any(|s| *s) {
                    self.screen = Screen::Confirm;
                } else {
                    self.notice = Some("Marca al menos un cambio con la barra espaciadora.".into());
                }
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.start_tweak_scan();
            }
            KeyCode::Esc => self.screen = Screen::Home,
            _ => {}
        }
    }

    fn on_key_confirm(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
            }
            KeyCode::Enter => {
                if self.can_apply() {
                    self.start_run();
                } else {
                    self.notice = Some(
                        "Se necesitan permisos de administrador. Haz clic derecho y elige 'Ejecutar como administrador'.".into(),
                    );
                }
            }
            KeyCode::Esc => {
                self.screen = if self.profile() == Profile::Custom {
                    Screen::Custom
                } else {
                    Screen::Home
                };
            }
            _ => {}
        }
    }

    fn on_key_startup(&mut self, code: KeyCode) {
        if self.startup_apps.is_empty() {
            if matches!(code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                self.screen = Screen::MainMenu;
            }
            return;
        }
        let len = self.startup_apps.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.startup_cursor = (self.startup_cursor + len - 1) % len;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.startup_cursor = (self.startup_cursor + 1) % len;
            }
            KeyCode::Char(' ') => {
                let app = &mut self.startup_apps[self.startup_cursor];
                app.enabled = !app.enabled;
            }
            KeyCode::Enter => {
                if !self.can_apply() {
                    self.notice = Some(
                        "Se necesitan permisos de administrador para modificar apps de inicio."
                            .into(),
                    );
                    return;
                }
                let changed: Vec<StartupApp> = self
                    .startup_apps
                    .iter()
                    .filter(|a| a.is_changed())
                    .cloned()
                    .collect();
                if changed.is_empty() {
                    self.notice = Some("No marcaste ningún cambio todavía (usa Espacio).".into());
                    return;
                }

                let mut steps = Vec::new();
                let mut ok_count = 0usize;
                let mut err_count = 0usize;
                for item in &changed {
                    match startup::apply_startup_change(item, self.dry_run) {
                        Ok(msg) => {
                            ok_count += 1;
                            steps.push(AuditStepEntry {
                                id: format!("startup_{}", item.name),
                                title: msg.clone(),
                                status: "ok".into(),
                                details: vec![item.command.clone()],
                            });
                        }
                        Err(err) => {
                            err_count += 1;
                            steps.push(AuditStepEntry {
                                id: format!("startup_{}", item.name),
                                title: format!("App '{}'", item.name),
                                status: "failed".into(),
                                details: vec![err],
                            });
                        }
                    }
                }

                // Sync baseline state after applying
                for item in &mut self.startup_apps {
                    if item.is_changed() {
                        item.originally_enabled = item.enabled;
                    }
                }

                let report = AuditReport {
                    timestamp_unix: now_unix(),
                    timestamp_text: String::new(),
                    detected_os: self.os.raw_caption.clone(),
                    profile_used: "Apps de inicio".into(),
                    dry_run: self.dry_run,
                    restore_point_status: "Reversible (respaldo en registro)".into(),
                    steps,
                };
                let _ = write_audit_report(&report);

                self.notice = Some(if err_count == 0 {
                    format!("Listo: {ok_count} cambios aplicados y guardados en el historial.")
                } else {
                    format!("Aplicados: {ok_count}, con error: {err_count}. Revisa el historial.")
                });
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.start_tweak_scan();
            }
            KeyCode::Esc => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn start_diagnostics(&mut self) {
        self.diag_loading = true;
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let report = hardware::run_diagnostics(dry_run);
            let _ = tx.send(report);
        });
        self.diag_rx = Some(rx);
    }

    fn on_key_diagnostics(&mut self, code: KeyCode) {
        if self.diag_loading {
            return;
        }
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
            }
            KeyCode::Char('r') | KeyCode::Char('R') => self.start_diagnostics(),
            KeyCode::Char('g') | KeyCode::Char('G') => {
                if let Some(rep) = self.diag_report.clone() {
                    self.history = load_history();
                    self.reset_ai_session();
                    self.screen = Screen::AiAssistant;
                    self.send_ai_turn(rep.to_ai_prompt());
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn start_disks_scan(&mut self) {
        self.disks_loading = true;
        self.disk_cursor = 0;
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let report = disks::inspect_disks(dry_run);
            let _ = tx.send(report);
        });
        self.disks_rx = Some(rx);
    }

    fn on_key_disks(&mut self, code: KeyCode) {
        if self.disks_loading {
            return;
        }
        let len = self.disk_report.as_ref().map(|r| r.disks.len()).unwrap_or(0);
        match code {
            KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                self.disk_cursor = (self.disk_cursor + len - 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                self.disk_cursor = (self.disk_cursor + 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => self.start_disks_scan(),
            KeyCode::Char('g') | KeyCode::Char('G') => {
                if let Some(rep) = self.disk_report.clone() {
                    self.history = load_history();
                    self.reset_ai_session();
                    self.screen = Screen::AiAssistant;
                    self.send_ai_turn(rep.to_ai_prompt());
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn start_processes_scan(&mut self) {
        self.proc_loading = true;
        self.proc_cursor = 0;
        self.proc_confirm_kill = None;
        self.proc_vt_editing_key = false;
        self.proc_vt_status = None;
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let list = processes::collect_processes(dry_run);
            let _ = tx.send(list);
        });
        self.proc_rx = Some(rx);
    }

    fn cancel_vt_scan(&mut self) {
        if let Some(flag) = self.vt_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.proc_vt_running = false;
        self.vt_rx = None;
        for p in &mut self.processes {
            if matches!(p.vt, VtStatus::Queued | VtStatus::Checking) {
                p.vt = VtStatus::NotChecked;
            }
        }
    }

    fn start_vt_scan_single(&mut self) {
        if self.proc_vt_running {
            self.notice = Some("Ya hay un escaneo de VirusTotal en curso (presiona S para pausar).".into());
            return;
        }
        let Some(entry) = self.selected_process().cloned() else {
            return;
        };
        let Some(exe_path) = entry.exe_path.clone() else {
            self.notice = Some("Proceso protegido del sistema: no tiene binario accesible para analizar.".into());
            return;
        };

        let exe_path_key = exe_path.to_lowercase();
        for p in &mut self.processes {
            if p.exe_path.as_deref().map(str::to_lowercase).as_deref() == Some(exe_path_key.as_str()) {
                p.vt = VtStatus::Checking;
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        self.vt_cancel = Some(cancel);
        self.proc_vt_running = true;
        self.proc_vt_status = Some(format!("Consultando '{}' en VirusTotal...", entry.name));

        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut cache = virustotal::load_cache();
            let now = now_unix();
            let sha = match entry.sha256 {
                Some(h) => h,
                None => match processes::compute_file_hash(&exe_path) {
                    Ok(h) => {
                        let _ = tx.send(VtScanMsg::HashComputed {
                            exe_path_key: exe_path_key.clone(),
                            sha256: h.clone(),
                        });
                        h
                    }
                    Err(e) => {
                        let _ = tx.send(VtScanMsg::Result {
                            exe_path_key,
                            sha256: String::new(),
                            status: VtStatus::Error(e.clone()),
                        });
                        let _ = tx.send(VtScanMsg::Finished {
                            checked: 0,
                            threats: 0,
                            from_cache: 0,
                            note: Some(e),
                        });
                        return;
                    }
                },
            };

            if let Some(cached) = virustotal::get_cached(&cache, &sha, now) {
                let threats = usize::from(cached.malicious > 0);
                let _ = tx.send(VtScanMsg::Result {
                    exe_path_key,
                    sha256: sha,
                    status: VtStatus::Checked(cached),
                });
                let _ = tx.send(VtScanMsg::Finished {
                    checked: 1,
                    threats,
                    from_cache: 1,
                    note: None,
                });
                return;
            }

            if dry_run || !cfg!(target_os = "windows") {
                let rep = virustotal::simulated_lookup(&sha, &entry.name, &exe_path);
                let threats = usize::from(rep.malicious > 0);
                let _ = tx.send(VtScanMsg::Result {
                    exe_path_key,
                    sha256: sha,
                    status: VtStatus::Checked(rep),
                });
                let _ = tx.send(VtScanMsg::Finished {
                    checked: 1,
                    threats,
                    from_cache: 0,
                    note: None,
                });
                return;
            }

            let Some(api_key) = virustotal::load_api_key() else {
                let msg = "Falta VT_API_KEY (presiona F2 para configurarla).".to_string();
                let _ = tx.send(VtScanMsg::Result {
                    exe_path_key,
                    sha256: sha,
                    status: VtStatus::Error(msg.clone()),
                });
                let _ = tx.send(VtScanMsg::Finished {
                    checked: 0,
                    threats: 0,
                    from_cache: 0,
                    note: Some(msg),
                });
                return;
            };

            match virustotal::query_hash(&api_key, &sha) {
                Ok(rep) => {
                    let threats = usize::from(rep.malicious > 0);
                    cache.insert(sha.to_lowercase(), rep.clone());
                    virustotal::save_cache(&cache);
                    let _ = tx.send(VtScanMsg::Result {
                        exe_path_key,
                        sha256: sha,
                        status: VtStatus::Checked(rep),
                    });
                    let _ = tx.send(VtScanMsg::Finished {
                        checked: 1,
                        threats,
                        from_cache: 0,
                        note: None,
                    });
                }
                Err(err) => {
                    let msg = err.message();
                    let _ = tx.send(VtScanMsg::Result {
                        exe_path_key,
                        sha256: sha,
                        status: VtStatus::Error(msg.clone()),
                    });
                    let _ = tx.send(VtScanMsg::Finished {
                        checked: 0,
                        threats: 0,
                        from_cache: 0,
                        note: Some(msg),
                    });
                }
            }
        });
        self.vt_rx = Some(rx);
    }

    fn start_vt_scan_batch(&mut self, include_all: bool, auto_silent: bool) {
        if self.proc_vt_running {
            if !auto_silent {
                self.notice = Some("Ya hay un escaneo de VirusTotal en curso (presiona S para pausar).".into());
            }
            return;
        }

        // Collect unique executables ordered by highest local risk / unsigned first.
        let mut seen_keys = HashSet::new();
        let mut candidates: Vec<(u8, bool, String, String, String, Option<String>)> = Vec::new();
        for p in &self.processes {
            if p.exe_path.is_none() || matches!(p.vt, VtStatus::Checked(_)) {
                continue;
            }
            if !include_all && !p.should_smart_scan() {
                continue;
            }
            let Some(path) = &p.exe_path else {
                continue;
            };
            let key = path.to_lowercase();
            if seen_keys.insert(key.clone()) {
                candidates.push((
                    p.risk_level().severity_rank(),
                    !p.should_smart_scan(),
                    key,
                    path.clone(),
                    p.name.clone(),
                    p.sha256.clone(),
                ));
            }
        }

        if candidates.is_empty() {
            if auto_silent {
                self.proc_vt_status = Some("Procesos sospechosos ya verificados en caché.".into());
            } else {
                self.notice = Some(if include_all {
                    "Todos los procesos accesibles ya fueron analizados en VirusTotal.".into()
                } else {
                    "No hay ejecutables sin firma o sospechosos pendientes de análisis.".into()
                });
            }
            return;
        }

        candidates.sort_by_key(|(rank, signed_tail, _, _, name, _)| {
            (*rank, *signed_tail, name.to_lowercase())
        });

        let queued_keys: HashSet<String> = candidates
            .iter()
            .map(|(_, _, k, _, _, _)| k.clone())
            .collect();
        for p in &mut self.processes {
            if let Some(path) = &p.exe_path {
                if queued_keys.contains(&path.to_lowercase()) {
                    p.vt = VtStatus::Queued;
                }
            }
        }

        struct VtJob {
            exe_path_key: String,
            exe_path: String,
            name: String,
            existing_sha: Option<String>,
            retries: u8,
        }

        let jobs: Vec<VtJob> = candidates
            .into_iter()
            .map(|(_, _, exe_path_key, exe_path, name, existing_sha)| VtJob {
                exe_path_key,
                exe_path,
                name,
                existing_sha,
                retries: 0,
            })
            .collect();

        let total = jobs.len();
        let mode_label = if include_all { "todos" } else { "inteligente" };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        self.vt_cancel = Some(cancel);
        self.proc_vt_running = true;
        self.proc_vt_status = Some(format!(
            "Escaneo paralelo ({mode_label}): 0/{total} binarios"
        ));

        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let queue = Mutex::new(VecDeque::from(jobs));
            let cache: Mutex<HashMap<String, VtReport>> = Mutex::new(virustotal::load_cache());
            let cooldown_until = AtomicU64::new(0);
            let stop_note: Mutex<Option<String>> = Mutex::new(None);
            let done = AtomicUsize::new(0);
            let threats = AtomicUsize::new(0);
            let from_cache = AtomicUsize::new(0);
            let api_key = if dry_run || !cfg!(target_os = "windows") {
                None
            } else {
                virustotal::load_api_key()
            };

            let worker_count = VT_PARALLEL_WORKERS.min(total).max(1);
            thread::scope(|s| {
                for worker_id in 0..worker_count {
                    let tx = &tx;
                    let queue = &queue;
                    let cache = &cache;
                    let cooldown_until = &cooldown_until;
                    let stop_note = &stop_note;
                    let done = &done;
                    let threats = &threats;
                    let from_cache = &from_cache;
                    let cancel_worker = &cancel_worker;
                    let api_key = &api_key;

                    s.spawn(move || loop {
                        if cancel_worker.load(Ordering::Relaxed) {
                            break;
                        }

                        let mut job = match queue.lock().unwrap().pop_front() {
                            Some(j) => j,
                            None => break,
                        };

                        let _ = tx.send(VtScanMsg::Checking(job.exe_path_key.clone()));

                        let sha = match job.existing_sha.take() {
                            Some(h) => h,
                            None => match processes::compute_file_hash(&job.exe_path) {
                                Ok(h) => {
                                    let _ = tx.send(VtScanMsg::HashComputed {
                                        exe_path_key: job.exe_path_key.clone(),
                                        sha256: h.clone(),
                                    });
                                    h
                                }
                                Err(e) => {
                                    done.fetch_add(1, Ordering::Relaxed);
                                    let _ = tx.send(VtScanMsg::Result {
                                        exe_path_key: job.exe_path_key,
                                        sha256: String::new(),
                                        status: VtStatus::Error(e),
                                    });
                                    continue;
                                }
                            },
                        };

                        let cached_hit = {
                            let guard = cache.lock().unwrap();
                            virustotal::get_cached(&guard, &sha, now_unix())
                        };
                        if let Some(cached) = cached_hit {
                            let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                            from_cache.fetch_add(1, Ordering::Relaxed);
                            if cached.malicious > 0 {
                                threats.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = tx.send(VtScanMsg::Result {
                                exe_path_key: job.exe_path_key,
                                sha256: sha,
                                status: VtStatus::Checked(cached),
                            });
                            let _ = tx.send(VtScanMsg::Status(format!(
                                "Escaneo paralelo ({mode_label}): {d}/{total}"
                            )));
                            continue;
                        }

                        if dry_run || !cfg!(target_os = "windows") {
                            thread::sleep(Duration::from_millis(150));
                            if cancel_worker.load(Ordering::Relaxed) {
                                break;
                            }
                            let rep = virustotal::simulated_lookup(&sha, &job.name, &job.exe_path);
                            let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                            if rep.malicious > 0 {
                                threats.fetch_add(1, Ordering::Relaxed);
                            }
                            {
                                let mut guard = cache.lock().unwrap();
                                guard.insert(sha.to_lowercase(), rep.clone());
                            }
                            let _ = tx.send(VtScanMsg::Result {
                                exe_path_key: job.exe_path_key,
                                sha256: sha,
                                status: VtStatus::Checked(rep),
                            });
                            let _ = tx.send(VtScanMsg::Status(format!(
                                "Escaneo paralelo ({mode_label}): {d}/{total}"
                            )));
                            continue;
                        }

                        let Some(ref key) = api_key else {
                            let msg = "Falta VT_API_KEY (presiona F2 para configurarla).".to_string();
                            {
                                let mut guard = stop_note.lock().unwrap();
                                if guard.is_none() {
                                    *guard = Some(msg.clone());
                                }
                            }
                            cancel_worker.store(true, Ordering::Relaxed);
                            let _ = tx.send(VtScanMsg::Result {
                                exe_path_key: job.exe_path_key,
                                sha256: sha,
                                status: VtStatus::Error(msg),
                            });
                            break;
                        };

                        // Wait out any active HTTP 429 cooldown before sending a live request.
                        loop {
                            if cancel_worker.load(Ordering::Relaxed) {
                                break;
                            }
                            let until = cooldown_until.load(Ordering::Relaxed);
                            let now = now_unix();
                            if now >= until {
                                break;
                            }
                            if worker_id == 0 {
                                let rem = until.saturating_sub(now);
                                let d = done.load(Ordering::Relaxed);
                                let _ = tx.send(VtScanMsg::Status(format!(
                                    "Cuota VT (429): reanudando en {rem}s ({d}/{total})..."
                                )));
                            }
                            thread::sleep(Duration::from_millis(250));
                        }
                        if cancel_worker.load(Ordering::Relaxed) {
                            break;
                        }

                        match virustotal::query_hash(key, &sha) {
                            Ok(rep) => {
                                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                                if rep.malicious > 0 {
                                    threats.fetch_add(1, Ordering::Relaxed);
                                }
                                {
                                    let mut guard = cache.lock().unwrap();
                                    guard.insert(sha.to_lowercase(), rep.clone());
                                    virustotal::save_cache(&guard);
                                }
                                let _ = tx.send(VtScanMsg::Result {
                                    exe_path_key: job.exe_path_key,
                                    sha256: sha,
                                    status: VtStatus::Checked(rep),
                                });
                                let _ = tx.send(VtScanMsg::Status(format!(
                                    "Escaneo paralelo ({mode_label}): {d}/{total}"
                                )));
                            }
                            Err(VtQueryError::RateLimited) => {
                                if job.retries < 3 {
                                    job.retries += 1;
                                    let retry_key = job.exe_path_key.clone();
                                    job.existing_sha = Some(sha);
                                    cooldown_until.fetch_max(
                                        now_unix().saturating_add(VT_RATE_LIMIT_COOLDOWN_SECS),
                                        Ordering::Relaxed,
                                    );
                                    queue.lock().unwrap().push_front(job);
                                    let _ = tx.send(VtScanMsg::Queued(retry_key));
                                    let _ = tx.send(VtScanMsg::Status(format!(
                                        "Cuota VT (429): pausando {VT_RATE_LIMIT_COOLDOWN_SECS}s antes de reintentar..."
                                    )));
                                } else {
                                    let msg = VtQueryError::RateLimited.message();
                                    {
                                        let mut guard = stop_note.lock().unwrap();
                                        if guard.is_none() {
                                            *guard = Some(msg.clone());
                                        }
                                    }
                                    cancel_worker.store(true, Ordering::Relaxed);
                                    let _ = tx.send(VtScanMsg::Result {
                                        exe_path_key: job.exe_path_key,
                                        sha256: sha,
                                        status: VtStatus::Error(msg),
                                    });
                                    break;
                                }
                            }
                            Err(err @ VtQueryError::Unauthorized) => {
                                let msg = err.message();
                                {
                                    let mut guard = stop_note.lock().unwrap();
                                    if guard.is_none() {
                                        *guard = Some(msg.clone());
                                    }
                                }
                                cancel_worker.store(true, Ordering::Relaxed);
                                let _ = tx.send(VtScanMsg::Result {
                                    exe_path_key: job.exe_path_key,
                                    sha256: sha,
                                    status: VtStatus::Error(msg),
                                });
                                break;
                            }
                            Err(err) => {
                                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                                let _ = tx.send(VtScanMsg::Result {
                                    exe_path_key: job.exe_path_key,
                                    sha256: sha,
                                    status: VtStatus::Error(err.message()),
                                });
                                let _ = tx.send(VtScanMsg::Status(format!(
                                    "Escaneo paralelo ({mode_label}): {d}/{total}"
                                )));
                            }
                        }
                    });
                }
            });

            let note = stop_note.into_inner().unwrap();
            let note = if note.is_none() && cancel_worker.load(Ordering::Relaxed) {
                Some("Escaneo pausado.".into())
            } else {
                note
            };
            let _ = tx.send(VtScanMsg::Finished {
                checked: done.load(Ordering::Relaxed),
                threats: threats.load(Ordering::Relaxed),
                from_cache: from_cache.load(Ordering::Relaxed),
                note,
            });
        });
        self.vt_rx = Some(rx);
    }

    fn on_key_processes(&mut self, code: KeyCode) {
        if self.proc_vt_editing_key {
            match code {
                KeyCode::Esc => {
                    self.proc_vt_editing_key = false;
                    self.proc_vt_key_input.clear();
                }
                KeyCode::Backspace => {
                    self.proc_vt_key_input.pop();
                }
                KeyCode::Enter => match virustotal::save_api_key(&self.proc_vt_key_input) {
                    Ok(path) => {
                        self.proc_vt_editing_key = false;
                        self.proc_vt_key_input.clear();
                        self.notice = Some(format!("VT API Key guardada en {}", path.display()));
                        if !self.processes.is_empty() && !self.proc_vt_running {
                            self.start_vt_scan_batch(false, true);
                        }
                    }
                    Err(e) => self.notice = Some(e),
                },
                KeyCode::Char(c) => self.proc_vt_key_input.push(c),
                _ => {}
            }
            return;
        }

        if self.proc_loading {
            if matches!(code, KeyCode::Esc | KeyCode::Char('q')) {
                self.cancel_vt_scan();
                self.screen = Screen::MainMenu;
            }
            return;
        }

        if let Some(target_pid) = self.proc_confirm_kill {
            match code {
                KeyCode::Enter | KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.proc_confirm_kill = None;
                    if let Some(entry) = self.processes.iter().find(|p| p.pid == target_pid).cloned() {
                        match processes::terminate_process(&entry, self.dry_run) {
                            Ok(msg) => {
                                let audit = AuditReport {
                                    timestamp_unix: now_unix(),
                                    timestamp_text: String::new(),
                                    detected_os: self.os.raw_caption.clone(),
                                    profile_used: "Explorador de Procesos (Terminar)".into(),
                                    dry_run: self.dry_run,
                                    restore_point_status: "N/A (terminación de proceso)".into(),
                                    steps: vec![AuditStepEntry {
                                        id: format!("kill_{}", entry.pid),
                                        title: format!("{} (PID {})", entry.name, entry.pid),
                                        status: "ok".into(),
                                        details: vec![
                                            entry.exe_path.clone().unwrap_or_default(),
                                            entry.sha256.clone().unwrap_or_default(),
                                        ],
                                    }],
                                };
                                let _ = write_audit_report(&audit);
                                self.processes.retain(|p| p.pid != target_pid);
                                let vis_len = self.visible_process_indices().len();
                                if vis_len == 0 {
                                    self.proc_cursor = 0;
                                } else {
                                    self.proc_cursor = self.proc_cursor.min(vis_len - 1);
                                }
                                self.notice = Some(msg);
                            }
                            Err(err) => {
                                let audit = AuditReport {
                                    timestamp_unix: now_unix(),
                                    timestamp_text: String::new(),
                                    detected_os: self.os.raw_caption.clone(),
                                    profile_used: "Explorador de Procesos (Terminar)".into(),
                                    dry_run: self.dry_run,
                                    restore_point_status: "N/A (terminación de proceso)".into(),
                                    steps: vec![AuditStepEntry {
                                        id: format!("kill_{}", entry.pid),
                                        title: format!("{} (PID {})", entry.name, entry.pid),
                                        status: "failed".into(),
                                        details: vec![err.clone()],
                                    }],
                                };
                                let _ = write_audit_report(&audit);
                                self.notice = Some(err);
                            }
                        }
                    }
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.proc_confirm_kill = None;
                    self.notice = Some("Terminación cancelada.".into());
                }
                _ => {}
            }
            return;
        }

        if code == KeyCode::F(2) {
            self.proc_vt_editing_key = true;
            self.proc_vt_key_input.clear();
            return;
        }

        let len = self.visible_process_indices().len();
        match code {
            KeyCode::Up if len > 0 => {
                self.proc_cursor = (self.proc_cursor + len - 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Down if len > 0 => {
                self.proc_cursor = (self.proc_cursor + 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.cancel_vt_scan();
                self.start_processes_scan();
            }
            KeyCode::Char('v') | KeyCode::Char('V') => self.start_vt_scan_single(),
            KeyCode::Char('a') | KeyCode::Char('A') => self.start_vt_scan_batch(true, false),
            KeyCode::Char('s') | KeyCode::Char('S') => {
                if self.proc_vt_running {
                    self.cancel_vt_scan();
                    self.proc_vt_status = Some("Escaneo VT pausado por el usuario.".into());
                } else {
                    self.start_vt_scan_batch(false, false);
                }
            }
            KeyCode::Char('f') | KeyCode::Char('F') => {
                self.proc_filter = self.proc_filter.next();
                self.proc_cursor = 0;
                self.detail_scroll = 0;
            }
            KeyCode::Char('t') | KeyCode::Char('T') => {
                self.proc_view = self.proc_view.toggle();
                self.proc_cursor = 0;
                self.detail_scroll = 0;
            }
            KeyCode::Char('k') | KeyCode::Char('K') => {
                if let Some(entry) = self.selected_process().cloned() {
                    if entry.is_critical_system {
                        self.notice = Some(format!(
                            "Bloqueado: '{}' (PID {}) es un proceso crítico del sistema.",
                            entry.name, entry.pid
                        ));
                    } else if !self.can_apply() {
                        self.notice = Some(
                            "Se necesitan permisos de administrador para terminar procesos.".into(),
                        );
                    } else {
                        self.proc_confirm_kill = Some(entry.pid);
                    }
                }
            }
            KeyCode::Char('g') | KeyCode::Char('G') => {
                if let Some(entry) = self.selected_process().cloned() {
                    self.cancel_vt_scan();
                    self.history = load_history();
                    self.reset_ai_session();
                    self.screen = Screen::AiAssistant;
                    self.send_ai_turn(entry.to_ai_prompt());
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                self.cancel_vt_scan();
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn on_key_history(&mut self, code: KeyCode) {
        if self.undo_running {
            return;
        }
        if self.undo_confirm {
            match code {
                KeyCode::Enter | KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.undo_confirm = false;
                    self.start_undo_last_run();
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.undo_confirm = false;
                }
                _ => {}
            }
            return;
        }

        if matches!(code, KeyCode::Char('z') | KeyCode::Char('Z')) {
            if self.undo_snapshot.is_none() {
                self.notice = Some("No hay optimización reciente guardada para deshacer.".into());
            } else if !self.can_apply() {
                self.notice = Some("Se necesitan permisos de administrador para deshacer cambios.".into());
            } else {
                self.undo_confirm = true;
            }
            return;
        }

        if self.history.is_empty() {
            if matches!(code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                self.screen = Screen::MainMenu;
            }
            return;
        }
        let len = self.history.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.history_cursor = (self.history_cursor + len - 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.history_cursor = (self.history_cursor + 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn on_key_office_profile(&mut self, code: KeyCode) {
        if self.office_running {
            return;
        }
        if self.office_confirm_clone {
            match code {
                KeyCode::Enter | KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.office_confirm_clone = false;
                    self.start_office_clone();
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.office_confirm_clone = false;
                }
                _ => {}
            }
            return;
        }

        match code {
            KeyCode::Up | KeyCode::Char('k') | KeyCode::Down | KeyCode::Char('j') => {
                self.office_cursor = if self.office_cursor == 0 { 1 } else { 0 };
            }
            KeyCode::Char('1') => self.office_cursor = 0,
            KeyCode::Char('2') => self.office_cursor = 1,
            KeyCode::Enter => {
                if self.office_cursor == 0 {
                    match office_profile::capture_office_profile(&self.os.raw_caption, self.dry_run) {
                        Ok((profile, path)) => {
                            let count = profile.total_items();
                            self.office_profile = Some(profile);
                            let msg = format!(
                                "Perfil guardado ({count} elementos) en {}",
                                path.display()
                            );
                            self.office_status = Some(msg.clone());
                            self.notice = Some(msg);
                        }
                        Err(e) => {
                            let msg = format!("Error al guardar perfil: {e}");
                            self.office_status = Some(msg.clone());
                            self.notice = Some(msg);
                        }
                    }
                } else if self.office_profile.is_none() {
                    self.notice = Some("Primero guarda un perfil con la opción 1 en una PC configurada.".into());
                } else if !self.can_apply() {
                    self.notice = Some("Se necesitan permisos de administrador para clonar el perfil.".into());
                } else {
                    self.office_confirm_clone = true;
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn start_undo_last_run(&mut self) {
        let Some(snap) = self.undo_snapshot.clone() else {
            return;
        };
        let os_caption = self.os.raw_caption.clone();
        let dry_run = self.dry_run;
        self.undo_running = true;
        self.undo_log.clear();
        let (tx, rx) = mpsc::channel();
        self.undo_rx = Some(rx);

        thread::spawn(move || {
            let tx_log = tx.clone();
            let res = tweak_undo::apply_undo_snapshot(&snap, dry_run, |line| {
                let _ = tx_log.send(UndoWorkerMsg::Log(log_line(line)));
            });
            let (status_str, details, ok) = match &res {
                Ok(lines) => ("ok".to_string(), lines.clone(), true),
                Err(e) => ("failed".to_string(), vec![e.clone()], false),
            };
            if ok {
                tweak_undo::clear_undo_snapshot();
            }
            let report = AuditReport {
                timestamp_unix: now_unix(),
                timestamp_text: String::new(),
                detected_os: os_caption,
                profile_used: format!("Deshacer: {}", snap.profile_used),
                dry_run,
                restore_point_status: "Reversión instantánea EMA".into(),
                steps: vec![AuditStepEntry {
                    id: "undo_last_optimization".into(),
                    title: format!("Revertir {} ({} ajustes)", snap.profile_used, snap.items.len()),
                    status: status_str,
                    details,
                }],
            };
            let _ = write_audit_report(&report);
            let _ = tx.send(UndoWorkerMsg::Finished(res.map(|l| l.len())));
        });
    }

    fn start_office_clone(&mut self) {
        let Some(profile) = self.office_profile.clone() else {
            return;
        };
        let os_caption = self.os.raw_caption.clone();
        let dry_run = self.dry_run;
        self.office_running = true;
        self.office_log.clear();
        self.office_status = None;
        let (tx, rx) = mpsc::channel();
        self.office_rx = Some(rx);

        thread::spawn(move || {
            let tx_log = tx.clone();
            let res = office_profile::apply_office_profile(&profile, dry_run, |line| {
                let _ = tx_log.send(OfficeWorkerMsg::Log(log_line(line)));
            });
            let (status_str, details) = match &res {
                Ok(lines) => ("ok".to_string(), lines.clone()),
                Err(e) => ("failed".to_string(), vec![e.clone()]),
            };
            let report = AuditReport {
                timestamp_unix: now_unix(),
                timestamp_text: String::new(),
                detected_os: os_caption,
                profile_used: format!("Clonar Perfil: {}", profile.hostname),
                dry_run,
                restore_point_status: "Perfil de oficina (proxy/red/impresoras)".into(),
                steps: vec![AuditStepEntry {
                    id: "office_profile_clone".into(),
                    title: format!("Clonar perfil de {}", profile.hostname),
                    status: status_str,
                    details,
                }],
            };
            let _ = write_audit_report(&report);
            let _ = tx.send(OfficeWorkerMsg::Finished(res.map(|l| l.len())));
        });
    }

    fn reset_ai_session(&mut self) {
        self.ai_stage = AiStage::PickProblem;
        self.ai_choice = 0;
        self.ai_iteration = 0;
        self.ai_turns.clear();
        self.ai_input.clear();
        self.ai_answer = None;
        self.ai_detected_proxy = crate::utils::http::detect_system_proxy();
        self.detail_scroll = 0;
    }

    fn send_ai_turn(&mut self, user_text: String) {
        if self.ai_iteration >= MAX_ITERATIONS {
            self.notice = Some("Límite de 4 iteraciones alcanzado. Presiona R para nueva consulta.".into());
            return;
        }
        self.ai_turns.push(AiTurn {
            role: "user",
            text: user_text,
        });
        self.ai_iteration += 1;
        self.ai_input.clear();
        self.ai_loading = true;
        let turns = self.ai_turns.clone();
        let os = self.os.clone();
        let history = self.history.clone();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let answer = gemini::ask_assistant(&turns, &os, &history);
            let _ = tx.send(answer);
        });
        self.ai_rx = Some(rx);
    }

    fn on_key_ai(&mut self, code: KeyCode) {
        if self.ai_loading {
            return;
        }
        if self.ai_editing_key {
            match code {
                KeyCode::Esc => {
                    self.ai_editing_key = false;
                    self.ai_key_input.clear();
                }
                KeyCode::Backspace => {
                    self.ai_key_input.pop();
                }
                KeyCode::Enter => match gemini::save_api_key(&self.ai_key_input) {
                    Ok(path) => {
                        self.ai_editing_key = false;
                        self.ai_key_input.clear();
                        self.notice = Some(format!("API Key guardada en {}", path.display()));
                    }
                    Err(e) => self.notice = Some(e),
                },
                KeyCode::Char(c) => self.ai_key_input.push(c),
                _ => {}
            }
            return;
        }

        if code == KeyCode::F(2) {
            self.ai_editing_key = true;
            self.ai_key_input.clear();
            return;
        }

        match self.ai_stage {
            AiStage::PickProblem => {
                let len = PRESET_PROBLEMS.len();
                match code {
                    KeyCode::Up | KeyCode::Char('k') => self.ai_choice = (self.ai_choice + len - 1) % len,
                    KeyCode::Down | KeyCode::Char('j') => self.ai_choice = (self.ai_choice + 1) % len,
                    KeyCode::Char('1') => self.ai_choice = 0,
                    KeyCode::Char('2') => self.ai_choice = 1,
                    KeyCode::Char('3') => self.ai_choice = 2,
                    KeyCode::Char('4') => self.ai_choice = 3,
                    KeyCode::Char('5') => self.ai_choice = 4,
                    KeyCode::Enter => {
                        let (_, prompt) = PRESET_PROBLEMS[self.ai_choice];
                        if prompt.is_empty() {
                            self.ai_input.clear();
                            self.ai_stage = AiStage::TypeCustom;
                        } else {
                            self.send_ai_turn(prompt.to_string());
                        }
                    }
                    KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
                    _ => {}
                }
            }
            AiStage::TypeCustom => match code {
                KeyCode::Esc => {
                    self.ai_input.clear();
                    self.ai_stage = if self.ai_iteration == 0 {
                        AiStage::PickProblem
                    } else {
                        AiStage::ShowAnswer
                    };
                }
                KeyCode::Backspace => {
                    self.ai_input.pop();
                }
                KeyCode::Enter => {
                    let q = self.ai_input.trim().to_string();
                    if q.is_empty() {
                        self.notice = Some("Escribe brevemente el problema antes de enviar.".into());
                    } else {
                        self.send_ai_turn(q);
                    }
                }
                KeyCode::Char(c) => self.ai_input.push(c),
                _ => {}
            },
            AiStage::ShowAnswer => {
                if self.ai_iteration >= MAX_ITERATIONS {
                    match code {
                        KeyCode::Up | KeyCode::Char('k') => {
                            self.detail_scroll = self.detail_scroll.saturating_sub(1);
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            self.detail_scroll = self.detail_scroll.saturating_add(1);
                        }
                        KeyCode::Char('r') | KeyCode::Char('R') => self.reset_ai_session(),
                        KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
                        _ => {}
                    }
                    return;
                }
                let len = FOLLOWUP_OPTIONS.len();
                match code {
                    KeyCode::Left | KeyCode::Char('w') | KeyCode::Char('W') => {
                        self.detail_scroll = self.detail_scroll.saturating_sub(2);
                    }
                    KeyCode::Right | KeyCode::Char('s') | KeyCode::Char('S') => {
                        self.detail_scroll = self.detail_scroll.saturating_add(2);
                    }
                    KeyCode::Up | KeyCode::Char('k') => self.ai_choice = (self.ai_choice + len - 1) % len,
                    KeyCode::Down | KeyCode::Char('j') => self.ai_choice = (self.ai_choice + 1) % len,
                    KeyCode::Char('1') => self.ai_choice = 0,
                    KeyCode::Char('2') => self.ai_choice = 1,
                    KeyCode::Char('3') => self.ai_choice = 2,
                    KeyCode::Char('4') => self.ai_choice = 3,
                    KeyCode::Char('r') | KeyCode::Char('R') => self.reset_ai_session(),
                    KeyCode::Enter => match self.ai_choice {
                        0 => self.reset_ai_session(),
                        3 => {
                            self.ai_input.clear();
                            self.ai_stage = AiStage::TypeCustom;
                        }
                        idx => {
                            let (_, prompt) = FOLLOWUP_OPTIONS[idx];
                            self.send_ai_turn(prompt.to_string());
                        }
                    },
                    KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
                    _ => {}
                }
            }
        }
    }

    fn on_key_printer_mode(&mut self, code: KeyCode) {
        let len = PrinterMode::ALL.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.printer_mode_index = (self.printer_mode_index + len - 1) % len;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.printer_mode_index = (self.printer_mode_index + 1) % len;
            }
            KeyCode::Char('1') => self.printer_mode_index = 0,
            KeyCode::Char('2') => self.printer_mode_index = 1,
            KeyCode::Char('3') => self.printer_mode_index = 2,
            KeyCode::Enter => {
                let mode = PrinterMode::ALL[self.printer_mode_index];
                if self.printer_cfg.mode != mode {
                    self.printer_cfg = PrinterConfig {
                        mode,
                        ..Default::default()
                    };
                }
                self.installed_drivers = network_printers::list_installed_drivers(self.dry_run);
                self.driver_picker_open = false;
                self.driver_picker_cursor = 0;
                if self.printer_cfg.driver_model.is_empty()
                    && (mode == PrinterMode::ConnectTcpIp || self.printer_cfg.use_local_port_bypass)
                {
                    if let Some(first) = self.installed_drivers.first() {
                        self.printer_cfg.driver_model = first.clone();
                    }
                }
                self.printer_field_index = 0;
                self.screen = Screen::PrinterForm;
            }
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn on_key_printer_form(&mut self, code: KeyCode) {
        if self.driver_picker_open {
            let len = self.installed_drivers.len();
            match code {
                KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                    self.driver_picker_cursor = (self.driver_picker_cursor + len - 1) % len;
                }
                KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                    self.driver_picker_cursor = (self.driver_picker_cursor + 1) % len;
                }
                KeyCode::Enter if len > 0 => {
                    if let Some(chosen) = self.installed_drivers.get(self.driver_picker_cursor) {
                        self.printer_cfg.driver_model = chosen.clone();
                        self.printer_cfg.driver_inf.clear();
                        self.notice = Some(format!("Driver seleccionado: {chosen}"));
                    }
                    self.driver_picker_open = false;
                }
                KeyCode::Esc | KeyCode::F(2) => {
                    self.driver_picker_open = false;
                }
                _ => {}
            }
            return;
        }

        if self.share_picker_open {
            let len = self.discovered_shares.len();
            match code {
                KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                    self.share_picker_cursor = (self.share_picker_cursor + len - 1) % len;
                }
                KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                    self.share_picker_cursor = (self.share_picker_cursor + 1) % len;
                }
                KeyCode::Enter if len > 0 => {
                    if let Some(unc) = self.discovered_shares.get(self.share_picker_cursor) {
                        self.printer_cfg.target = unc.clone();
                        if self.printer_cfg.printer_name.trim().is_empty() {
                            if let Some(share) = unc.rsplit('\\').next() {
                                self.printer_cfg.printer_name = share.replace('_', " ");
                            }
                        }
                        self.notice = Some(format!("Impresora seleccionada: {unc}"));
                    }
                    self.share_picker_open = false;
                }
                KeyCode::Esc | KeyCode::F(3) => {
                    self.share_picker_open = false;
                }
                _ => {}
            }
            return;
        }

        let fields = self.printer_fields();
        let len = fields.len();
        let current = fields[self.printer_field_index];

        match code {
            KeyCode::F(3) if self.printer_cfg.mode == PrinterMode::ConnectShared => {
                match network_printers::discover_shared_printers(&self.printer_cfg.target, self.dry_run) {
                    Ok(shares) => {
                        self.discovered_shares = shares;
                        self.share_picker_cursor = 0;
                        self.share_picker_open = true;
                    }
                    Err(msg) => self.notice = Some(msg),
                }
            }
            KeyCode::F(2) => {
                if self.installed_drivers.is_empty() {
                    self.installed_drivers = network_printers::list_installed_drivers(self.dry_run);
                }
                if let Some(pos) = self
                    .installed_drivers
                    .iter()
                    .position(|d| d.eq_ignore_ascii_case(&self.printer_cfg.driver_model))
                {
                    self.driver_picker_cursor = pos;
                } else {
                    self.driver_picker_cursor = 0;
                }
                self.driver_picker_open = true;
            }
            KeyCode::Left if current == PrinterField::DriverModel && !self.installed_drivers.is_empty() => {
                let dlen = self.installed_drivers.len();
                let cur = self
                    .installed_drivers
                    .iter()
                    .position(|d| d.eq_ignore_ascii_case(&self.printer_cfg.driver_model))
                    .unwrap_or(0);
                let next = (cur + dlen - 1) % dlen;
                self.printer_cfg.driver_model = self.installed_drivers[next].clone();
                self.printer_cfg.driver_inf.clear();
            }
            KeyCode::Right if current == PrinterField::DriverModel && !self.installed_drivers.is_empty() => {
                let dlen = self.installed_drivers.len();
                let cur = self
                    .installed_drivers
                    .iter()
                    .position(|d| d.eq_ignore_ascii_case(&self.printer_cfg.driver_model))
                    .unwrap_or(dlen - 1);
                let next = (cur + 1) % dlen;
                self.printer_cfg.driver_model = self.installed_drivers[next].clone();
                self.printer_cfg.driver_inf.clear();
            }
            KeyCode::Up | KeyCode::BackTab => {
                self.printer_field_index = (self.printer_field_index + len - 1) % len;
            }
            KeyCode::Down | KeyCode::Tab => {
                self.printer_field_index = (self.printer_field_index + 1) % len;
            }
            KeyCode::Esc => self.screen = Screen::PrinterMode,
            KeyCode::Enter => match network_printers::validate_config(&self.printer_cfg) {
                Ok(()) => self.screen = Screen::PrinterConfirm,
                Err(msg) => self.notice = Some(msg),
            },
            KeyCode::Backspace => {
                if let Some(buf) = self.field_buf_mut(current) {
                    buf.pop();
                }
            }
            KeyCode::Char(' ') if current == PrinterField::LocalPortBypass => {
                self.printer_cfg.use_local_port_bypass = !self.printer_cfg.use_local_port_bypass;
                if self.printer_cfg.use_local_port_bypass && self.printer_cfg.driver_model.is_empty() {
                    if let Some(first) = self.installed_drivers.first() {
                        self.printer_cfg.driver_model = first.clone();
                    }
                }
            }
            KeyCode::Char(c) => {
                if current == PrinterField::LocalPortBypass {
                    if c == 'x' || c == 'X' {
                        self.printer_cfg.use_local_port_bypass =
                            !self.printer_cfg.use_local_port_bypass;
                        if self.printer_cfg.use_local_port_bypass
                            && self.printer_cfg.driver_model.is_empty()
                        {
                            if let Some(first) = self.installed_drivers.first() {
                                self.printer_cfg.driver_model = first.clone();
                            }
                        }
                    }
                } else if let Some(buf) = self.field_buf_mut(current) {
                    buf.push(c);
                }
            }
            _ => {}
        }
    }

    fn field_buf_mut(&mut self, field: PrinterField) -> Option<&mut String> {
        match field {
            PrinterField::Target => Some(&mut self.printer_cfg.target),
            PrinterField::PrinterName => Some(&mut self.printer_cfg.printer_name),
            PrinterField::DriverInf => Some(&mut self.printer_cfg.driver_inf),
            PrinterField::DriverModel => Some(&mut self.printer_cfg.driver_model),
            PrinterField::Username => Some(&mut self.printer_cfg.username),
            PrinterField::Password => Some(&mut self.printer_cfg.password),
            PrinterField::LocalPortBypass => None,
        }
    }

    fn on_key_printer_confirm(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
            }
            KeyCode::Enter => {
                if self.can_apply() {
                    self.start_printer_run();
                } else {
                    self.notice = Some(
                        "Se necesitan permisos de administrador. Haz clic derecho y elige 'Ejecutar como administrador'.".into(),
                    );
                }
            }
            KeyCode::Esc => self.screen = Screen::PrinterForm,
            _ => {}
        }
    }

    fn start_corposalud_scan(&mut self) {
        self.corpo_loading = true;
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let rep = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::Report(rep));
        });
        self.corpo_rx = Some(rx);
    }

    fn start_corposalud_autofix(&mut self) {
        if !self.can_apply() {
            self.notice = Some(
                "Se necesitan permisos de administrador para auto-configurar CORPOSALUD.".into(),
            );
            return;
        }
        self.corpo_loading = true;
        self.corpo_confirm_uninstall = false;
        self.corpo_progress_title = "Auto-configuración CORPOSALUD en curso (no cierres EMA)".into();
        self.corpo_progress_done = 0;
        self.corpo_progress_total = 7;
        self.corpo_activity_log.clear();
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let tx_log = tx.clone();
            let results = corposalud::apply_auto_fixes_with_log(dry_run, |done, total, line| {
                let _ = tx_log.send(CorpoWorkerMsg::Progress {
                    done,
                    total,
                    line: line.to_string(),
                });
            });
            let _ = tx.send(CorpoWorkerMsg::Progress {
                done: 7,
                total: 7,
                line: "[..] Re-auditando estación CORPOSALUD...".into(),
            });
            let refreshed = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::ActionDone {
                label: "CORPOSALUD: Auto-configuración Windows".into(),
                results,
                refreshed,
            });
        });
        self.corpo_rx = Some(rx);
    }

    fn open_corposalud_deploy_selector(&mut self) {
        if !self.can_apply() {
            self.notice = Some(
                "Se necesitan permisos de administrador para desplegar el paquete CORPOSALUD."
                    .into(),
            );
            return;
        }
        let Some(pkg) = self
            .corpo_report
            .as_ref()
            .and_then(|r| r.package.clone())
            .or_else(corposalud::detect_package)
        else {
            self.notice = Some(
                "No se detectó la carpeta 'corposalud_pkg' junto a EMA. Cópiala al lado del .exe."
                    .into(),
            );
            return;
        };
        let opts = DeployOptions::smart_defaults(self.corpo_report.as_ref(), &pkg);
        self.corpo_deploy_opts = Some(opts);
        self.corpo_deploy_mode_cursor = 0;
        self.corpo_deploy_cursor = 0;
        self.corpo_deploy_step = CorpoDeployStep::ChooseMode;
        self.corpo_confirm_uninstall = false;
        self.detail_scroll = 0;
    }

    fn start_corposalud_deploy(&mut self, opts: DeployOptions) {
        if !self.can_apply() {
            self.notice = Some(
                "Se necesitan permisos de administrador para desplegar el paquete CORPOSALUD."
                    .into(),
            );
            return;
        }
        let Some(pkg) = self
            .corpo_report
            .as_ref()
            .and_then(|r| r.package.clone())
            .or_else(corposalud::detect_package)
        else {
            self.notice = Some(
                "No se detectó la carpeta 'corposalud_pkg' junto a EMA. Cópiala al lado del .exe."
                    .into(),
            );
            return;
        };
        self.corpo_loading = true;
        self.corpo_confirm_uninstall = false;
        self.corpo_deploy_step = CorpoDeployStep::None;
        self.corpo_progress_title = "Despliegue CORPOSALUD en curso (no cierres EMA)".into();
        self.corpo_progress_done = 0;
        self.corpo_progress_total = 1;
        self.corpo_activity_log.clear();
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let tx_log = tx.clone();
            let results = corposalud::deploy_zero_touch_package_with_options(
                &pkg,
                &opts,
                dry_run,
                |done, total, line| {
                    let _ = tx_log.send(CorpoWorkerMsg::Progress {
                        done,
                        total,
                        line: line.to_string(),
                    });
                },
            );
            let _ = tx.send(CorpoWorkerMsg::Progress {
                done: 1,
                total: 1,
                line: "[..] Re-auditando estación CORPOSALUD...".into(),
            });
            let refreshed = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::ActionDone {
                label: "CORPOSALUD: Despliegue selectivo".into(),
                results,
                refreshed,
            });
        });
        self.corpo_rx = Some(rx);
    }

    fn start_corposalud_uninstall(&mut self) {
        if !self.can_apply() {
            self.notice = Some(
                "Se necesitan permisos de administrador para desinstalar el módulo CORPOSALUD."
                    .into(),
            );
            return;
        }
        let pkg = self
            .corpo_report
            .as_ref()
            .and_then(|r| r.package.clone())
            .or_else(corposalud::detect_package);
        self.corpo_loading = true;
        self.corpo_confirm_uninstall = false;
        self.corpo_progress_title = "Desinstalación CORPOSALUD en curso (no cierres EMA)".into();
        self.corpo_progress_done = 0;
        self.corpo_progress_total = 9;
        self.corpo_activity_log.clear();
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let tx_log = tx.clone();
            let results = corposalud::uninstall_corposalud_with_log(
                pkg.as_ref(),
                dry_run,
                |done, total, line| {
                    let _ = tx_log.send(CorpoWorkerMsg::Progress {
                        done,
                        total,
                        line: line.to_string(),
                    });
                },
            );
            let _ = tx.send(CorpoWorkerMsg::Progress {
                done: 9,
                total: 9,
                line: "[..] Re-auditando estación CORPOSALUD...".into(),
            });
            let refreshed = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::ActionDone {
                label: "CORPOSALUD: Desinstalación completa".into(),
                results,
                refreshed,
            });
        });
        self.corpo_rx = Some(rx);
    }

    fn on_key_repair(&mut self, code: KeyCode) {
        if self.repair_running {
            return;
        }
        let len = self.repair_tasks.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                self.repair_cursor = (self.repair_cursor + len - 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                self.repair_cursor = (self.repair_cursor + 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Char(' ') if len > 0 => {
                self.repair_selected[self.repair_cursor] = !self.repair_selected[self.repair_cursor];
            }
            KeyCode::Enter => {
                if !self.can_apply() {
                    self.notice = Some(
                        "Se necesitan permisos de administrador para ejecutar reparaciones.".into(),
                    );
                    return;
                }
                let plan: Vec<usize> = self
                    .repair_selected
                    .iter()
                    .enumerate()
                    .filter(|(_, on)| **on)
                    .map(|(i, _)| i)
                    .collect();
                if plan.is_empty() {
                    self.notice = Some("Marca al menos una reparación con la barra espaciadora.".into());
                    return;
                }
                self.start_repair_run(plan);
            }
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
    }

    fn start_repair_run(&mut self, plan: Vec<usize>) {
        self.repair_running = true;
        self.repair_plan = plan.clone();
        self.repair_log.clear();
        for &idx in &plan {
            if let Some(st) = self.repair_statuses.get_mut(idx) {
                *st = StepStatus::Pending;
            }
        }
        let jobs: Vec<(usize, RepairTask)> = plan
            .into_iter()
            .map(|idx| (idx, self.repair_tasks[idx].clone()))
            .collect();
        let os_caption = self.os.raw_caption.clone();
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut audit_steps = Vec::new();
            for (idx, task) in jobs {
                let _ = tx.send(RepairWorkerMsg::StepStarted(idx));
                let tx_log = tx.clone();
                let res = repair::run_repair_with_log(&task, dry_run, |line| {
                    let _ = tx_log.send(RepairWorkerMsg::Log(line.to_string()));
                });
                match &res {
                    Ok(lines) => audit_steps.push(AuditStepEntry {
                        id: task.id.into(),
                        title: task.title.into(),
                        status: "ok".into(),
                        details: lines.clone(),
                    }),
                    Err(e) => audit_steps.push(AuditStepEntry {
                        id: task.id.into(),
                        title: task.title.into(),
                        status: "failed".into(),
                        details: vec![e.clone()],
                    }),
                }
                let _ = tx.send(RepairWorkerMsg::StepFinished(idx, res));
            }
            let report = AuditReport {
                timestamp_unix: now_unix(),
                timestamp_text: String::new(),
                detected_os: os_caption,
                profile_used: "Reparación Rápida".into(),
                dry_run,
                restore_point_status: "Mantenimiento nativo Windows".into(),
                steps: audit_steps,
            };
            let _ = write_audit_report(&report);
            let _ = tx.send(RepairWorkerMsg::Finished);
        });
        self.repair_rx = Some(rx);
    }

    fn on_key_corposalud(&mut self, code: KeyCode) {
        if self.corpo_loading {
            return;
        }
        if self.corpo_deploy_step == CorpoDeployStep::ChooseMode {
            const MODE_COUNT: usize = 3;
            match code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.corpo_deploy_mode_cursor =
                        (self.corpo_deploy_mode_cursor + MODE_COUNT - 1) % MODE_COUNT;
                    self.detail_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.corpo_deploy_mode_cursor =
                        (self.corpo_deploy_mode_cursor + 1) % MODE_COUNT;
                    self.detail_scroll = 0;
                }
                KeyCode::Char('1') => {
                    self.corpo_deploy_mode_cursor = 0;
                    self.detail_scroll = 0;
                }
                KeyCode::Char('2') => {
                    self.corpo_deploy_mode_cursor = 1;
                    self.detail_scroll = 0;
                }
                KeyCode::Char('3') => {
                    self.corpo_deploy_mode_cursor = 2;
                    self.detail_scroll = 0;
                }
                KeyCode::Enter => {
                    let pkg = self
                        .corpo_report
                        .as_ref()
                        .and_then(|r| r.package.clone())
                        .or_else(corposalud::detect_package);
                    if let Some(pkg) = pkg {
                        match self.corpo_deploy_mode_cursor {
                            0 => {
                                let opts = DeployOptions::smart_defaults(
                                    self.corpo_report.as_ref(),
                                    &pkg,
                                );
                                self.corpo_deploy_step = CorpoDeployStep::None;
                                self.start_corposalud_deploy(opts);
                            }
                            1 => {
                                let opts = DeployOptions::all_for_package(&pkg);
                                self.corpo_deploy_step = CorpoDeployStep::None;
                                self.start_corposalud_deploy(opts);
                            }
                            _ => {
                                self.corpo_deploy_opts = Some(DeployOptions::smart_defaults(
                                    self.corpo_report.as_ref(),
                                    &pkg,
                                ));
                                self.corpo_deploy_cursor = 0;
                                self.corpo_deploy_step = CorpoDeployStep::Customize;
                                self.detail_scroll = 0;
                            }
                        }
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.corpo_deploy_step = CorpoDeployStep::None;
                }
                _ => {}
            }
            return;
        }
        if self.corpo_deploy_step == CorpoDeployStep::Customize {
            const OPT_COUNT: usize = 9;
            match code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.corpo_deploy_cursor = (self.corpo_deploy_cursor + OPT_COUNT - 1) % OPT_COUNT;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.corpo_deploy_cursor = (self.corpo_deploy_cursor + 1) % OPT_COUNT;
                }
                KeyCode::Char(' ') => {
                    if let (Some(opts), Some(pkg)) = (
                        self.corpo_deploy_opts.as_mut(),
                        self.corpo_report
                            .as_ref()
                            .and_then(|r| r.package.clone())
                            .or_else(corposalud::detect_package),
                    ) {
                        opts.toggle(self.corpo_deploy_cursor, &pkg);
                    }
                }
                KeyCode::Char('t') | KeyCode::Char('T') => {
                    if let Some(pkg) = self
                        .corpo_report
                        .as_ref()
                        .and_then(|r| r.package.clone())
                        .or_else(corposalud::detect_package)
                    {
                        self.corpo_deploy_opts = Some(DeployOptions::all_for_package(&pkg));
                    }
                }
                KeyCode::Char('f') | KeyCode::Char('F') => {
                    if let Some(pkg) = self
                        .corpo_report
                        .as_ref()
                        .and_then(|r| r.package.clone())
                        .or_else(corposalud::detect_package)
                    {
                        self.corpo_deploy_opts =
                            Some(DeployOptions::smart_defaults(self.corpo_report.as_ref(), &pkg));
                    }
                }
                KeyCode::Enter => {
                    if let Some(opts) = self.corpo_deploy_opts.clone() {
                        if opts.any_selected() {
                            self.corpo_deploy_step = CorpoDeployStep::None;
                            self.start_corposalud_deploy(opts);
                        } else {
                            self.notice = Some("Marca al menos un componente con Espacio.".into());
                        }
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.corpo_deploy_step = CorpoDeployStep::ChooseMode;
                }
                _ => {}
            }
            return;
        }
        if self.corpo_confirm_uninstall {
            match code {
                KeyCode::Enter | KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.corpo_confirm_uninstall = false;
                    self.start_corposalud_uninstall();
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.corpo_confirm_uninstall = false;
                }
                _ => {}
            }
            return;
        }
        let len = self.corpo_report.as_ref().map(|r| r.checks.len()).unwrap_or(0);
        match code {
            KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                self.corpo_cursor = (self.corpo_cursor + len - 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                self.corpo_cursor = (self.corpo_cursor + 1) % len;
                self.detail_scroll = 0;
            }
            KeyCode::Char('a') | KeyCode::Char('A') => self.start_corposalud_autofix(),
            KeyCode::Char('d') | KeyCode::Char('D') => self.open_corposalud_deploy_selector(),
            KeyCode::Char('u') | KeyCode::Char('U') => {
                if !self.can_apply() {
                    self.notice = Some(
                        "Se necesitan permisos de administrador para desinstalar el módulo CORPOSALUD."
                            .into(),
                    );
                } else {
                    self.corpo_confirm_uninstall = true;
                    self.detail_scroll = 0;
                }
            }
            KeyCode::Char('r') | KeyCode::Char('R') => self.start_corposalud_scan(),
            KeyCode::Char('g') | KeyCode::Char('G') => {
                if let Some(rep) = self.corpo_report.clone() {
                    self.history = load_history();
                    self.reset_ai_session();
                    self.screen = Screen::AiAssistant;
                    self.send_ai_turn(rep.to_ai_prompt());
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                self.corpo_confirm_uninstall = false;
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    pub fn start_tweak_scan(&mut self) {
        if self.tweak_scan_loading {
            return;
        }
        self.tweak_scan_loading = true;
        let tweaks = self.tweaks.clone();
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let states = tweaks::inspect_all_tweaks(&tweaks, dry_run);
            let _ = tx.send(states);
        });
        self.tweak_scan_rx = Some(rx);
    }

    pub fn tweak_summary_counts(&self) -> (usize, usize, usize) {
        let mut applied = 0usize;
        let mut partial = 0usize;
        let mut pending = 0usize;
        for st in self.tweak_states.iter().flatten() {
            match st {
                TweakLiveState::Applied => applied += 1,
                TweakLiveState::Partial { .. } => partial += 1,
                TweakLiveState::NotApplied => pending += 1,
                TweakLiveState::NotVerifiable => {}
            }
        }
        (applied, partial, pending)
    }

    fn start_run(&mut self) {
        let plan: Vec<usize> = self
            .selected
            .iter()
            .enumerate()
            .filter(|(_, on)| **on)
            .map(|(i, _)| i)
            .collect();
        let jobs: Vec<Tweak> = plan.iter().map(|i| self.tweaks[*i].clone()).collect();

        self.run = RunState {
            statuses: vec![StepStatus::Pending; plan.len()],
            plan,
            ..RunState::default()
        };
        self.screen = Screen::Running;
        self.rx = Some(spawn_worker(
            self.os.clone(),
            jobs,
            self.dry_run,
            self.profile().title().to_string(),
        ));
    }

    fn start_printer_run(&mut self) {
        let steps = network_printers::build_plan(&self.printer_cfg);
        self.printer_run = PrinterRunState {
            titles: steps.iter().map(|s| s.title.clone()).collect(),
            statuses: vec![StepStatus::Pending; steps.len()],
            activity_log: Vec::new(),
            audit_path: None,
            finished: false,
        };
        self.screen = Screen::PrinterRunning;
        self.printer_rx = Some(spawn_printer_worker(
            self.os.clone(),
            steps,
            self.dry_run,
            self.printer_cfg.mode.title().to_string(),
        ));
    }

    pub fn poll_worker(&mut self) {
        if let Some(rx) = &self.tweak_scan_rx {
            match rx.try_recv() {
                Ok(states) => {
                    self.tweak_states = states.into_iter().map(Some).collect();
                    self.tweak_scan_loading = false;
                    self.tweak_scan_rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.tweak_scan_loading = false;
                    self.tweak_scan_rx = None;
                }
            }
        }

        let mut refresh_tweaks = false;
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(msg) => match msg {
                        ProgressMsg::Log(line) => self.run.activity_log.push(line),
                        ProgressMsg::RestoreStarted => self.run.restore = Some(StepStatus::Running),
                        ProgressMsg::RestoreFinished(res) => match res {
                            Ok(_) => self.run.restore = Some(StepStatus::Ok),
                            Err(e) => {
                                self.run.restore = Some(StepStatus::Failed(e.clone()));
                                self.run.aborted = Some(e);
                            }
                        },
                        ProgressMsg::StepStarted(i) => self.run.statuses[i] = StepStatus::Running,
                        ProgressMsg::StepFinished(i, res) => {
                            self.run.statuses[i] = match res {
                                Ok(_) => StepStatus::Ok,
                                Err(e) => StepStatus::Failed(e),
                            }
                        }
                        ProgressMsg::Finished(path) => {
                            self.run.audit_path = path;
                            self.run.finished = true;
                            self.undo_snapshot = tweak_undo::load_undo_snapshot();
                            self.screen = Screen::Done;
                            refresh_tweaks = true;
                        }
                    },
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !self.run.finished {
                            self.run.finished = true;
                            self.run
                                .aborted
                                .get_or_insert("El proceso se detuvo inesperadamente.".into());
                            self.screen = Screen::Done;
                        }
                        self.rx = None;
                        break;
                    }
                }
            }
        }
        if refresh_tweaks {
            self.start_tweak_scan();
        }

        if let Some(rx) = &self.printer_rx {
            loop {
                match rx.try_recv() {
                    Ok(msg) => match msg {
                        PrinterProgressMsg::Log(line) => self.printer_run.activity_log.push(line),
                        PrinterProgressMsg::StepStarted(i) => {
                            self.printer_run.statuses[i] = StepStatus::Running;
                        }
                        PrinterProgressMsg::StepFinished(i, res) => {
                            self.printer_run.statuses[i] = match res {
                                Ok(_) => StepStatus::Ok,
                                Err(e) => StepStatus::Failed(e),
                            };
                        }
                        PrinterProgressMsg::Finished(path) => {
                            self.printer_run.audit_path = path;
                            self.printer_run.finished = true;
                            self.screen = Screen::PrinterDone;
                        }
                    },
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !self.printer_run.finished {
                            self.printer_run.finished = true;
                            self.screen = Screen::PrinterDone;
                        }
                        self.printer_rx = None;
                        break;
                    }
                }
            }
        }

        if let Some(rx) = &self.diag_rx {
            match rx.try_recv() {
                Ok(rep) => {
                    let steps: Vec<AuditStepEntry> = rep
                        .highlights
                        .iter()
                        .enumerate()
                        .map(|(i, h)| AuditStepEntry {
                            id: format!("diag_{i}"),
                            title: h.clone(),
                            status: if rep.overall == hardware::HealthLevel::Critical {
                                "failed".into()
                            } else {
                                "ok".into()
                            },
                            details: vec![format!(
                                "CPU {}% | RAM {}% | Discos: {} | Eventos 48h: {}",
                                rep.cpu_load_pct,
                                rep.ram_used_pct,
                                rep.disks.len(),
                                rep.events.len()
                            )],
                        })
                        .collect();
                    let audit = AuditReport {
                        timestamp_unix: now_unix(),
                        timestamp_text: String::new(),
                        detected_os: self.os.raw_caption.clone(),
                        profile_used: "Auto Diag + Fallas".into(),
                        dry_run: self.dry_run,
                        restore_point_status: "Solo lectura (sin cambios)".into(),
                        steps,
                    };
                    let _ = write_audit_report(&audit);
                    self.diag_report = Some(rep);
                    self.diag_loading = false;
                    self.diag_rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.diag_loading = false;
                    self.diag_rx = None;
                }
            }
        }

        if let Some(rx) = &self.disks_rx {
            match rx.try_recv() {
                Ok(rep) => {
                    let steps: Vec<AuditStepEntry> = rep
                        .disks
                        .iter()
                        .enumerate()
                        .map(|(i, d)| AuditStepEntry {
                            id: format!("disk_{i}"),
                            title: format!("{} ({} GB)", d.model, d.size_gb),
                            status: if d.health == hardware::HealthLevel::Critical {
                                "failed".into()
                            } else {
                                "ok".into()
                            },
                            details: vec![d.verdict.clone()],
                        })
                        .collect();
                    let audit = AuditReport {
                        timestamp_unix: now_unix(),
                        timestamp_text: String::new(),
                        detected_os: self.os.raw_caption.clone(),
                        profile_used: "Salud de Discos (SMART)".into(),
                        dry_run: self.dry_run,
                        restore_point_status: "Solo lectura (sin cambios)".into(),
                        steps,
                    };
                    let _ = write_audit_report(&audit);
                    self.disk_report = Some(rep);
                    self.disks_loading = false;
                    self.disks_rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.disks_loading = false;
                    self.disks_rx = None;
                }
            }
        }

        if let Some(rx) = &self.proc_rx {
            match rx.try_recv() {
                Ok(list) => {
                    self.processes = list;
                    self.proc_cursor = 0;
                    self.proc_loading = false;
                    self.proc_rx = None;
                    if self.dry_run || virustotal::load_api_key().is_some() {
                        self.start_vt_scan_batch(false, true);
                    } else {
                        self.proc_vt_status =
                            Some("Sin VT Key (presiona F2 para escaneo automático)".into());
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.proc_loading = false;
                    self.proc_rx = None;
                }
            }
        }

        if let Some(rx) = &self.vt_rx {
            let mut finished = false;
            loop {
                match rx.try_recv() {
                    Ok(msg) => match msg {
                        VtScanMsg::Status(s) => self.proc_vt_status = Some(s),
                        VtScanMsg::Queued(key) => {
                            for p in &mut self.processes {
                                if p.exe_path.as_deref().map(str::to_lowercase).as_deref()
                                    == Some(key.as_str())
                                {
                                    p.vt = VtStatus::Queued;
                                }
                            }
                        }
                        VtScanMsg::Checking(key) => {
                            for p in &mut self.processes {
                                if p.exe_path.as_deref().map(str::to_lowercase).as_deref()
                                    == Some(key.as_str())
                                {
                                    p.vt = VtStatus::Checking;
                                }
                            }
                        }
                        VtScanMsg::HashComputed { exe_path_key, sha256 } => {
                            for p in &mut self.processes {
                                if p.exe_path.as_deref().map(str::to_lowercase).as_deref()
                                    == Some(exe_path_key.as_str())
                                {
                                    p.sha256 = Some(sha256.clone());
                                }
                            }
                        }
                        VtScanMsg::Result {
                            exe_path_key,
                            sha256,
                            status,
                        } => {
                            for p in &mut self.processes {
                                if p.exe_path.as_deref().map(str::to_lowercase).as_deref()
                                    == Some(exe_path_key.as_str())
                                {
                                    if !sha256.is_empty() {
                                        p.sha256 = Some(sha256.clone());
                                    }
                                    p.vt = status.clone();
                                }
                            }
                        }
                        VtScanMsg::Finished {
                            checked,
                            threats,
                            from_cache,
                            note,
                        } => {
                            self.proc_vt_running = false;
                            self.vt_cancel = None;
                            for p in &mut self.processes {
                                if matches!(p.vt, VtStatus::Queued | VtStatus::Checking) {
                                    p.vt = VtStatus::NotChecked;
                                }
                            }
                            let base = format!(
                                "VT finalizado: {checked} analizados ({from_cache} caché), {threats} amenazas"
                            );
                            self.proc_vt_status = Some(match &note {
                                Some(n) => format!("{base} — {n}"),
                                None => base,
                            });
                            if threats > 0 {
                                let mut seen = HashSet::new();
                                let mut steps = Vec::new();
                                for p in &self.processes {
                                    if let VtStatus::Checked(rep) = &p.vt {
                                        if rep.malicious > 0 && seen.insert(rep.sha256.clone()) {
                                            steps.push(AuditStepEntry {
                                                id: format!("vt_{}", p.pid),
                                                title: format!(
                                                    "{} ({}/{} motores)",
                                                    p.name, rep.malicious, rep.total_engines
                                                ),
                                                status: "failed".into(),
                                                details: vec![
                                                    p.exe_path.clone().unwrap_or_default(),
                                                    format!("SHA-256: {}", rep.sha256),
                                                    rep.threat_label.clone().unwrap_or_default(),
                                                ],
                                            });
                                        }
                                    }
                                }
                                if !steps.is_empty() {
                                    let audit = AuditReport {
                                        timestamp_unix: now_unix(),
                                        timestamp_text: String::new(),
                                        detected_os: self.os.raw_caption.clone(),
                                        profile_used: "Explorador de Procesos (VT)".into(),
                                        dry_run: self.dry_run,
                                        restore_point_status: "Solo lectura (consulta de hashes)".into(),
                                        steps,
                                    };
                                    let _ = write_audit_report(&audit);
                                }
                            }
                            finished = true;
                            break;
                        }
                    },
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.proc_vt_running = false;
                        self.vt_cancel = None;
                        for p in &mut self.processes {
                            if matches!(p.vt, VtStatus::Queued | VtStatus::Checking) {
                                p.vt = VtStatus::NotChecked;
                            }
                        }
                        finished = true;
                        break;
                    }
                }
            }
            if finished {
                self.vt_rx = None;
            }
        }

        if let Some(rx) = &self.ai_rx {
            match rx.try_recv() {
                Ok(ans) => {
                    self.ai_turns.push(AiTurn {
                        role: "model",
                        text: ans.body.clone(),
                    });
                    self.ai_answer = Some(ans);
                    self.ai_stage = AiStage::ShowAnswer;
                    self.ai_choice = 0;
                    self.detail_scroll = 0;
                    self.ai_loading = false;
                    self.ai_rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.ai_loading = false;
                    self.ai_rx = None;
                }
            }
        }

        if let Some(rx) = &self.corpo_rx {
            let mut clear_rx = false;
            loop {
                match rx.try_recv() {
                    Ok(CorpoWorkerMsg::Progress { done, total, line }) => {
                        self.corpo_progress_done = done;
                        self.corpo_progress_total = total;
                        self.corpo_activity_log.push(line);
                    }
                    Ok(CorpoWorkerMsg::Report(rep)) => {
                        self.corpo_report = Some(rep);
                        self.corpo_loading = false;
                        self.corpo_progress_done = 0;
                        self.corpo_progress_total = 0;
                        clear_rx = true;
                        break;
                    }
                    Ok(CorpoWorkerMsg::ActionDone {
                        label,
                        results,
                        refreshed,
                    }) => {
                        let ok_n = results.iter().filter(|r| r.ok).count();
                        let err_n = results.len().saturating_sub(ok_n);
                        let steps: Vec<AuditStepEntry> = results
                            .iter()
                            .enumerate()
                            .map(|(i, r)| AuditStepEntry {
                                id: format!("corpo_{i}"),
                                title: r.title.clone(),
                                status: if r.ok { "ok".into() } else { "failed".into() },
                                details: vec![r.detail.clone()],
                            })
                            .collect();
                        let audit = AuditReport {
                            timestamp_unix: now_unix(),
                            timestamp_text: String::new(),
                            detected_os: self.os.raw_caption.clone(),
                            profile_used: label,
                            dry_run: self.dry_run,
                            restore_point_status: "Cambios reversibles (.bak / registro)".into(),
                            steps,
                        };
                        let _ = write_audit_report(&audit);
                        self.corpo_last_actions = results;
                        self.corpo_report = Some(refreshed);
                        self.corpo_loading = false;
                        self.corpo_progress_done = 0;
                        self.corpo_progress_total = 0;
                        clear_rx = true;
                        self.notice = Some(if err_n == 0 {
                            format!("CORPOSALUD listo: {ok_n} pasos OK (re-escaneado).")
                        } else {
                            format!("CORPOSALUD: {ok_n} OK, {err_n} con error. Revisa el detalle.")
                        });
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.corpo_loading = false;
                        self.corpo_progress_done = 0;
                        self.corpo_progress_total = 0;
                        clear_rx = true;
                        break;
                    }
                }
            }
            if clear_rx {
                self.corpo_rx = None;
            }
        }

        if let Some(rx) = &self.repair_rx {
            let mut done = false;
            loop {
                match rx.try_recv() {
                    Ok(RepairWorkerMsg::Log(line)) => self.repair_log.push(line),
                    Ok(RepairWorkerMsg::StepStarted(idx)) => {
                        if let Some(st) = self.repair_statuses.get_mut(idx) {
                            *st = StepStatus::Running;
                        }
                    }
                    Ok(RepairWorkerMsg::StepFinished(idx, res)) => {
                        if let Some(st) = self.repair_statuses.get_mut(idx) {
                            *st = match res {
                                Ok(_) => StepStatus::Ok,
                                Err(e) => StepStatus::Failed(e),
                            };
                        }
                    }
                    Ok(RepairWorkerMsg::Finished) => {
                        self.repair_running = false;
                        let ok = self
                            .repair_plan
                            .iter()
                            .filter(|&&i| matches!(self.repair_statuses.get(i), Some(StepStatus::Ok)))
                            .count();
                        let fail = self.repair_plan.len().saturating_sub(ok);
                        self.notice = Some(if fail == 0 {
                            format!("Reparación completa: {ok} tareas OK (guardado en historial).")
                        } else {
                            format!("Reparación terminada: {ok} OK, {fail} con error.")
                        });
                        done = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.repair_running = false;
                        done = true;
                        break;
                    }
                }
            }
            if done {
                self.repair_rx = None;
            }
        }

        if let Some(rx) = &self.undo_rx {
            let mut done = false;
            let mut rescan = false;
            loop {
                match rx.try_recv() {
                    Ok(UndoWorkerMsg::Log(line)) => self.undo_log.push(line),
                    Ok(UndoWorkerMsg::Finished(res)) => {
                        self.undo_running = false;
                        self.undo_snapshot = tweak_undo::load_undo_snapshot();
                        self.history = load_history();
                        self.notice = Some(match res {
                            Ok(n) => format!("Optimización revertida: {n} ajustes restaurados."),
                            Err(e) => format!("Reversión parcial con errores: {e}"),
                        });
                        rescan = true;
                        done = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.undo_running = false;
                        done = true;
                        break;
                    }
                }
            }
            if done {
                self.undo_rx = None;
            }
            if rescan {
                self.start_tweak_scan();
            }
        }

        if let Some(rx) = &self.office_rx {
            let mut done = false;
            loop {
                match rx.try_recv() {
                    Ok(OfficeWorkerMsg::Log(line)) => self.office_log.push(line),
                    Ok(OfficeWorkerMsg::Finished(res)) => {
                        self.office_running = false;
                        let msg = match res {
                            Ok(n) => format!("Perfil clonado correctamente ({n} pasos aplicados)."),
                            Err(e) => format!("Error al clonar perfil: {e}"),
                        };
                        self.office_status = Some(msg.clone());
                        self.notice = Some(msg);
                        done = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.office_running = false;
                        done = true;
                        break;
                    }
                }
            }
            if done {
                self.office_rx = None;
            }
        }
    }
}

enum UndoWorkerMsg {
    Log(String),
    Finished(Result<usize, String>),
}

enum OfficeWorkerMsg {
    Log(String),
    Finished(Result<usize, String>),
}

fn log_line(tag: &str) -> String {
    format!("{} {}", short_time_now(), tag)
}

fn spawn_worker(os: OsInfo, jobs: Vec<Tweak>, dry_run: bool, profile: String) -> Receiver<ProgressMsg> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut report = AuditReport {
            timestamp_unix: now_unix(),
            timestamp_text: String::new(),
            detected_os: os.raw_caption.clone(),
            profile_used: format!("Optimizador: {profile}"),
            dry_run,
            restore_point_status: String::new(),
            steps: Vec::new(),
        };

        let _ = tx.send(ProgressMsg::RestoreStarted);
        let _ = tx.send(ProgressMsg::Log(log_line(
            "[RESPALDO] Creando punto de restauración (API nativa SRSetRestorePointW)...",
        )));
        let restore = rollback::create_restore_point(os.version, dry_run);
        report.restore_point_status = match &restore {
            Ok(s) => {
                let _ = tx.send(ProgressMsg::Log(log_line(&format!("[OK] {s}"))));
                s.clone()
            }
            Err(e) => {
                let _ = tx.send(ProgressMsg::Log(log_line(&format!("[ERROR] {e}"))));
                format!("FAILED: {e}")
            }
        };
        let restore_ok = restore.is_ok();
        let _ = tx.send(ProgressMsg::RestoreFinished(restore));

        if restore_ok {
            let _ = tx.send(ProgressMsg::Log(log_line(
                "[DESHACER] Guardando estado original para reversión instantánea...",
            )));
            let snap = tweak_undo::capture_snapshot(&profile, &jobs, dry_run);
            if !snap.items.is_empty() {
                let _ = tweak_undo::save_undo_snapshot(&snap);
            }
            for (i, tweak) in jobs.iter().enumerate() {
                let _ = tx.send(ProgressMsg::StepStarted(i));
                let tx_log = tx.clone();
                let result = tweaks::run_tweak_with_log(tweak, dry_run, |line| {
                    let _ = tx_log.send(ProgressMsg::Log(log_line(line)));
                });
                if result.is_ok() {
                    let _ = tx.send(ProgressMsg::Log(log_line(&format!("[OK] {}", tweak.title))));
                }
                report.steps.push(AuditStepEntry {
                    id: tweak.id.to_string(),
                    title: tweak.title.to_string(),
                    status: if result.is_ok() { "ok".into() } else { "failed".into() },
                    details: match &result {
                        Ok(lines) => lines.clone(),
                        Err(e) => vec![e.clone()],
                    },
                });
                let _ = tx.send(ProgressMsg::StepFinished(i, result));
            }
        }

        let path = write_audit_report(&report).ok().map(|p| p.display().to_string());
        let _ = tx.send(ProgressMsg::Finished(path));
    });
    rx
}

fn spawn_printer_worker(
    os: OsInfo,
    steps: Vec<PrinterStep>,
    dry_run: bool,
    mode_label: String,
) -> Receiver<PrinterProgressMsg> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut report = AuditReport {
            timestamp_unix: now_unix(),
            timestamp_text: String::new(),
            detected_os: os.raw_caption.clone(),
            profile_used: format!("Impresoras: {mode_label}"),
            dry_run,
            restore_point_status: "N/A (configuración de impresoras)".into(),
            steps: Vec::new(),
        };

        for (i, step) in steps.iter().enumerate() {
            let _ = tx.send(PrinterProgressMsg::StepStarted(i));
            let _ = tx.send(PrinterProgressMsg::Log(log_line(&format!(
                "[PRINTER] {}...",
                step.title
            ))));
            let result = network_printers::run_step(step, dry_run);
            match &result {
                Ok(lines) => {
                    for l in lines {
                        let _ = tx.send(PrinterProgressMsg::Log(log_line(&format!("[OK] {l}"))));
                    }
                }
                Err(e) => {
                    let _ = tx.send(PrinterProgressMsg::Log(log_line(&format!("[ERROR] {e}"))));
                }
            }
            report.steps.push(AuditStepEntry {
                id: step.id.clone(),
                title: step.title.clone(),
                status: if result.is_ok() { "ok".into() } else { "failed".into() },
                details: match &result {
                    Ok(lines) => lines.clone(),
                    Err(e) => vec![e.clone()],
                },
            });
            let _ = tx.send(PrinterProgressMsg::StepFinished(i, result));
        }

        let path = write_audit_report(&report).ok().map(|p| p.display().to_string());
        let _ = tx.send(PrinterProgressMsg::Finished(path));
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::os_detect::{self, WindowsVersion};
    use std::time::Instant;

    fn drain_until_vt_done(app: &mut App) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while (app.proc_loading || app.proc_vt_running) && Instant::now() < deadline {
            app.poll_worker();
            thread::sleep(Duration::from_millis(20));
        }
        app.poll_worker();
    }

    #[test]
    fn processes_screen_auto_starts_parallel_smart_scan() {
        let os = os_detect::detect_os(WindowsVersion::from_cli_arg("win10"));
        let mut app = App::new(os, true, true);

        app.screen = Screen::Processes;
        app.start_processes_scan();
        drain_until_vt_done(&mut app);

        assert!(!app.proc_loading);
        assert!(!app.proc_vt_running);

        let fake_svchost = app
            .processes
            .iter()
            .find(|p| p.name == "svchost.exe" && p.risk_level() == RiskLevel::Malicious)
            .expect("auto smart scan should flag fake svchost via VT");
        assert!(matches!(
            fake_svchost.vt,
            VtStatus::Checked(ref r) if r.malicious == 42
        ));

        let crack = app
            .processes
            .iter()
            .find(|p| p.name == "crack_patch.exe")
            .expect("crack_patch present");
        assert_eq!(crack.risk_level(), RiskLevel::Malicious);

        let tmp = app
            .processes
            .iter()
            .find(|p| p.name == "updater_tmp.exe")
            .expect("updater_tmp present");
        assert!(matches!(tmp.vt, VtStatus::Checked(ref r) if r.not_found));
    }

    #[test]
    fn pressing_a_scans_all_unique_processes_in_parallel() {
        let os = os_detect::detect_os(WindowsVersion::from_cli_arg("win10"));
        let mut app = App::new(os, true, true);

        app.screen = Screen::Processes;
        app.start_processes_scan();
        drain_until_vt_done(&mut app);

        // Signed chrome.exe is not checked during smart scan, then checked via 'A'.
        let chrome_before: Vec<_> = app
            .processes
            .iter()
            .filter(|p| p.name == "chrome.exe")
            .collect();
        assert_eq!(chrome_before.len(), 2);
        assert!(matches!(chrome_before[0].vt, VtStatus::NotChecked));

        app.on_key_processes(KeyCode::Char('a'));
        assert!(app.proc_vt_running);
        drain_until_vt_done(&mut app);

        assert!(!app.proc_vt_running);
        for p in app.processes.iter().filter(|p| p.exe_path.is_some()) {
            assert!(
                matches!(p.vt, VtStatus::Checked(_)),
                "expected {} to be checked after 'A'",
                p.name
            );
        }
    }
}

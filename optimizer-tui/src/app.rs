use crate::modules::corposalud::{self, CorpoActionResult, CorpoReport};
use crate::modules::disks::{self, DiskReport};
use crate::modules::gemini::{
    self, AiAnswer, AiTurn, FOLLOWUP_OPTIONS, MAX_ITERATIONS, PRESET_PROBLEMS,
};
use crate::modules::hardware::{self, DiagnosticReport};
use crate::modules::network_printers::{self, PrinterConfig, PrinterMode, PrinterStep};
use crate::modules::os_detect::OsInfo;
use crate::modules::startup::{self, StartupApp};
use crate::modules::tweaks::{self, Profile, Tweak};
use crate::utils::audit::{
    load_history, now_unix, short_time_now, write_audit_report, AuditReport, AuditStepEntry,
};
use crate::utils::rollback;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiStage {
    PickProblem,
    TypeCustom,
    ShowAnswer,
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
    History,
    AiAssistant,
    PrinterMode,
    PrinterForm,
    PrinterConfirm,
    PrinterRunning,
    PrinterDone,
    Corposalud,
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
            (PrinterField::DriverInf, _) => "Archivo .inf del driver",
            (PrinterField::DriverModel, PrinterMode::PrepareServer) => {
                "Nombre del modelo en el .inf (opcional)"
            }
            (PrinterField::DriverModel, _) => "Nombre del modelo en el .inf",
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
                "Nombre o IP de la PC principal seguido del nombre compartido de la impresora."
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
                "Ruta completa al archivo .inf del driver compatible con ESTA PC (32 o 64 bits). En modo normal es opcional; en modo compatible o TCP/IP es obligatorio."
            }
            (PrinterField::DriverModel, _) => {
                "Nombre exacto del modelo tal como figura dentro del archivo .inf (por ejemplo 'HP Universal Printing PCL 6')."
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
    Report(CorpoReport),
    ActionDone {
        label: String,
        results: Vec<CorpoActionResult>,
        refreshed: CorpoReport,
    },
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
    pub printer_mode_index: usize,
    pub printer_cfg: PrinterConfig,
    pub printer_field_index: usize,
    pub printer_run: PrinterRunState,
    pub corpo_loading: bool,
    pub corpo_report: Option<CorpoReport>,
    pub corpo_cursor: usize,
    pub corpo_editing_pkg: bool,
    pub corpo_pkg_input: String,
    pub corpo_last_actions: Vec<CorpoActionResult>,
    pub detail_scroll: u16,
    pub should_quit: bool,
    rx: Option<Receiver<ProgressMsg>>,
    printer_rx: Option<Receiver<PrinterProgressMsg>>,
    ai_rx: Option<Receiver<AiAnswer>>,
    diag_rx: Option<Receiver<DiagnosticReport>>,
    disks_rx: Option<Receiver<DiskReport>>,
    corpo_rx: Option<Receiver<CorpoWorkerMsg>>,
}

impl App {
    pub fn new(os: OsInfo, is_admin: bool, dry_run: bool) -> Self {
        let tweaks = tweaks::catalog_for(os.version);
        let selected = tweaks::default_selection(&tweaks, Profile::Recommended);
        Self {
            os,
            is_admin,
            dry_run,
            screen: Screen::MainMenu,
            menu_index: 0,
            profile_index: 0,
            tweaks,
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
            printer_mode_index: 0,
            printer_cfg: PrinterConfig::default(),
            printer_field_index: 0,
            printer_run: PrinterRunState::default(),
            corpo_loading: false,
            corpo_report: None,
            corpo_cursor: 0,
            corpo_editing_pkg: false,
            corpo_pkg_input: String::new(),
            corpo_last_actions: Vec::new(),
            detail_scroll: 0,
            should_quit: false,
            rx: None,
            printer_rx: None,
            ai_rx: None,
            diag_rx: None,
            disks_rx: None,
            corpo_rx: None,
        }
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
            || (self.screen == Screen::AiAssistant && self.ai_stage == AiStage::TypeCustom)
            || self.screen == Screen::PrinterForm
            || self.corpo_editing_pkg;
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
            Screen::Done | Screen::PrinterDone => match key.code {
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
            Screen::Startup => self.on_key_startup(key.code),
            Screen::Diagnostics => self.on_key_diagnostics(key.code),
            Screen::Disks => self.on_key_disks(key.code),
            Screen::History => self.on_key_history(key.code),
            Screen::AiAssistant => self.on_key_ai(key.code),
            Screen::PrinterMode => self.on_key_printer_mode(key.code),
            Screen::PrinterForm => self.on_key_printer_form(key.code),
            Screen::PrinterConfirm => self.on_key_printer_confirm(key.code),
            Screen::Corposalud => self.on_key_corposalud(key.code),
        }

        if self.screen != prev_screen {
            self.detail_scroll = 0;
        }
    }

    fn on_key_main_menu(&mut self, code: KeyCode) {
        const ITEMS: usize = 8;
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
            KeyCode::Enter => match self.menu_index {
                0 => self.screen = Screen::Home,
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
                4 => self.screen = Screen::PrinterMode,
                5 => {
                    self.history = load_history();
                    self.ai_editing_key = false;
                    self.screen = Screen::AiAssistant;
                }
                6 => {
                    self.history = load_history();
                    self.history_cursor = 0;
                    self.screen = Screen::History;
                }
                _ => {
                    self.corpo_editing_pkg = false;
                    self.screen = Screen::Corposalud;
                    self.start_corposalud_scan();
                }
            },
            KeyCode::Esc | KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn on_key_home(&mut self, code: KeyCode) {
        let len = Profile::ALL.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.profile_index = (self.profile_index + len - 1) % len,
            KeyCode::Down | KeyCode::Char('j') => self.profile_index = (self.profile_index + 1) % len,
            KeyCode::Char('1') => self.profile_index = 0,
            KeyCode::Char('2') => self.profile_index = 1,
            KeyCode::Char('3') => self.profile_index = 2,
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

    fn on_key_history(&mut self, code: KeyCode) {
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

    fn reset_ai_session(&mut self) {
        self.ai_stage = AiStage::PickProblem;
        self.ai_choice = 0;
        self.ai_iteration = 0;
        self.ai_turns.clear();
        self.ai_input.clear();
        self.ai_answer = None;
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
                self.printer_field_index = 0;
                self.screen = Screen::PrinterForm;
            }
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn on_key_printer_form(&mut self, code: KeyCode) {
        let fields = self.printer_fields();
        let len = fields.len();
        let current = fields[self.printer_field_index];

        match code {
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
            }
            KeyCode::Char(c) => {
                if current == PrinterField::LocalPortBypass {
                    if c == 'x' || c == 'X' {
                        self.printer_cfg.use_local_port_bypass =
                            !self.printer_cfg.use_local_port_bypass;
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
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let results = corposalud::apply_auto_fixes(dry_run);
            let refreshed = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::ActionDone {
                label: "CORPOSALUD: Auto-configuración Windows".into(),
                results,
                refreshed,
            });
        });
        self.corpo_rx = Some(rx);
    }

    fn start_corposalud_deploy_pkg(&mut self, path: String) {
        if !self.can_apply() {
            self.notice = Some(
                "Se necesitan permisos de administrador para copiar archivos y fuentes.".into(),
            );
            return;
        }
        self.corpo_loading = true;
        let dry_run = self.dry_run;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let results = corposalud::deploy_package_files(&path, dry_run);
            let refreshed = corposalud::inspect_corposalud(dry_run);
            let _ = tx.send(CorpoWorkerMsg::ActionDone {
                label: "CORPOSALUD: Despliegue de paquete".into(),
                results,
                refreshed,
            });
        });
        self.corpo_rx = Some(rx);
    }

    fn on_key_corposalud(&mut self, code: KeyCode) {
        if self.corpo_loading {
            return;
        }
        if self.corpo_editing_pkg {
            match code {
                KeyCode::Esc => {
                    self.corpo_editing_pkg = false;
                }
                KeyCode::Backspace => {
                    self.corpo_pkg_input.pop();
                }
                KeyCode::Enter => {
                    let path = self.corpo_pkg_input.trim().to_string();
                    if path.is_empty() {
                        self.notice = Some("Escribe la ruta de la carpeta/USB del paquete CORPOSALUD.".into());
                    } else {
                        self.corpo_editing_pkg = false;
                        self.start_corposalud_deploy_pkg(path);
                    }
                }
                KeyCode::Char(c) => self.corpo_pkg_input.push(c),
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
            KeyCode::Char('p') | KeyCode::Char('P') => {
                self.corpo_editing_pkg = true;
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
            KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::MainMenu,
            _ => {}
        }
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
                            self.screen = Screen::Done;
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
            match rx.try_recv() {
                Ok(CorpoWorkerMsg::Report(rep)) => {
                    self.corpo_report = Some(rep);
                    self.corpo_loading = false;
                    self.corpo_rx = None;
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
                    self.corpo_rx = None;
                    self.notice = Some(if err_n == 0 {
                        format!("CORPOSALUD listo: {ok_n} pasos OK (re-escaneado).")
                    } else {
                        format!("CORPOSALUD: {ok_n} OK, {err_n} con error. Revisa el detalle.")
                    });
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.corpo_loading = false;
                    self.corpo_rx = None;
                }
            }
        }
    }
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

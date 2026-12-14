pub mod ai_assistant;
pub mod corposalud;
pub mod dashboard;
pub mod diagnostics;
pub mod disks;
pub mod history;
pub mod office_profile;
pub mod optimizer;
pub mod printers;
pub mod processes;
pub mod repair;
pub mod startup;

use crate::app::{App, Screen};
use ratatui::prelude::*;
use ratatui::widgets::{
    Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap,
};

// Named 16-color palette only: works on legacy Windows 7 ConHost.
pub const ACCENT: Color = Color::Cyan;
pub const OK: Color = Color::Green;
pub const WARN: Color = Color::Yellow;
pub const BAD: Color = Color::Red;
pub const MUTED: Color = Color::DarkGray;

/// Width below which two-column screens stack vertically for readability in windowed terminals.
pub const COMPACT_WIDTH: u16 = 96;

/// Height below which screens tighten vertical chrome and list spacing.
pub const COMPACT_HEIGHT: u16 = 25;

pub fn is_compact_width(area: Rect) -> bool {
    area.width < COMPACT_WIDTH
}

pub fn is_compact_height(area: Rect) -> bool {
    area.height < COMPACT_HEIGHT
}

/// Splits an area horizontally on wide terminals, or vertically on compact/windowed terminals.
pub fn split_responsive(area: Rect, left_pct: u16, top_pct: u16) -> [Rect; 2] {
    if is_compact_width(area) {
        Layout::vertical([
            Constraint::Percentage(top_pct),
            Constraint::Percentage(100 - top_pct),
        ])
        .areas(area)
    } else {
        Layout::horizontal([
            Constraint::Percentage(left_pct),
            Constraint::Percentage(100 - left_pct),
        ])
        .areas(area)
    }
}

fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> usize {
    let w = (width as usize).max(1);
    lines
        .iter()
        .map(|line| {
            let line_w = line.width();
            if line_w == 0 {
                1
            } else {
                line_w.div_ceil(w)
            }
        })
        .sum()
}

/// Renders a wrapped paragraph with vertical scrolling and an automatic scrollbar + indicator
/// whenever content exceeds the visible height.
pub fn render_scrollable_paragraph<'a>(
    f: &mut Frame,
    area: Rect,
    title: &str,
    lines: Vec<Line<'a>>,
    scroll: u16,
) {
    let inner_w = area.width.saturating_sub(2).max(1);
    let inner_h = area.height.saturating_sub(2) as usize;

    let total_lines = wrapped_line_count(&lines, inner_w);
    let max_scroll = total_lines.saturating_sub(inner_h) as u16;
    let offset = scroll.min(max_scroll);

    let full_title = if max_scroll > 0 {
        let current = (offset as usize + 1).min(total_lines);
        format!(" {title} [PgUp/PgDn {current}/{total_lines}] ")
    } else {
        format!(" {title} ")
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .title(full_title)
        .title_style(Style::default().fg(ACCENT).bold());

    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((offset, 0))
        .block(block);
    f.render_widget(widget, area);

    if max_scroll > 0 && area.height > 2 {
        let mut sb_state = ScrollbarState::new(max_scroll as usize + 1).position(offset as usize);
        let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("^"))
            .end_symbol(Some("v"))
            .track_symbol(Some("|"))
            .thumb_symbol("#");
        let sb_area = Rect {
            x: area.x,
            y: area.y + 1,
            width: area.width,
            height: area.height.saturating_sub(2),
        };
        f.render_stateful_widget(sb, sb_area, &mut sb_state);
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(3),
    ])
    .areas(f.area());

    draw_header(f, header, app);

    match app.screen {
        Screen::MainMenu => dashboard::draw_main_menu(f, body, app),
        Screen::Home => dashboard::draw_home(f, body, app),
        Screen::Custom => optimizer::draw_custom(f, body, app),
        Screen::Confirm => optimizer::draw_confirm(f, body, app),
        Screen::Running => optimizer::draw_running(f, body, app),
        Screen::Done => optimizer::draw_done(f, body, app),
        Screen::Startup => startup::draw_startup(f, body, app),
        Screen::Diagnostics => diagnostics::draw_diagnostics(f, body, app),
        Screen::Disks => disks::draw_disks(f, body, app),
        Screen::Processes => processes::draw_processes(f, body, app),
        Screen::History => history::draw_history(f, body, app),
        Screen::AiAssistant => ai_assistant::draw_ai(f, body, app),
        Screen::PrinterMode => printers::draw_mode_select(f, body, app),
        Screen::PrinterForm => printers::draw_form(f, body, app),
        Screen::PrinterConfirm => printers::draw_confirm(f, body, app),
        Screen::PrinterRunning => printers::draw_running(f, body, app),
        Screen::PrinterDone => printers::draw_done(f, body, app),
        Screen::Corposalud => corposalud::draw_corposalud(f, body, app),
        Screen::Repair => repair::draw_repair(f, body, app),
        Screen::OfficeProfile => office_profile::draw_office_profile(f, body, app),
    }

    draw_footer(f, footer, app);
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let admin = if app.dry_run {
        Span::styled("Simulación", Style::default().fg(WARN).bold())
    } else if app.is_admin {
        Span::styled("Admin: sí", Style::default().fg(OK))
    } else {
        Span::styled("Admin: NO", Style::default().fg(BAD).bold())
    };

    let spans = vec![
        Span::styled(" EMA ", Style::default().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(" "),
        Span::styled(app.os.version.label(), Style::default().bold()),
        Span::raw("  |  "),
        admin,
    ];

    f.render_widget(
        Paragraph::new(Line::from(spans)).block(Block::default().borders(Borders::ALL)),
        area,
    );
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    let compact = is_compact_width(area);
    let content = if let Some(notice) = &app.notice {
        Line::from(Span::styled(format!(" ! {notice}"), Style::default().fg(WARN).bold()))
    } else {
        let nav = if compact { "↑↓" } else { "Arriba/Abajo" };
        let space = if compact { "Esp" } else { "Espacio" };
        let scroll = "PgUp/Dn";
        let hints: Vec<(&str, &str)> = match app.screen {
            Screen::MainMenu => vec![(nav, "elegir"), ("Enter", "abrir"), ("Q", "salir")],
            Screen::Home => {
                if app.undo_running {
                    vec![("", "Revirtiendo última optimización... espera unos segundos")]
                } else if app.undo_confirm {
                    vec![("Enter/S", "SÍ, DESHACER"), ("Esc/N", "cancelar")]
                } else if app.undo_snapshot.is_some() {
                    vec![(nav, "elegir"), ("Enter", "seguir"), ("Z", "deshacer último"), ("R", "verificar"), ("Esc", "menú")]
                } else {
                    vec![(nav, "elegir"), ("Enter", "seguir"), ("R", "verificar"), (scroll, "leer"), ("Esc", "menú")]
                }
            }
            Screen::Custom => vec![(nav, "mover"), (space, "marcar"), ("R", "verificar"), ("Enter", "seguir"), ("Esc", "volver")],
            Screen::Confirm => vec![("Enter", "EMPEZAR"), (nav, "scroll"), ("Esc", "volver")],
            Screen::Running | Screen::PrinterRunning => vec![("", "Trabajando... no apagues la PC")],
            Screen::Done => vec![(nav, "scroll"), ("Enter", "menú"), ("Q", "salir")],
            Screen::PrinterDone => {
                if app.printer_cfg.mode == crate::modules::network_printers::PrinterMode::PrepareServer {
                    vec![(nav, "scroll"), ("Enter", "menú"), ("Q", "salir")]
                } else {
                    vec![("P", "página prueba"), ("Enter", "menú"), ("Q", "salir")]
                }
            }
            Screen::Startup => vec![(nav, "mover"), (space, "activar"), ("Enter", "aplicar"), ("Esc", "menú")],
            Screen::Diagnostics => vec![(nav, "scroll"), ("G", "IA"), ("R", "re-escanear"), ("Esc", "menú")],
            Screen::Disks => vec![(nav, "disco"), (scroll, "SMART"), ("G", "IA"), ("R", "re-escanear"), ("Esc", "menú")],
            Screen::Processes => {
                if app.proc_vt_editing_key {
                    vec![("Enter", "guardar"), ("Esc", "cancelar")]
                } else if app.proc_confirm_kill.is_some() {
                    vec![("Enter/S", "CONFIRMAR"), ("Esc/N", "cancelar")]
                } else if compact {
                    vec![("↑↓", "mov"), ("A", "todos"), ("S", "auto/pausa"), ("K", "matar"), ("F", "filtro"), ("Esc", "menú")]
                } else {
                    vec![("↑↓", "mover"), ("A", "todos (4x)"), ("S", "auto/pausa"), ("V", "uno"), ("K", "terminar"), ("F", "filtro"), ("T", "vista"), ("G", "IA"), ("F2", "Key"), ("Esc", "menú")]
                }
            }
            Screen::History => {
                if app.undo_running {
                    vec![("", "Revirtiendo última optimización... espera unos segundos")]
                } else if app.undo_confirm {
                    vec![("Enter/S", "SÍ, DESHACER"), ("Esc/N", "cancelar")]
                } else if app.undo_snapshot.is_some() {
                    vec![(nav, "registro"), ("Z", "deshacer último"), (scroll, "detalle"), ("Esc", "menú")]
                } else {
                    vec![(nav, "registro"), (scroll, "detalle"), ("Esc", "menú")]
                }
            }
            Screen::AiAssistant => {
                if app.ai_editing_key {
                    vec![("Enter", "guardar"), ("Esc", "cancelar")]
                } else {
                    match app.ai_stage {
                        crate::app::AiStage::PickProblem => {
                            vec![(nav, "elegir"), ("Enter", "consultar"), ("F2", "Key"), ("Esc", "menú")]
                        }
                        crate::app::AiStage::TypeCustom => {
                            vec![("Enter", "enviar"), ("Esc", "volver")]
                        }
                        crate::app::AiStage::ShowAnswer => {
                            vec![(nav, "opción"), ("PgUp/Dn", "leer"), ("Enter", "seguir"), ("R", "nueva"), ("Esc", "menú")]
                        }
                    }
                }
            }
            Screen::PrinterMode => vec![(nav, "elegir"), ("Enter", "seguir"), (scroll, "guía"), ("Esc", "menú")],
            Screen::PrinterForm => {
                if app.driver_picker_open || app.share_picker_open {
                    vec![(nav, "elegir"), ("Enter", "seleccionar"), ("Esc", "volver")]
                } else if app.printer_cfg.mode == crate::modules::network_printers::PrinterMode::ConnectShared {
                    vec![("Tab", "campo"), ("F3", "buscar red"), ("F2", "drivers"), ("Enter", "seguir"), ("Esc", "volver")]
                } else {
                    vec![("Tab", "campo"), ("F2", "drivers"), ("Enter", "revisar"), ("Esc", "volver")]
                }
            }
            Screen::PrinterConfirm => vec![("Enter", "APLICAR"), (nav, "scroll"), ("Esc", "editar")],
            Screen::Corposalud => {
                if app.corpo_loading {
                    vec![("", "Ejecutando tareas CORPOSALUD... espera a que termine")]
                } else if app.corpo_deploy_step == crate::app::CorpoDeployStep::ChooseMode {
                    vec![(nav, "modo"), ("Enter", "SEGUIR"), ("Esc", "volver")]
                } else if app.corpo_deploy_step == crate::app::CorpoDeployStep::Customize {
                    vec![
                        (nav, "mover"),
                        (space, "marcar"),
                        ("F", "faltantes"),
                        ("T", "todos"),
                        ("Enter", "INSTALAR"),
                        ("Esc", "modos"),
                    ]
                } else if app.corpo_confirm_uninstall {
                    vec![("Enter/S", "CONFIRMAR DESINSTALACIÓN"), ("Esc/N", "cancelar")]
                } else {
                    vec![
                        (nav, "ítem"),
                        ("D", "desplegar"),
                        ("U", "desinstalar"),
                        ("A", "auto-fix"),
                        ("G", "IA"),
                        ("R", "scan"),
                        ("Esc", "menú"),
                    ]
                }
            }
            Screen::Repair => {
                if app.repair_running {
                    vec![("", "Reparando Windows... no apagues la PC")]
                } else {
                    vec![(nav, "mover"), (space, "marcar"), ("Enter", "REPARAR"), ("Esc", "menú")]
                }
            }
            Screen::OfficeProfile => {
                if app.office_running {
                    vec![("", "Clonando perfil de oficina... espera a que termine")]
                } else if app.office_confirm_clone {
                    vec![("Enter/S", "SÍ, CLONAR"), ("Esc/N", "cancelar")]
                } else {
                    vec![(nav, "elegir"), ("Enter", "ejecutar"), (scroll, "resumen"), ("Esc", "menú")]
                }
            }
        };
        let sep = if compact { " " } else { "  " };
        let mut spans = vec![Span::raw(" ")];
        for (key, label) in hints {
            if !key.is_empty() {
                spans.push(Span::styled(
                    format!(" {key} "),
                    Style::default().fg(Color::Black).bg(ACCENT),
                ));
            }
            spans.push(Span::raw(format!(" {label}{sep}")));
        }
        Line::from(spans)
    };
    f.render_widget(
        Paragraph::new(content).block(Block::default().borders(Borders::ALL)),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AiStage, Screen};
    use crate::modules::gemini::{self, AiAnswer};
    use crate::modules::os_detect::{self, WindowsVersion};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render_to_string(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn split_responsive_stacks_vertically_in_windowed_mode() {
        let narrow = Rect::new(0, 0, 80, 24);
        let [a, b] = split_responsive(narrow, 50, 50);
        assert_eq!(a.width, 80);
        assert_eq!(b.width, 80);
        assert!(b.y > a.y);

        let wide = Rect::new(0, 0, 140, 40);
        let [l, r] = split_responsive(wide, 50, 50);
        assert_eq!(l.height, 40);
        assert_eq!(r.height, 40);
        assert!(r.x > l.x);
    }

    #[test]
    fn windowed_80x24_main_menu_and_scrollable_ai_answer_render_cleanly() {
        let os = os_detect::detect_os(WindowsVersion::from_cli_arg("win10"));
        let mut app = App::new(os, true, true);

        let menu_frame = render_to_string(&app, 80, 24);
        assert!(menu_frame.contains("1. Optimizar esta PC"));
        assert!(menu_frame.contains("5. Explorador de Procesos (VT)"));
        assert!(menu_frame.contains("8. Historial de cambios"));

        app.screen = Screen::AiAssistant;
        app.ai_stage = AiStage::ShowAnswer;
        app.ai_iteration = 1;
        app.ai_answer = Some(AiAnswer {
            source: "EMA + Gemini".into(),
            body: gemini::offline_diagnosis("Error 0x0000011b impresora"),
        });

        let top_frame = render_to_string(&app, 80, 24);
        assert!(top_frame.contains("PgUp/PgDn"));

        app.detail_scroll = 20;
        let scrolled_frame = render_to_string(&app, 80, 24);
        assert!(scrolled_frame.contains("REBUSCADA"));

        app.screen = Screen::Corposalud;
        app.detail_scroll = 0;
        app.corpo_report = Some(crate::modules::corposalud::inspect_corposalud(true));
        let corpo_frame = render_to_string(&app, 80, 24);
        assert!(corpo_frame.contains("Checklist CORPOSALUD"));
        assert!(corpo_frame.contains("NLS_LANG"));

        app.corpo_confirm_uninstall = true;
        let uninstall_frame = render_to_string(&app, 80, 24);
        assert!(uninstall_frame.contains("CONFIRMAR DESINSTALACIÓN"));
        app.corpo_confirm_uninstall = false;
    }

    #[test]
    fn windowed_80x24_processes_screen_renders_list_kill_confirm_and_key_editor() {
        let os = os_detect::detect_os(WindowsVersion::from_cli_arg("win10"));
        let mut app = App::new(os, true, true);
        app.processes = crate::modules::processes::collect_processes(true);
        app.screen = Screen::Processes;

        let frame = render_to_string(&app, 80, 24);
        assert!(frame.contains("Explorador de Procesos + VirusTotal"));
        assert!(frame.contains("[ALERTA]"));

        // Find non-critical fake svchost and verify kill confirmation renders cleanly
        let visible = app.visible_process_indices();
        let fake_pos = visible
            .iter()
            .position(|&i| !app.processes[i].is_critical_system && app.processes[i].name == "svchost.exe")
            .unwrap();
        app.proc_cursor = fake_pos;
        app.proc_confirm_kill = Some(app.processes[visible[fake_pos]].pid);
        let confirm_frame = render_to_string(&app, 80, 24);
        assert!(confirm_frame.contains("CONFIRMAR TERMINACIÓN DE PROCESO"));

        app.proc_confirm_kill = None;
        app.proc_vt_editing_key = true;
        let key_frame = render_to_string(&app, 80, 24);
        assert!(key_frame.contains("Configurar VT_API_KEY"));
    }

    #[test]
    fn optimizer_home_and_custom_render_live_tweak_states() {
        let os = os_detect::detect_os(WindowsVersion::from_cli_arg("win11"));
        let mut app = App::new(os, true, true);
        let states = crate::modules::tweaks::inspect_all_tweaks(&app.tweaks, true);
        app.tweak_states = states.into_iter().map(Some).collect();

        app.screen = Screen::Home;
        let home_frame = render_to_string(&app, 110, 30);
        assert!(home_frame.contains("Estado actual en Windows:"));
        assert!(home_frame.contains("[OK]"));

        app.screen = Screen::Custom;
        let custom_frame = render_to_string(&app, 110, 30);
        assert!(custom_frame.contains("Estado en Windows:"));
        assert!(custom_frame.contains("[OK]"));
        assert!(custom_frame.contains("Widgets y clima"));

        app.screen = Screen::Repair;
        let repair_frame = render_to_string(&app, 80, 24);
        assert!(repair_frame.contains("Reparación Rápida"));
        assert!(repair_frame.contains("Cola de Impresión"));

        app.screen = Screen::Corposalud;
        app.corpo_loading = true;
        app.corpo_progress_done = 2;
        app.corpo_progress_total = 10;
        app.corpo_activity_log.push("[OK] .NET 3.5".into());
        let corpo_prog = render_to_string(&app, 80, 24);
        assert!(corpo_prog.contains("2 de 10 pasos"));
        assert!(corpo_prog.contains(".NET 3.5"));
    }
}

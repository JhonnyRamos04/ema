use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::{App, PrinterField, StepStatus};
use crate::modules::network_printers::{detected_arch, is_universal_driver, PrinterMode};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_mode_select(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 50, 45);
    let tight = left.height < 12;

    let items: Vec<ListItem> = PrinterMode::ALL
        .iter()
        .enumerate()
        .map(|(i, m)| {
            if tight {
                ListItem::new(vec![
                    Line::from(Span::styled(
                        format!("{}. {}", i + 1, m.title()),
                        Style::default().bold(),
                    )),
                    Line::from(Span::styled(
                        format!("   {}", m.summary()),
                        Style::default().fg(MUTED),
                    )),
                ])
            } else {
                ListItem::new(vec![
                    Line::from(Span::styled(
                        format!("{}. {}", i + 1, m.title()),
                        Style::default().bold(),
                    )),
                    Line::from(Span::styled(
                        format!("   {}", m.summary()),
                        Style::default().fg(MUTED),
                    )),
                    Line::raw(""),
                ])
            }
        })
        .collect();

    let list = List::new(items)
        .block(titled("¿Qué quieres hacer con la impresora?"))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.printer_mode_index));
    f.render_stateful_widget(list, left, &mut state);

    let mode = PrinterMode::ALL[app.printer_mode_index];
    let mut lines = vec![
        Line::from(vec![
            Span::raw("Arquitectura detectada: "),
            Span::styled(detected_arch(), Style::default().fg(ACCENT).bold()),
        ]),
        Line::raw(""),
    ];

    match mode {
        PrinterMode::PrepareServer => {
            lines.push(Line::from(Span::styled(
                "Úsalo en la PC principal (Windows 10/11) que tiene conectada la impresora:",
                Style::default().bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Corrige el error 0x0000011b (RpcAuthnLevelPrivacyEnabled)."));
            lines.push(Line::raw("  + Activa RPC por Named Pipes para que Windows 7 pueda entrar."));
            lines.push(Line::raw("  + Desbloquea Point & Print para instalar drivers sin trabas."));
            lines.push(Line::raw("  + Reinicia la Cola de impresión automáticamente."));
            lines.push(Line::raw("  + Opcional: importa un driver .inf (32/64 bits) para compartirlo."));
        }
        PrinterMode::ConnectShared => {
            lines.push(Line::from(Span::styled(
                "Úsalo en la PC cliente (Windows 7, 10 u 11) que quiere imprimir:",
                Style::default().bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Aplica parches de red y Point & Print en esta PC."));
            lines.push(Line::raw("  + Conecta una impresora compartida (\\\\servidor\\impresora)."));
            lines.push(Line::raw("  + Permite cargar el driver .inf local desde carpeta o USB."));
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "Tip Win10 (64 bits) -> Win7 (32 bits):",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(
                "Activa 'Modo compatible (Puerto Local)' en el siguiente paso para evitar errores de driver entre 32 y 64 bits.",
            ));
        }
        PrinterMode::ConnectTcpIp => {
            lines.push(Line::from(Span::styled(
                "Úsalo para impresoras conectadas directo al router/switch por cable o Wi-Fi:",
                Style::default().bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Crea el puerto Standard TCP/IP (puerto 9100) en el registro."));
            lines.push(Line::raw("  + Funciona en cualquier idioma de Windows (ES/EN)."));
            lines.push(Line::raw("  + Instala el driver .inf y deja la impresora lista para imprimir."));
        }
    }

    render_scrollable_paragraph(f, right, "Guía rápida", lines, app.detail_scroll);
}

pub fn draw_form(f: &mut Frame, area: Rect, app: &App) {
    if app.driver_picker_open {
        draw_driver_picker(f, area, app);
        return;
    }
    if app.share_picker_open {
        draw_share_picker(f, area, app);
        return;
    }

    let [left, right] = split_responsive(area, 60, 62);

    let fields = app.printer_fields();
    let cfg = &app.printer_cfg;

    let items: Vec<ListItem> = fields
        .iter()
        .enumerate()
        .map(|(i, field)| {
            let focused = i == app.printer_field_index;
            let value_display = match field {
                PrinterField::Target => cfg.target.clone(),
                PrinterField::PrinterName => cfg.printer_name.clone(),
                PrinterField::DriverInf => cfg.driver_inf.clone(),
                PrinterField::DriverModel => cfg.driver_model.clone(),
                PrinterField::Username => cfg.username.clone(),
                PrinterField::Password => "*".repeat(cfg.password.chars().count()),
                PrinterField::LocalPortBypass => {
                    if cfg.use_local_port_bypass {
                        "[x] ACTIVADO (saltea errores 32/64 bits)".to_string()
                    } else {
                        "[ ] Desactivado (conexión normal)".to_string()
                    }
                }
            };

            let label_style = if focused {
                Style::default().fg(ACCENT).bold()
            } else {
                Style::default().bold()
            };
            let val_style = if value_display.is_empty() {
                Style::default().fg(MUTED)
            } else if matches!(field, PrinterField::LocalPortBypass) && cfg.use_local_port_bypass {
                Style::default().fg(OK).bold()
            } else {
                Style::default()
            };
            let shown = if value_display.is_empty() {
                format!("({})", field.placeholder(cfg.mode))
            } else if focused && !matches!(field, PrinterField::LocalPortBypass) {
                format!("{value_display}_")
            } else {
                value_display
            };

            ListItem::new(vec![
                Line::from(Span::styled(field.label(cfg.mode), label_style)),
                Line::from(Span::styled(format!("  {shown}"), val_style)),
                Line::raw(""),
            ])
        })
        .collect();

    let list = List::new(items)
        .block(titled(cfg.mode.title()))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.printer_field_index));
    f.render_stateful_widget(list, left, &mut state);

    let current = fields
        .get(app.printer_field_index)
        .copied()
        .unwrap_or(PrinterField::Target);
    let help_lines = vec![
        Line::from(Span::styled(current.label(cfg.mode), Style::default().bold().fg(ACCENT))),
        Line::raw(""),
        Line::raw(current.help(cfg.mode)),
        Line::raw(""),
        Line::from(Span::styled(
            "Ejemplo:",
            Style::default().fg(OK).bold(),
        )),
        Line::from(Span::styled(
            current.placeholder(cfg.mode),
            Style::default().fg(MUTED),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            "Cuando termines, presiona Enter para revisar el plan.",
            Style::default().fg(WARN),
        )),
    ];

    render_scrollable_paragraph(f, right, "Ayuda del campo", help_lines, app.detail_scroll);
}

fn draw_driver_picker(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 62, 60);

    let items: Vec<ListItem> = app
        .installed_drivers
        .iter()
        .map(|name| {
            let mut spans = Vec::new();
            if is_universal_driver(name) {
                spans.push(Span::styled("[UNIVERSAL] ", Style::default().fg(OK).bold()));
            } else {
                spans.push(Span::styled("[LOCAL]     ", Style::default().fg(MUTED)));
            }
            spans.push(Span::raw(name.clone()));
            ListItem::new(Line::from(spans))
        })
        .collect();

    let list = List::new(items)
        .block(titled(&format!(
            "Selector de Drivers ({} disponibles)",
            app.installed_drivers.len()
        )))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.driver_picker_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let info = vec![
        Line::from(Span::styled(
            "Drivers universales recomendados primero",
            Style::default().fg(OK).bold(),
        )),
        Line::raw(""),
        Line::raw("• Microsoft PCL6 Class Driver / HP Universal PCL 6: funcionan en la mayoría de impresoras láser de oficina sin buscar .inf."),
        Line::raw("• Generic / Text Only: útil para impresoras matriciales o de tickets."),
        Line::raw("• [LOCAL]: drivers específicos ya instalados en esta PC."),
        Line::raw(""),
        Line::from(Span::styled(
            "Enter: usar este driver (sin .inf) | Esc: volver",
            Style::default().fg(WARN),
        )),
    ];
    render_scrollable_paragraph(f, right, "Ayuda de drivers", info, app.detail_scroll);
}

fn draw_share_picker(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 62, 60);

    let items: Vec<ListItem> = app
        .discovered_shares
        .iter()
        .map(|unc| {
            ListItem::new(Line::from(vec![
                Span::styled("[RED] ", Style::default().fg(OK).bold()),
                Span::raw(unc.clone()),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(titled(&format!(
            "Impresoras compartidas encontradas ({})",
            app.discovered_shares.len()
        )))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.share_picker_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let info = vec![
        Line::from(Span::styled(
            "Impresoras detectadas en el servidor",
            Style::default().fg(OK).bold(),
        )),
        Line::raw(""),
        Line::raw("Elige la impresora con ↑/↓ y presiona Enter."),
        Line::raw("EMA completará automáticamente la ruta UNC y sugerirá el nombre local."),
        Line::raw(""),
        Line::from(Span::styled(
            "Enter: seleccionar | Esc: volver",
            Style::default().fg(WARN),
        )),
    ];
    render_scrollable_paragraph(f, right, "Ayuda", info, app.detail_scroll);
}

pub fn draw_confirm(f: &mut Frame, area: Rect, app: &App) {
    let plan = crate::modules::network_printers::build_plan(&app.printer_cfg);
    let mut lines = vec![
        Line::from(Span::styled(
            "Todo listo para configurar la impresora",
            Style::default().bold().fg(ACCENT),
        )),
        Line::raw(""),
        Line::from(Span::styled("Se ejecutarán estos pasos:", Style::default().bold())),
    ];

    for (i, step) in plan.iter().enumerate() {
        lines.push(Line::from(vec![
            Span::styled(format!(" {}. ", i + 1), Style::default().fg(OK).bold()),
            Span::raw(step.title.clone()),
        ]));
    }

    lines.push(Line::raw(""));
    if app.dry_run {
        lines.push(Line::from(Span::styled(
            "Modo simulación: no se va a cambiar nada en esta PC.",
            Style::default().fg(WARN).bold(),
        )));
    }
    if !app.can_apply() {
        lines.push(Line::from(Span::styled(
            "Se necesitan permisos de administrador para aplicar estos cambios.",
            Style::default().fg(BAD).bold(),
        )));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::raw("Presiona "),
        Span::styled(" Enter ", Style::default().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(" para empezar, o "),
        Span::styled(" Esc ", Style::default().fg(Color::Black).bg(MUTED)),
        Span::raw(" para editar."),
    ]));

    render_scrollable_paragraph(f, area, "Confirmar conexión", lines, app.detail_scroll);
}

fn status_span(status: Option<&StepStatus>) -> Span<'static> {
    match status {
        Some(StepStatus::Ok) => Span::styled("[ OK ] ", Style::default().fg(OK).bold()),
        Some(StepStatus::Failed(_)) => Span::styled("[FALLO] ", Style::default().fg(BAD).bold()),
        Some(StepStatus::Running) => Span::styled("[ .. ] ", Style::default().fg(WARN).bold()),
        Some(StepStatus::Pending) | None => Span::styled("[    ] ", Style::default().fg(MUTED)),
    }
}

pub fn draw_running(f: &mut Frame, area: Rect, app: &App) {
    let tray_h = if area.height < 20 { 6 } else { 9 };
    let [gauge_area, list_area, tray_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(tray_h),
    ])
    .areas(area);

    let done = app.printer_run.completed();
    let total = app.printer_run.titles.len().max(1);
    let gauge = Gauge::default()
        .block(titled("Configurando impresora"))
        .gauge_style(Style::default().fg(ACCENT).bg(Color::Black))
        .ratio(done as f64 / total as f64)
        .label(format!("{done} de {total}"));
    f.render_widget(gauge, gauge_area);

    let lines: Vec<Line> = app
        .printer_run
        .titles
        .iter()
        .enumerate()
        .map(|(i, title)| {
            Line::from(vec![
                status_span(app.printer_run.statuses.get(i)),
                Span::raw(title.clone()),
            ])
        })
        .collect();

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled("Progreso")),
        list_area,
    );

    super::optimizer::draw_activity_tray(f, tray_area, &app.printer_run.activity_log);
}

pub fn draw_done(f: &mut Frame, area: Rect, app: &App) {
    let run = &app.printer_run;
    let failures = run.failures();
    let ok = run.titles.len().saturating_sub(failures);

    let mut lines = Vec::new();
    if failures == 0 {
        lines.push(Line::from(Span::styled(
            "¡Listo! La configuración de impresora terminó sin errores.",
            Style::default().fg(OK).bold(),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("Terminado: {ok} pasos OK, {failures} con error."),
            Style::default().fg(WARN).bold(),
        )));
    }

    lines.push(Line::raw(""));
    for (i, title) in run.titles.iter().enumerate() {
        lines.push(Line::from(vec![
            status_span(run.statuses.get(i)),
            Span::raw(title.clone()),
        ]));
        if let Some(StepStatus::Failed(err)) = run.statuses.get(i) {
            lines.push(Line::from(Span::styled(
                format!("        Detalle: {err}"),
                Style::default().fg(MUTED),
            )));
        }
    }

    lines.push(Line::raw(""));
    if app.printer_cfg.mode == PrinterMode::PrepareServer {
        lines.push(Line::raw(
            "Ahora ya puedes conectar las PCs con Windows 7/10/11 a la impresora compartida.",
        ));
    } else {
        lines.push(Line::from(vec![
            Span::raw("Presiona "),
            Span::styled(" P ", Style::default().fg(Color::Black).bg(OK).bold()),
            Span::raw(" para enviar una página de prueba ahora mismo, o Enter para volver al menú."),
        ]));
    }

    if let Some(path) = &run.audit_path {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("Informe guardado: {path}"),
            Style::default().fg(MUTED),
        )));
    }

    render_scrollable_paragraph(f, area, "Resultado", lines, app.detail_scroll);
}

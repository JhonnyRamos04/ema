use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::App;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_office_profile(f: &mut Frame, area: Rect, app: &App) {
    if app.office_running {
        let [top, tray] = Layout::vertical([Constraint::Min(6), Constraint::Length(10)]).areas(area);
        let lines = vec![
            Line::from(Span::styled(
                "Aplicando perfil de oficina en esta PC...",
                Style::default().fg(ACCENT).bold(),
            )),
            Line::raw(""),
            Line::raw("Configurando proxy, unidades de red e impresoras guardadas."),
            Line::raw("Espera unos segundos a que termine."),
        ];
        render_scrollable_paragraph(f, top, "Clonar Perfil de Oficina", lines, 0);
        super::optimizer::draw_activity_tray(f, tray, &app.office_log);
        return;
    }

    let [left, right] = split_responsive(area, 46, 44);

    let has_saved = app.office_profile.is_some();
    let clone_desc = if has_saved {
        "Aplica proxy, carpetas de red e impresoras en esta PC."
    } else {
        "(Primero guarda un perfil en una PC ya configurada)."
    };

    let items = vec![
        ListItem::new(vec![
            Line::from(Span::styled(
                "1. Guardar perfil de ESTA PC",
                Style::default().bold(),
            )),
            Line::from(Span::styled(
                "   Captura proxy, unidades de red e impresoras al pendrive.",
                Style::default().fg(MUTED),
            )),
            Line::raw(""),
        ]),
        ListItem::new(vec![
            Line::from(Span::styled(
                "2. Clonar perfil guardado aquí",
                Style::default().bold().fg(if has_saved { OK } else { MUTED }),
            )),
            Line::from(Span::styled(
                format!("   {clone_desc}"),
                Style::default().fg(MUTED),
            )),
        ]),
    ];

    let list = List::new(items)
        .block(titled("Perfil de Oficina (Red + Impresoras)"))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.office_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let mut lines = Vec::new();
    if app.office_confirm_clone {
        lines.push(Line::from(Span::styled(
            "CONFIRMAR CLONADO EN ESTA PC",
            Style::default().fg(WARN).bold(),
        )));
        lines.push(Line::raw(""));
        lines.push(Line::raw(
            "Se aplicará el proxy, unidades compartidas e impresoras del perfil guardado.",
        ));
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::styled(" Enter / S ", Style::default().fg(Color::Black).bg(OK).bold()),
            Span::raw(" Sí, clonar ahora   "),
            Span::styled(" Esc / N ", Style::default().fg(Color::Black).bg(MUTED)),
            Span::raw(" Cancelar"),
        ]));
        lines.push(Line::raw(""));
    }

    if let Some(p) = &app.office_profile {
        lines.push(Line::from(Span::styled(
            "Perfil guardado en el pendrive:",
            Style::default().fg(OK).bold(),
        )));
        lines.push(Line::raw(format!("  PC origen:  {}", p.hostname)));
        lines.push(Line::raw(format!("  Sistema:    {}", p.os_caption)));
        lines.push(Line::raw(format!("  Fecha UTC:  {}", p.captured_at)));
        lines.push(Line::raw(""));

        let proxy_text = if p.proxy_enabled {
            p.proxy_server
                .clone()
                .unwrap_or_else(|| "Activado".into())
        } else {
            "Sin proxy (conexión directa)".into()
        };
        lines.push(Line::from(vec![
            Span::styled("Proxy: ", Style::default().bold()),
            Span::raw(proxy_text),
        ]));

        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("Unidades de red ({}):", p.mapped_drives.len()),
            Style::default().bold(),
        )));
        if p.mapped_drives.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (ninguna)",
                Style::default().fg(MUTED),
            )));
        } else {
            for d in &p.mapped_drives {
                lines.push(Line::raw(format!("  {} -> {}", d.letter, d.remote)));
            }
        }

        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("Impresoras de red ({}):", p.network_printers.len()),
            Style::default().bold(),
        )));
        if p.network_printers.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (ninguna)",
                Style::default().fg(MUTED),
            )));
        } else {
            for pr in &p.network_printers {
                let is_def = p.default_printer.as_deref() == Some(pr.as_str());
                let suffix = if is_def { " (predeterminada)" } else { "" };
                lines.push(Line::raw(format!("  - {pr}{suffix}")));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            "Sin perfil guardado todavía",
            Style::default().fg(WARN).bold(),
        )));
        lines.push(Line::raw(""));
        lines.push(Line::raw(
            "1. Abre EMA en una PC de la oficina que ya tenga proxy e impresoras funcionando.",
        ));
        lines.push(Line::raw("2. Elige '1. Guardar perfil de ESTA PC'."));
        lines.push(Line::raw(
            "3. Lleva el pendrive a la PC nueva/formateada y elige '2. Clonar perfil'.",
        ));
    }

    if let Some(status) = &app.office_status {
        lines.push(Line::raw(""));
        let color = if status.starts_with("Error") { BAD } else { OK };
        lines.push(Line::from(Span::styled(
            status.clone(),
            Style::default().fg(color).bold(),
        )));
    }

    if !app.office_log.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Última operación:",
            Style::default().fg(ACCENT).bold(),
        )));
        for entry in app.office_log.iter().rev().take(6).rev() {
            lines.push(Line::from(Span::styled(
                format!("  {entry}"),
                Style::default().fg(MUTED),
            )));
        }
    }

    render_scrollable_paragraph(f, right, "Resumen del perfil", lines, app.detail_scroll);
}

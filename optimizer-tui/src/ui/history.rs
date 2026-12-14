use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::App;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_history(f: &mut Frame, area: Rect, app: &App) {
    if app.undo_running {
        let [top, tray] = Layout::vertical([Constraint::Min(6), Constraint::Length(10)]).areas(area);
        let lines = vec![
            Line::from(Span::styled(
                "Revirtiendo última optimización de EMA...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::raw("Restaurando valores originales de registro, servicios y tareas."),
        ];
        render_scrollable_paragraph(f, top, "Deshacer cambios", lines, 0);
        super::optimizer::draw_activity_tray(f, tray, &app.undo_log);
        return;
    }

    if app.history.is_empty() {
        let lines = vec![
            Line::from(Span::styled(
                "Todavía no hay registros en el historial.",
                Style::default().bold(),
            )),
            Line::raw(""),
            Line::raw("Cada optimización, conexión de impresora o cambio de apps de inicio"),
            Line::raw("se guarda automáticamente aquí para auditoría y diagnóstico."),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Historial de operaciones")),
            area,
        );
        return;
    }

    let [left, right] = split_responsive(area, 46, 42);

    let items: Vec<ListItem> = app
        .history
        .iter()
        .map(|entry| {
            let fails = entry.fail_count();
            let badge = if fails == 0 {
                Span::styled("[ OK ] ", Style::default().fg(OK).bold())
            } else {
                Span::styled(format!("[{fails} ERR] "), Style::default().fg(BAD).bold())
            };
            let sim = if entry.dry_run { " (sim)" } else { "" };
            ListItem::new(vec![
                Line::from(vec![
                    badge,
                    Span::styled(entry.profile_used.clone(), Style::default().bold()),
                ]),
                Line::from(Span::styled(
                    format!("       {}{sim}", entry.display_time()),
                    Style::default().fg(MUTED),
                )),
            ])
        })
        .collect();

    let list = List::new(items)
        .block(titled(&format!("Historial ({} registros)", app.history.len())))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.history_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let entry = &app.history[app.history_cursor];
    let mut lines = Vec::new();
    if app.undo_confirm {
        if let Some(snap) = &app.undo_snapshot {
            lines.push(Line::from(Span::styled(
                "CONFIRMAR DESHACER OPTIMIZACIÓN",
                Style::default().fg(WARN).bold(),
            )));
            lines.push(Line::raw(format!("Perfil: {}", snap.summary_line())));
            lines.push(Line::from(vec![
                Span::styled(" Enter / S ", Style::default().fg(Color::Black).bg(WARN).bold()),
                Span::raw(" Sí, revertir   "),
                Span::styled(" Esc / N ", Style::default().fg(Color::Black).bg(MUTED)),
                Span::raw(" Cancelar"),
            ]));
            lines.push(Line::raw(""));
        }
    } else if let Some(snap) = &app.undo_snapshot {
        lines.push(Line::from(vec![
            Span::styled("[Z] Deshacer último: ", Style::default().fg(OK).bold()),
            Span::styled(snap.summary_line(), Style::default().fg(MUTED)),
        ]));
        lines.push(Line::raw(""));
    }

    lines.extend([
        Line::from(Span::styled(entry.profile_used.clone(), Style::default().fg(ACCENT).bold())),
        Line::raw(format!("Fecha (UTC): {}", entry.display_time())),
        Line::raw(format!("Sistema:     {}", entry.detected_os)),
        Line::raw(format!("Respaldo:    {}", entry.restore_point_status)),
        Line::raw(""),
        Line::from(Span::styled("Pasos ejecutados:", Style::default().bold())),
    ]);

    for step in &entry.steps {
        let tag = if step.status == "ok" {
            Span::styled("  [OK] ", Style::default().fg(OK))
        } else {
            Span::styled("  [!!] ", Style::default().fg(BAD))
        };
        lines.push(Line::from(vec![tag, Span::raw(step.title.clone())]));
        if step.status != "ok" {
            if let Some(detail) = step.details.first() {
                lines.push(Line::from(Span::styled(
                    format!("       {detail}"),
                    Style::default().fg(WARN),
                )));
            }
        }
    }

    render_scrollable_paragraph(f, right, "Detalle de la operación", lines, app.detail_scroll);
}

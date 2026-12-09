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
    let mut lines = vec![
        Line::from(Span::styled(entry.profile_used.clone(), Style::default().fg(ACCENT).bold())),
        Line::raw(format!("Fecha (UTC): {}", entry.display_time())),
        Line::raw(format!("Sistema:     {}", entry.detected_os)),
        Line::raw(format!("Respaldo:    {}", entry.restore_point_status)),
        Line::raw(""),
        Line::from(Span::styled("Pasos ejecutados:", Style::default().bold())),
    ];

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

use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::{App, StepStatus};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_repair(f: &mut Frame, area: Rect, app: &App) {
    if app.repair_running {
        draw_repair_running(f, area, app);
        return;
    }

    let [left, right] = split_responsive(area, 55, 56);

    let items: Vec<ListItem> = app
        .repair_tasks
        .iter()
        .enumerate()
        .map(|(i, task)| {
            let on = app.repair_selected.get(i).copied().unwrap_or(false);
            let mark = if on {
                Span::styled("[x] ", Style::default().fg(OK).bold())
            } else {
                Span::styled("[ ] ", Style::default().fg(MUTED))
            };
            let status_span = match app.repair_statuses.get(i) {
                Some(StepStatus::Ok) => Span::styled("[OK] ", Style::default().fg(OK).bold()),
                Some(StepStatus::Failed(_)) => Span::styled("[FALLO] ", Style::default().fg(BAD).bold()),
                _ => Span::raw(""),
            };
            ListItem::new(Line::from(vec![mark, status_span, Span::raw(task.title)]))
        })
        .collect();

    let count = app.repair_selected.iter().filter(|s| **s).count();
    let list = List::new(items)
        .block(titled(&format!("Reparación Rápida ({count} marcadas)")))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.repair_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let mut lines = Vec::new();
    if let Some(t) = app.repair_tasks.get(app.repair_cursor) {
        lines.push(Line::from(Span::styled(t.title, Style::default().bold())));
        lines.push(Line::raw(""));
        lines.push(Line::raw(t.description));
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::raw("Duración estimada:   "),
            Span::styled(t.duration_hint, Style::default().fg(ACCENT).bold()),
        ]));
        lines.push(Line::from(vec![
            Span::raw("Requiere reiniciar:  "),
            Span::styled(
                if t.needs_restart { "Recomendado" } else { "No" },
                Style::default().fg(if t.needs_restart { WARN } else { OK }),
            ),
        ]));
        if let Some(StepStatus::Failed(err)) = app.repair_statuses.get(app.repair_cursor) {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                format!("Último error: {err}"),
                Style::default().fg(BAD),
            )));
        }
    }

    if !app.repair_log.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Última ejecución:",
            Style::default().fg(ACCENT).bold(),
        )));
        for entry in app.repair_log.iter().rev().take(6).rev() {
            lines.push(Line::from(Span::styled(
                format!("  {entry}"),
                Style::default().fg(MUTED),
            )));
        }
    }

    render_scrollable_paragraph(f, right, "¿Qué hace esta reparación?", lines, app.detail_scroll);
}

fn draw_repair_running(f: &mut Frame, area: Rect, app: &App) {
    let tray_h = if area.height < 20 { 6 } else { 9 };
    let [gauge_area, list_area, tray_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(tray_h),
    ])
    .areas(area);

    let total = app.repair_plan.len().max(1);
    let done = app
        .repair_plan
        .iter()
        .filter(|&&i| {
            matches!(
                app.repair_statuses.get(i),
                Some(StepStatus::Ok) | Some(StepStatus::Failed(_))
            )
        })
        .count();

    let gauge = Gauge::default()
        .block(titled("Reparando Windows"))
        .gauge_style(Style::default().fg(ACCENT).bg(Color::Black))
        .ratio(done as f64 / total as f64)
        .label(format!("{done} de {total}"));
    f.render_widget(gauge, gauge_area);

    let lines: Vec<Line> = app
        .repair_plan
        .iter()
        .map(|&idx| {
            let badge = match app.repair_statuses.get(idx) {
                Some(StepStatus::Ok) => Span::styled("[ OK ] ", Style::default().fg(OK).bold()),
                Some(StepStatus::Failed(_)) => Span::styled("[FALLO] ", Style::default().fg(BAD).bold()),
                Some(StepStatus::Running) => Span::styled("[ .. ] ", Style::default().fg(WARN).bold()),
                _ => Span::styled("[    ] ", Style::default().fg(MUTED)),
            };
            let title = app
                .repair_tasks
                .get(idx)
                .map(|t| t.title)
                .unwrap_or("Reparación");
            Line::from(vec![badge, Span::raw(title)])
        })
        .collect();

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled("Progreso")),
        list_area,
    );

    super::optimizer::draw_activity_tray(f, tray_area, &app.repair_log);
}

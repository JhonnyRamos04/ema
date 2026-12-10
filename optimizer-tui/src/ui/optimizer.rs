use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::{App, StepStatus};
use crate::modules::tweaks::{Risk, TweakLiveState};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};

pub fn live_state_badge(state: Option<&TweakLiveState>, scanning: bool) -> Span<'static> {
    if scanning && state.is_none() {
        return Span::styled("[..] ", Style::default().fg(MUTED));
    }
    match state {
        Some(TweakLiveState::Applied) => Span::styled("[OK] ", Style::default().fg(OK).bold()),
        Some(TweakLiveState::Partial { applied, total }) => {
            Span::styled(format!("[{applied}/{total}] "), Style::default().fg(WARN).bold())
        }
        Some(TweakLiveState::NotApplied) => Span::styled("[PEND] ", Style::default().fg(MUTED)),
        Some(TweakLiveState::NotVerifiable) => Span::styled("[ACC] ", Style::default().fg(ACCENT)),
        None => Span::styled("[--] ", Style::default().fg(MUTED)),
    }
}

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

/// Custom checklist with a plain-language explanation of the highlighted item.
pub fn draw_custom(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 55, 58);

    let items: Vec<ListItem> = app
        .tweaks
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let on = app.selected.get(i).copied().unwrap_or(false);
            let mark = if on {
                Span::styled("[x] ", Style::default().fg(OK).bold())
            } else {
                Span::styled("[ ] ", Style::default().fg(MUTED))
            };
            let live_badge = live_state_badge(
                app.tweak_states.get(i).and_then(|s| s.as_ref()),
                app.tweak_scan_loading,
            );
            let mut spans = vec![mark, live_badge, Span::raw(t.title)];
            if t.risk == Risk::Moderate {
                spans.push(Span::styled("  (cuidado)", Style::default().fg(WARN)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let count = app.selected.iter().filter(|s| **s).count();
    let (applied, partial, pending) = app.tweak_summary_counts();
    let list_title = if app.tweak_scan_loading {
        format!("Elige los cambios ({count} marcados | verificando...)")
    } else {
        format!("Cambios ({count} marcados | {applied} OK, {partial} parc, {pending} pend)")
    };
    let list = List::new(items)
        .block(titled(&list_title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.cursor));
    f.render_stateful_widget(list, left, &mut state);

    let t = &app.tweaks[app.cursor];
    let yes_no = |b: bool| if b { "Sí" } else { "No" };
    let risk_color = if t.risk == Risk::Safe { OK } else { WARN };
    let (live_text, live_color) = match app.tweak_states.get(app.cursor).and_then(|s| s.as_ref()) {
        Some(st @ TweakLiveState::Applied) => (st.detail_label(), OK),
        Some(st @ TweakLiveState::Partial { .. }) => (st.detail_label(), WARN),
        Some(st @ TweakLiveState::NotApplied) => (st.detail_label(), MUTED),
        Some(st @ TweakLiveState::NotVerifiable) => (st.detail_label(), ACCENT),
        None if app.tweak_scan_loading => ("Verificando estado actual en Windows...".into(), WARN),
        None => ("Sin verificar (presiona R para comprobar)".into(), MUTED),
    };
    let lines = vec![
        Line::from(Span::styled(t.title, Style::default().bold())),
        Line::raw(""),
        Line::from(vec![
            Span::raw("Estado en Windows:   "),
            Span::styled(live_text, Style::default().fg(live_color).bold()),
        ]),
        Line::raw(""),
        Line::raw(t.description),
        Line::raw(""),
        Line::from(vec![
            Span::raw("Riesgo:              "),
            Span::styled(t.risk.label(), Style::default().fg(risk_color).bold()),
        ]),
        Line::raw(format!("Se puede deshacer:   {}", yes_no(t.reversible))),
        Line::raw(format!("Requiere reiniciar:  {}", yes_no(t.needs_restart))),
    ];
    render_scrollable_paragraph(f, right, "¿Qué hace esto?", lines, app.detail_scroll);
}

/// Last stop before mutating the system: plain summary, one key to go.
pub fn draw_confirm(f: &mut Frame, area: Rect, app: &App) {
    let mut lines = vec![
        Line::from(Span::styled("Todo listo para optimizar tu PC", Style::default().bold().fg(ACCENT))),
        Line::raw(""),
        Line::from(vec![
            Span::styled(" 1. ", Style::default().fg(OK).bold()),
            Span::raw("Primero se crea un punto de restauración (copia de seguridad de la configuración)."),
        ]),
        Line::from(vec![
            Span::styled(" 2. ", Style::default().fg(OK).bold()),
            Span::raw("Después se aplican estos cambios:"),
        ]),
    ];
    let mut needs_restart = false;
    for t in app.selected_tweaks() {
        needs_restart |= t.needs_restart;
        lines.push(Line::raw(format!("      - {}", t.title)));
    }
    lines.push(Line::raw(""));
    if needs_restart {
        lines.push(Line::from(Span::styled(
            "Algunos cambios necesitan reiniciar para hacer efecto.",
            Style::default().fg(WARN),
        )));
    }
    if app.dry_run {
        lines.push(Line::from(Span::styled(
            "Modo simulación: no se va a cambiar nada en esta PC.",
            Style::default().fg(WARN).bold(),
        )));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::raw("Presiona "),
        Span::styled(" Enter ", Style::default().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw(" para empezar, o "),
        Span::styled(" Esc ", Style::default().fg(Color::Black).bg(MUTED)),
        Span::raw(" para volver."),
    ]));

    render_scrollable_paragraph(f, area, "Confirmar", lines, app.detail_scroll);
}

fn status_span(status: Option<&StepStatus>) -> Span<'static> {
    match status {
        Some(StepStatus::Ok) => Span::styled("[ OK ] ", Style::default().fg(OK).bold()),
        Some(StepStatus::Failed(_)) => Span::styled("[FALLO] ", Style::default().fg(BAD).bold()),
        Some(StepStatus::Running) => Span::styled("[ .. ] ", Style::default().fg(WARN).bold()),
        Some(StepStatus::Pending) | None => Span::styled("[    ] ", Style::default().fg(MUTED)),
    }
}

fn step_lines(app: &App) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        status_span(app.run.restore.as_ref()),
        Span::raw("Crear punto de restauración"),
    ])];
    for (pos, idx) in app.run.plan.iter().enumerate() {
        lines.push(Line::from(vec![
            status_span(app.run.statuses.get(pos)),
            Span::raw(app.tweaks[*idx].title),
        ]));
    }
    lines
}

pub fn draw_running(f: &mut Frame, area: Rect, app: &App) {
    let tray_h = if area.height < 20 { 6 } else { 9 };
    let [gauge_area, list_area, tray_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(tray_h),
    ])
    .areas(area);

    let done = app.run.completed_units();
    let total = app.run.total_units().max(1);
    let gauge = Gauge::default()
        .block(titled("Optimizando"))
        .gauge_style(Style::default().fg(ACCENT).bg(Color::Black))
        .ratio(done as f64 / total as f64)
        .label(format!("{done} de {total}"));
    f.render_widget(gauge, gauge_area);

    f.render_widget(
        Paragraph::new(step_lines(app))
            .wrap(Wrap { trim: false })
            .block(titled("Progreso")),
        list_area,
    );

    draw_activity_tray(f, tray_area, &app.run.activity_log);
}

pub fn draw_activity_tray(f: &mut Frame, area: Rect, logs: &[String]) {
    let visible = area.height.saturating_sub(2) as usize;
    let start = logs.len().saturating_sub(visible);
    let lines: Vec<Line> = if logs.is_empty() {
        vec![Line::from(Span::styled(
            "Iniciando procesos...",
            Style::default().fg(MUTED),
        ))]
    } else {
        logs[start..]
            .iter()
            .map(|l| {
                let style = if l.contains("[ERROR]") || l.contains("[FALLO]") {
                    Style::default().fg(BAD)
                } else if l.contains("[OK]") {
                    Style::default().fg(OK)
                } else {
                    Style::default().fg(MUTED)
                };
                Line::from(Span::styled(l.clone(), style))
            })
            .collect()
    };

    f.render_widget(
        Paragraph::new(lines).block(titled("Actividad en vivo (procesos)")),
        area,
    );
}

pub fn draw_done(f: &mut Frame, area: Rect, app: &App) {
    let run = &app.run;
    let mut lines = Vec::new();

    if let Some(reason) = &run.aborted {
        lines.push(Line::from(Span::styled(
            "No se hizo ningún cambio.",
            Style::default().fg(BAD).bold(),
        )));
        lines.push(Line::raw("No se pudo crear el punto de restauración, así que nos detuvimos para proteger tu PC."));
        lines.push(Line::from(Span::styled(format!("Detalle: {reason}"), Style::default().fg(MUTED))));
    } else {
        let failures = run.failures();
        let ok = run.plan.len() - failures;
        if failures == 0 {
            lines.push(Line::from(Span::styled(
                "¡Listo! Tu PC está optimizada.",
                Style::default().fg(OK).bold(),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                format!("Terminado: {ok} aplicados, {failures} no se pudieron aplicar."),
                Style::default().fg(WARN).bold(),
            )));
        }
        lines.push(Line::raw(""));
        lines.extend(step_lines(app));
        for (pos, status) in run.statuses.iter().enumerate() {
            if let StepStatus::Failed(err) = status {
                let title = app.tweaks[run.plan[pos]].title;
                lines.push(Line::from(Span::styled(
                    format!("  {title}: {err}"),
                    Style::default().fg(MUTED),
                )));
            }
        }
        lines.push(Line::raw(""));
        let restart = run.plan.iter().any(|i| app.tweaks[*i].needs_restart);
        if restart {
            lines.push(Line::from(Span::styled(
                "Reinicia la PC para terminar de aplicar los cambios.",
                Style::default().fg(WARN).bold(),
            )));
        }
        lines.push(Line::raw(
            "Para deshacer: busca 'Crear un punto de restauración' en Inicio > Restaurar sistema.",
        ));
    }

    if let Some(path) = &run.audit_path {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(format!("Informe guardado: {path}"), Style::default().fg(MUTED))));
    }

    render_scrollable_paragraph(f, area, "Resultado", lines, app.detail_scroll);
}

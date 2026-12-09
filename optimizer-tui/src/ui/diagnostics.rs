use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::App;
use crate::modules::hardware::HealthLevel;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

fn level_color(level: HealthLevel) -> Color {
    match level {
        HealthLevel::Ok => OK,
        HealthLevel::Warning => WARN,
        HealthLevel::Critical => BAD,
    }
}

pub fn draw_diagnostics(f: &mut Frame, area: Rect, app: &App) {
    if app.diag_loading {
        let lines = vec![
            Line::from(Span::styled(
                "Analizando hardware, discos SMART y Visor de Eventos (últimas 48h)...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                "Inspección concurrente (< 5 segundos, sin cambios en el sistema).",
                Style::default().fg(MUTED),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Auto Diag + Fallas")),
            area,
        );
        return;
    }

    let Some(rep) = &app.diag_report else {
        f.render_widget(
            Paragraph::new("Presiona R para ejecutar el diagnóstico.")
                .block(titled("Auto Diag + Fallas")),
            area,
        );
        return;
    };

    let summary_h = if area.height < 20 { 4 } else { 5 };
    let [summary_area, bottom_area] =
        Layout::vertical([Constraint::Length(summary_h), Constraint::Min(8)]).areas(area);
    let [hw_area, ev_area] = split_responsive(bottom_area, 48, 50);

    // Top summary banner
    let mut sum_lines = vec![Line::from(vec![
        Span::styled(
            format!(" {} ", rep.overall.badge()),
            Style::default()
                .fg(Color::Black)
                .bg(level_color(rep.overall))
                .bold(),
        ),
        Span::raw("  "),
        Span::styled(
            rep.highlights.first().cloned().unwrap_or_default(),
            Style::default().bold(),
        ),
    ])];
    for extra in rep.highlights.iter().skip(1).take(2) {
        sum_lines.push(Line::from(Span::styled(
            format!("   • {extra}"),
            Style::default().fg(WARN),
        )));
    }
    f.render_widget(
        Paragraph::new(sum_lines)
            .wrap(Wrap { trim: false })
            .block(titled("Resumen de salud del equipo")),
        summary_area,
    );

    // Left: CPU, RAM, Disks & SMART
    let ram_color = if rep.ram_used_pct >= 90 {
        BAD
    } else if rep.ram_used_pct >= 80 {
        WARN
    } else {
        OK
    };
    let cpu_color = if rep.cpu_throttled { WARN } else { OK };

    let mut hw_lines = vec![
        Line::from(Span::styled("Procesador (CPU):", Style::default().fg(ACCENT).bold())),
        Line::raw(format!("  {}", rep.cpu_name)),
        Line::from(vec![
            Span::raw("  Frecuencia: "),
            Span::styled(
                format!("{} / {} MHz (carga {}%)", rep.cpu_current_mhz, rep.cpu_max_mhz, rep.cpu_load_pct),
                Style::default().fg(cpu_color),
            ),
        ]),
        Line::raw(""),
        Line::from(Span::styled("Memoria RAM:", Style::default().fg(ACCENT).bold())),
        Line::from(vec![
            Span::raw("  En uso: "),
            Span::styled(
                format!(
                    "{}% ({:.1} / {:.1} GB)",
                    rep.ram_used_pct,
                    rep.ram_used_mb as f64 / 1024.0,
                    rep.ram_total_mb as f64 / 1024.0
                ),
                Style::default().fg(ram_color).bold(),
            ),
        ]),
        Line::raw(""),
        Line::from(Span::styled("Discos y SMART:", Style::default().fg(ACCENT).bold())),
    ];

    if rep.disks.is_empty() {
        hw_lines.push(Line::from(Span::styled(
            "  No se pudieron leer los discos.",
            Style::default().fg(MUTED),
        )));
    } else {
        for d in &rep.disks {
            let bad = d.smart_predict_fail || !d.status.eq_ignore_ascii_case("ok");
            let tag = if bad {
                Span::styled("  [FALLA] ", Style::default().fg(BAD).bold())
            } else {
                Span::styled("  [ OK ] ", Style::default().fg(OK).bold())
            };
            hw_lines.push(Line::from(vec![
                tag,
                Span::raw(format!("{} ({} GB)", d.model, d.size_gb)),
            ]));
            if !d.serial.is_empty() {
                hw_lines.push(Line::from(Span::styled(
                    format!("          Serie: {} | Estado: {}", d.serial, d.status),
                    Style::default().fg(MUTED),
                )));
            }
        }
    }

    render_scrollable_paragraph(f, hw_area, "Hardware y almacenamiento", hw_lines, app.detail_scroll);

    // Right: Event Log (last 48h)
    let mut ev_lines = Vec::new();
    if rep.events.is_empty() {
        ev_lines.push(Line::from(Span::styled(
            "Sin errores críticos en System / Application en las últimas 48 horas.",
            Style::default().fg(OK),
        )));
    } else {
        for ev in &rep.events {
            let tag = if ev.is_critical {
                Span::styled("[CRÍTICO] ", Style::default().fg(BAD).bold())
            } else {
                Span::styled("[ERROR]   ", Style::default().fg(WARN).bold())
            };
            ev_lines.push(Line::from(vec![
                tag,
                Span::styled(
                    format!("{} ID {} ({})", ev.log_name, ev.event_id, ev.source),
                    Style::default().bold(),
                ),
            ]));
            ev_lines.push(Line::from(Span::styled(
                format!("          {}", ev.summary),
                Style::default().fg(MUTED),
            )));
        }
        ev_lines.push(Line::raw(""));
        ev_lines.push(Line::from(Span::styled(
            "Tip: presiona G para enviar estas fallas directo al Asistente IA (EMA).",
            Style::default().fg(OK).bold(),
        )));
    }

    render_scrollable_paragraph(f, ev_area, "Visor de Eventos (últimas 48h)", ev_lines, app.detail_scroll);
}

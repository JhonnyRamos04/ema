use super::{
    is_compact_width, render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN,
};
use crate::app::App;
use crate::modules::hardware::HealthLevel;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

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

fn ascii_bar(pct: u32, width: usize) -> String {
    let filled = ((pct.min(100) as usize) * width) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), ".".repeat(empty))
}

pub fn draw_disks(f: &mut Frame, area: Rect, app: &App) {
    if app.disks_loading {
        let lines = vec![
            Line::from(Span::styled(
                "Leyendo discos físicos, atributos SMART y particiones...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                "Inspección de solo lectura (sin escribir en los discos).",
                Style::default().fg(MUTED),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Salud de Discos (SMART)")),
            area,
        );
        return;
    }

    let Some(rep) = &app.disk_report else {
        f.render_widget(
            Paragraph::new("Presiona R para escanear los discos.")
                .block(titled("Salud de Discos (SMART)")),
            area,
        );
        return;
    };

    let compact = is_compact_width(area);
    let max_part_h = if area.height < 20 { 5 } else { 7 };
    let part_height = (rep.partitions.len().max(1) as u16 + 2).min(max_part_h);
    let [part_area, bottom_area] =
        Layout::vertical([Constraint::Length(part_height), Constraint::Min(8)]).areas(area);
    let [left_area, right_area] = split_responsive(bottom_area, 48, 38);

    // Top: Partitions and free space
    let bar_w = if compact { 10 } else { 18 };
    let mut part_lines = Vec::new();
    if rep.partitions.is_empty() {
        part_lines.push(Line::from(Span::styled(
            "No se detectaron particiones locales.",
            Style::default().fg(MUTED),
        )));
    } else {
        for p in &rep.partitions {
            let color = if p.used_pct >= 90 {
                BAD
            } else if p.used_pct >= 80 {
                WARN
            } else {
                OK
            };
            let alert = if p.used_pct >= 90 { " !!" } else { "" };
            let details = if compact {
                format!("({:.0}/{:.0}G libre)", p.free_gb, p.total_gb)
            } else {
                format!(
                    "({:.1} GB libres de {:.1} GB)  [{} - {}]",
                    p.free_gb, p.total_gb, p.label, p.fs
                )
            };
            part_lines.push(Line::from(vec![
                Span::styled(format!(" {:<3} ", p.drive), Style::default().bold().fg(ACCENT)),
                Span::styled(ascii_bar(p.used_pct, bar_w), Style::default().fg(color).bold()),
                Span::styled(format!(" {:>3}% ", p.used_pct), Style::default().fg(color).bold()),
                Span::raw(details),
                Span::styled(alert, Style::default().fg(BAD).bold()),
            ]));
        }
    }
    f.render_widget(
        Paragraph::new(part_lines)
            .wrap(Wrap { trim: false })
            .block(titled("Espacio en particiones")),
        part_area,
    );

    // Bottom-left: Physical disks list
    if rep.disks.is_empty() {
        f.render_widget(
            Paragraph::new("No se pudieron detectar discos físicos.")
                .block(titled("Discos físicos")),
            left_area,
        );
        return;
    }

    let items: Vec<ListItem> = rep
        .disks
        .iter()
        .map(|d| {
            let temp = d
                .smart
                .temperature_c
                .map(|c| format!(" | {c}°C"))
                .unwrap_or_default();
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("{} ", d.health.badge()),
                        Style::default().fg(level_color(d.health)).bold(),
                    ),
                    Span::styled(d.model.clone(), Style::default().bold()),
                ]),
                Line::from(Span::styled(
                    format!("         {} GB | {}{temp}", d.size_gb, d.interface),
                    Style::default().fg(MUTED),
                )),
                Line::raw(""),
            ])
        })
        .collect();

    let list = List::new(items)
        .block(titled(&format!("Discos físicos ({})", rep.disks.len())))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.disk_cursor));
    f.render_stateful_widget(list, left_area, &mut state);

    // Bottom-right: Selected disk SMART detail
    let disk = &rep.disks[app.disk_cursor.min(rep.disks.len() - 1)];
    let mut detail = vec![
        Line::from(Span::styled(disk.model.clone(), Style::default().bold().fg(ACCENT))),
        Line::from(Span::styled(
            disk.verdict.clone(),
            Style::default().fg(level_color(disk.health)).bold(),
        )),
        Line::raw(""),
        Line::raw(format!("Capacidad / Interfaz: {} GB ({})", disk.size_gb, disk.interface)),
        Line::raw(format!(
            "Número de serie:      {}",
            if disk.serial.is_empty() { "N/D" } else { &disk.serial }
        )),
        Line::raw(format!(
            "Estado WMI / Alerta:  {} / {}",
            disk.status,
            if disk.predict_failure { "PREDICCIÓN DE FALLO" } else { "Sin alerta" }
        )),
        Line::raw(""),
        Line::from(Span::styled("Atributos SMART:", Style::default().fg(ACCENT).bold())),
    ];

    if disk.smart.available {
        let fmt_opt = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "N/D".into());
        let temp_str = disk
            .smart
            .temperature_c
            .map(|c| format!("{c} °C"))
            .unwrap_or_else(|| "N/D".into());
        let hours_str = disk
            .smart
            .power_on_hours
            .map(|h| format!("{h} hs (~{} días)", h / 24))
            .unwrap_or_else(|| "N/D".into());
        let ssd_str = disk
            .smart
            .ssd_life_pct
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "N/A (HDD)".into());

        let realloc_color = if disk.smart.reallocated_sectors.unwrap_or(0) > 0 { WARN } else { OK };
        let pend_color = if disk.smart.pending_sectors.unwrap_or(0) > 0 { WARN } else { OK };
        let uncorr_color = if disk.smart.uncorrectable_sectors.unwrap_or(0) > 0 { BAD } else { OK };

        detail.push(Line::raw(format!("  Temperatura:          {temp_str}")));
        detail.push(Line::raw(format!("  Horas encendido:      {hours_str}")));
        detail.push(Line::raw(format!("  Encendidos (ciclos):  {}", fmt_opt(disk.smart.power_cycles))));
        detail.push(Line::raw(format!("  Vida útil SSD:        {ssd_str}")));
        detail.push(Line::from(vec![
            Span::raw("  Sectores reasignados: "),
            Span::styled(
                fmt_opt(disk.smart.reallocated_sectors),
                Style::default().fg(realloc_color).bold(),
            ),
        ]));
        detail.push(Line::from(vec![
            Span::raw("  Sectores pendientes:  "),
            Span::styled(
                fmt_opt(disk.smart.pending_sectors),
                Style::default().fg(pend_color).bold(),
            ),
        ]));
        detail.push(Line::from(vec![
            Span::raw("  Sectores incorreg.:   "),
            Span::styled(
                fmt_opt(disk.smart.uncorrectable_sectors),
                Style::default().fg(uncorr_color).bold(),
            ),
        ]));
    } else {
        detail.push(Line::from(Span::styled(
            "  Controlador NVMe/USB no expone tabla SMART vía WMI.",
            Style::default().fg(MUTED),
        )));
    }

    detail.push(Line::raw(""));
    detail.push(Line::from(Span::styled(
        "Tip: presiona G para analizar estos discos con EMA IA.",
        Style::default().fg(OK).bold(),
    )));

    render_scrollable_paragraph(f, right_area, "Detalle SMART", detail, app.detail_scroll);
}

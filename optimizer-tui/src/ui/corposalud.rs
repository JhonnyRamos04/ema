use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::App;
use crate::modules::corposalud::CheckStatus;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

fn status_color(status: CheckStatus) -> Color {
    match status {
        CheckStatus::Ok => OK,
        CheckStatus::Missing | CheckStatus::Warning => WARN,
        CheckStatus::Conflict => BAD,
    }
}

pub fn draw_corposalud(f: &mut Frame, area: Rect, app: &App) {
    if app.corpo_loading {
        if app.corpo_progress_total > 0 {
            let [gauge_area, log_area] = Layout::vertical([
                Constraint::Length(3),
                Constraint::Min(6),
            ])
            .areas(area);

            let done = app.corpo_progress_done.min(app.corpo_progress_total);
            let total = app.corpo_progress_total.max(1);
            let progress_title = if app.corpo_progress_title.is_empty() {
                "Operación CORPOSALUD en curso (no cierres EMA)"
            } else {
                app.corpo_progress_title.as_str()
            };
            let gauge = Gauge::default()
                .block(titled(progress_title))
                .gauge_style(Style::default().fg(ACCENT).bg(Color::Black))
                .ratio(done as f64 / total as f64)
                .label(format!("{done} de {total} pasos"));
            f.render_widget(gauge, gauge_area);

            super::optimizer::draw_activity_tray(f, log_area, &app.corpo_activity_log);
            return;
        }

        let lines = vec![
            Line::from(Span::styled(
                "Auditando estación CORPOSALUD...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                "Revisando .NET 3.5, Oracle 10g, NLS_LANG (WOW6432Node), Centura 1.5/2.1, OCI32, SMB 1.0 y red...",
                Style::default().fg(MUTED),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Módulo CORPOSALUD (ADM / RRHH / SALUD)")),
            area,
        );
        return;
    }

    let Some(rep) = &app.corpo_report else {
        f.render_widget(
            Paragraph::new("Presiona R para ejecutar el checklist CORPOSALUD.")
                .wrap(Wrap { trim: false })
                .block(titled("Módulo CORPOSALUD")),
            area,
        );
        return;
    };

    if app.corpo_deploy_select {
        if let (Some(opts), Some(pkg)) = (&app.corpo_deploy_opts, rep.package.as_ref()) {
            let [hdr_area, list_area] = Layout::vertical([
                Constraint::Length(4),
                Constraint::Min(8),
            ])
            .areas(area);

            let hdr = Paragraph::new(vec![
                Line::from(Span::styled(
                    "Selecciona qué componentes instalar (los ya instalados vienen desmarcados por defecto):",
                    Style::default().fg(ACCENT).bold(),
                )),
                Line::from(Span::styled(
                    "Espacio: marcar/desmarcar  |  F: solo faltantes  |  T: todos  |  Enter: INSTALAR  |  Esc: volver",
                    Style::default().fg(MUTED),
                )),
            ])
            .wrap(Wrap { trim: false })
            .block(titled("Despliegue Selectivo CORPOSALUD"));
            f.render_widget(hdr, hdr_area);

            let rows = opts.rows(Some(rep), pkg);
            let items: Vec<ListItem> = rows
                .iter()
                .map(|row| {
                    let box_span = if !row.available {
                        Span::styled("[-] ", Style::default().fg(MUTED))
                    } else if row.selected {
                        Span::styled("[x] ", Style::default().fg(OK).bold())
                    } else {
                        Span::styled("[ ] ", Style::default().fg(MUTED))
                    };
                    let label_style = if !row.available {
                        Style::default().fg(MUTED)
                    } else if row.selected {
                        Style::default().fg(Color::White).bold()
                    } else {
                        Style::default().fg(MUTED)
                    };
                    let hint_color = match row.status_hint {
                        "ya instalado" | "ya presentes" | "ya activo" => OK,
                        "pendiente" => WARN,
                        _ => MUTED,
                    };
                    ListItem::new(Line::from(vec![
                        box_span,
                        Span::styled(row.label.clone(), label_style),
                        Span::raw("  "),
                        Span::styled(format!("({})", row.status_hint), Style::default().fg(hint_color)),
                    ]))
                })
                .collect();

            let selected_count = rows.iter().filter(|r| r.selected).count();
            let list = List::new(items)
                .block(titled(&format!(
                    "Componentes ({selected_count} seleccionados)"
                )))
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
                .highlight_symbol("> ");
            let mut state = ListState::default().with_selected(Some(app.corpo_deploy_cursor));
            f.render_stateful_widget(list, list_area, &mut state);
            return;
        }
    }

    let [left, right] = split_responsive(area, 52, 54);

    let items: Vec<ListItem> = rep
        .checks
        .iter()
        .map(|c| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", c.status.badge()),
                    Style::default().fg(status_color(c.status)).bold(),
                ),
                Span::raw(c.title),
            ]))
        })
        .collect();

    let list_title = format!(
        "Checklist CORPOSALUD ({} OK / {} pendientes)",
        rep.ok_count(),
        rep.issue_count()
    );
    let list = List::new(items)
        .block(titled(&list_title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.corpo_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let current = &rep.checks[app.corpo_cursor.min(rep.checks.len().saturating_sub(1))];
    let mut lines = Vec::new();
    if app.corpo_confirm_uninstall {
        lines.extend([
            Line::from(Span::styled(
                " CONFIRMAR DESINSTALACIÓN COMPLETA DE CORPOSALUD ",
                Style::default().fg(Color::Black).bg(BAD).bold(),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                "Se eliminará de esta PC:",
                Style::default().fg(BAD).bold(),
            )),
            Line::raw("  - Oracle 10g Client (servicios, C:\\Oracle, inventario y registro)"),
            Line::raw("  - Centura 1.5 (C:\\Centura) y Centura 2.1 (Program Files\\Centura)"),
            Line::raw("  - Claves de registro de Centura, variable NLS_LANG y entradas de PATH"),
            Line::raw("  - Fuentes CORPOSALUD (barcoding.ttf, BOD_CR.TTF) y SMB 1.0/CIFS"),
            Line::raw(""),
            Line::from(Span::styled(
                "Se conservan por seguridad: .NET 3.5, formato regional, doPDF y Adobe Reader.",
                Style::default().fg(MUTED),
            )),
            Line::raw(""),
            Line::from(vec![
                Span::styled("  [Enter / S] ", Style::default().fg(BAD).bold()),
                Span::raw("Confirmar y desinstalar   "),
                Span::styled("[Esc / N] ", Style::default().fg(OK).bold()),
                Span::raw("Cancelar"),
            ]),
            Line::raw(""),
        ]);
    }
    lines.extend([
        Line::from(vec![
            Span::styled(
                format!(" {} ", current.status.badge()),
                Style::default()
                    .fg(Color::Black)
                    .bg(status_color(current.status))
                    .bold(),
            ),
            Span::raw(" "),
            Span::styled(current.title, Style::default().bold()),
        ]),
        Line::raw(""),
        Line::from(Span::styled("Estado detectado:", Style::default().fg(ACCENT).bold())),
        Line::raw(format!("  {}", current.detail)),
        Line::raw(""),
        Line::from(Span::styled("Acción recomendada:", Style::default().fg(OK).bold())),
        Line::raw(format!("  {}", current.recommendation)),
        Line::raw(""),
        Line::from(vec![
            Span::styled("Automatizable: ", Style::default().fg(MUTED)),
            Span::styled(
                if current.auto_fixable {
                    "Sí (tecla A: Auto-configurar | D: Desplegar | U: Desinstalar)"
                } else if rep.package.is_some() {
                    "Sí con paquete (tecla D: Desplegar | U: Desinstalar)"
                } else {
                    "Requiere 'corposalud_pkg' junto a EMA (D: Desplegar | U: Desinstalar)"
                },
                Style::default().fg(if current.auto_fixable || rep.package.is_some() {
                    OK
                } else {
                    WARN
                }),
            ),
        ]),
    ]);

    lines.push(Line::raw(""));
    if let Some(pkg) = &rep.package {
        lines.push(Line::from(vec![
            Span::styled("Paquete Zero-Touch: ", Style::default().fg(OK).bold()),
            Span::styled(pkg.summary_line(), Style::default().fg(OK)),
        ]));
        lines.push(Line::from(Span::styled(
            format!("  Ruta: {} (presiona D para instalar todo)", pkg.root.display()),
            Style::default().fg(MUTED),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Paquete Zero-Touch: ", Style::default().fg(WARN).bold()),
            Span::raw("No detectado (coloca 'corposalud_pkg' junto a EMA)"),
        ]));
    }

    if !app.corpo_last_actions.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Última ejecución:",
            Style::default().fg(ACCENT).bold(),
        )));
        for act in &app.corpo_last_actions {
            let tag = if act.ok {
                Span::styled("  [OK] ", Style::default().fg(OK).bold())
            } else {
                Span::styled("  [!!] ", Style::default().fg(BAD).bold())
            };
            lines.push(Line::from(vec![tag, Span::raw(act.title.clone())]));
            lines.push(Line::from(Span::styled(
                format!("       {}", act.detail),
                Style::default().fg(MUTED),
            )));
        }
    }

    render_scrollable_paragraph(f, right, "Detalle y automatización", lines, app.detail_scroll);
}

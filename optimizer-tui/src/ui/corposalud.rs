use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::{App, CorpoDeployStep};
use crate::modules::corposalud::{CheckStatus, CorpoPackageInfo, CorpoReport, DeployOptions};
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

    if app.corpo_deploy_step == CorpoDeployStep::ChooseMode {
        if let Some(pkg) = rep.package.as_ref() {
            draw_deploy_mode_picker(f, area, app, rep, pkg);
            return;
        }
    }

    if app.corpo_deploy_step == CorpoDeployStep::Customize {
        if let (Some(opts), Some(pkg)) = (&app.corpo_deploy_opts, rep.package.as_ref()) {
            draw_deploy_customizer(f, area, app, rep, pkg, opts);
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

fn build_comparison_lines(
    rep: &CorpoReport,
    pkg: &CorpoPackageInfo,
    preview_opts: &DeployOptions,
    header_title: &str,
    header_desc: &str,
) -> Vec<Line<'static>> {
    let rows = preview_opts.rows(Some(rep), pkg);
    let mut installed_rows = Vec::new();
    let mut missing_rows = Vec::new();
    let mut other_rows = Vec::new();

    for row in &rows {
        if !row.available {
            continue;
        }
        match row.status_hint {
            "ya instalado" | "ya presentes" | "ya activo" => installed_rows.push(row),
            "pendiente" => missing_rows.push(row),
            _ => other_rows.push(row),
        }
    }

    let mut lines = vec![
        Line::from(Span::styled(
            header_title.to_string(),
            Style::default().fg(ACCENT).bold(),
        )),
        Line::from(Span::styled(
            header_desc.to_string(),
            Style::default().fg(MUTED),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            format!("Faltante en esta PC ({}):", missing_rows.len()),
            Style::default().fg(WARN).bold(),
        )),
    ];

    if missing_rows.is_empty() {
        lines.push(Line::from(Span::styled(
            "  Ningún componente principal falta.",
            Style::default().fg(OK),
        )));
    } else {
        for r in &missing_rows {
            let action = if r.selected { " -> INSTALAR" } else { " (omitido)" };
            let act_color = if r.selected { ACCENT } else { MUTED };
            lines.push(Line::from(vec![
                Span::styled("  [FALTA] ", Style::default().fg(WARN).bold()),
                Span::raw(r.label.clone()),
                Span::styled(action, Style::default().fg(act_color).bold()),
            ]));
        }
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        format!("Ya instalado en esta PC ({}):", installed_rows.len()),
        Style::default().fg(OK).bold(),
    )));

    if installed_rows.is_empty() {
        lines.push(Line::from(Span::styled(
            "  Nada instalado todavía (PC limpia).",
            Style::default().fg(MUTED),
        )));
    } else {
        for r in &installed_rows {
            let action = if r.selected { " -> REINSTALAR" } else { " (se conserva)" };
            let act_color = if r.selected { WARN } else { MUTED };
            lines.push(Line::from(vec![
                Span::styled("  [ OK ]  ", Style::default().fg(OK).bold()),
                Span::raw(r.label.clone()),
                Span::styled(action, Style::default().fg(act_color)),
            ]));
        }
    }

    if !other_rows.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Ajustes y opcionales:",
            Style::default().fg(ACCENT).bold(),
        )));
        for r in &other_rows {
            let tag = if r.selected { "  [x] " } else { "  [ ] " };
            let col = if r.selected { OK } else { MUTED };
            lines.push(Line::from(vec![
                Span::styled(tag, Style::default().fg(col).bold()),
                Span::styled(r.label.clone(), Style::default().fg(col)),
            ]));
        }
    }

    let will_run = rows.iter().filter(|r| r.selected).count();
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled("Total a ejecutar: ", Style::default().fg(MUTED)),
        Span::styled(
            format!("{will_run} componente(s)"),
            Style::default().fg(ACCENT).bold(),
        ),
    ]));
    lines
}

fn draw_deploy_mode_picker(
    f: &mut Frame,
    area: Rect,
    app: &App,
    rep: &CorpoReport,
    pkg: &CorpoPackageInfo,
) {
    let [left, right] = split_responsive(area, 44, 56);

    let modes = [
        ("1. Común (solo faltantes)", "Instala solo lo que falta y evita reinstalar lo que ya está OK."),
        ("2. Todo (completo)", "Instala/reinstala todos los paquetes disponibles en corposalud_pkg."),
        ("3. Personalizado", "Elige manualmente con Espacio cada componente a instalar."),
    ];

    let items: Vec<ListItem> = modes
        .iter()
        .map(|(title, desc)| {
            ListItem::new(vec![
                Line::from(Span::styled(*title, Style::default().bold())),
                Line::from(Span::styled(format!("   {desc}"), Style::default().fg(MUTED))),
                Line::raw(""),
            ])
        })
        .collect();

    let list = List::new(items)
        .block(titled("Modo de despliegue CORPOSALUD"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.corpo_deploy_mode_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let (preview_opts, hdr_title, hdr_desc) = match app.corpo_deploy_mode_cursor {
        0 => (
            DeployOptions::smart_defaults(Some(rep), pkg),
            "Vista previa: Común (recomendado)",
            "Solo instala lo faltante; omite lo ya instalado y .NET 3.5 lento.",
        ),
        1 => (
            DeployOptions::all_for_package(pkg),
            "Vista previa: Todo (completo)",
            "Reinstala todos los paquetes del bundle (.NET 3.5 sigue opcional en Personalizado).",
        ),
        _ => (
            DeployOptions::smart_defaults(Some(rep), pkg),
            "Vista previa: Personalizado",
            "Presiona Enter para marcar/desmarcar cada componente uno por uno.",
        ),
    };

    let lines = build_comparison_lines(rep, pkg, &preview_opts, hdr_title, hdr_desc);
    render_scrollable_paragraph(
        f,
        right,
        "Comparativa: Instalado vs. Falta",
        lines,
        app.detail_scroll,
    );
}

fn draw_deploy_customizer(
    f: &mut Frame,
    area: Rect,
    app: &App,
    rep: &CorpoReport,
    pkg: &CorpoPackageInfo,
    opts: &DeployOptions,
) {
    let [left, right] = split_responsive(area, 54, 46);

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
                Span::raw(" "),
                Span::styled(format!("({})", row.status_hint), Style::default().fg(hint_color)),
            ]))
        })
        .collect();

    let selected_count = rows.iter().filter(|r| r.selected).count();
    let list = List::new(items)
        .block(titled(&format!(
            "Personalizado ({selected_count} seleccionados)"
        )))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.corpo_deploy_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let lines = build_comparison_lines(
        rep,
        pkg,
        opts,
        "Estado actual vs. tu selección",
        "Espacio: marcar/desmarcar | F: faltantes | T: todos | Enter: INSTALAR",
    );
    render_scrollable_paragraph(
        f,
        right,
        "Comparativa: Instalado vs. Falta",
        lines,
        app.detail_scroll,
    );
}

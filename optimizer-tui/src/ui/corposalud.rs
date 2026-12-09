use super::{render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN};
use crate::app::App;
use crate::modules::corposalud::CheckStatus;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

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
        let lines = vec![
            Line::from(Span::styled(
                "Ejecutando auditoría / acciones de CORPOSALUD...",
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

    if app.corpo_editing_pkg {
        let shown = if app.corpo_pkg_input.is_empty() {
            Span::styled(r"Ej: D:\CORPOSALUD  o  E:\Paquete_Corposalud", Style::default().fg(MUTED))
        } else {
            Span::styled(format!("{}_", app.corpo_pkg_input), Style::default().fg(WARN).bold())
        };
        let lines = vec![
            Line::raw("Indica la carpeta o USB del paquete CORPOSALUD (debe contener SQL Y TNSNAME y/o ADMON):"),
            Line::raw(""),
            Line::from(vec![Span::raw(" Ruta: "), shown]),
            Line::raw(""),
            Line::from(Span::styled(
                "EMA hará backup (.bak) antes de copiar tnsnames.ora y SQL.INI, e instalará las fuentes .ttf/.otf de ADMON.",
                Style::default().fg(MUTED),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Desplegar paquete CORPOSALUD (Enter para aplicar, Esc cancelar)")),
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
    let mut lines = vec![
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
                    "Sí (tecla A: Auto-configurar Windows)"
                } else if current.needs_package {
                    "Con paquete/USB (tecla P)"
                } else {
                    "Verificación / instalación manual"
                },
                Style::default().fg(if current.auto_fixable { OK } else { WARN }),
            ),
        ]),
    ];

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

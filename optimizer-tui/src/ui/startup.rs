use super::{render_scrollable_paragraph, split_responsive, ACCENT, MUTED, OK, WARN};
use crate::app::App;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_startup(f: &mut Frame, area: Rect, app: &App) {
    if app.startup_apps.is_empty() {
        f.render_widget(
            Paragraph::new("No se encontraron aplicaciones de inicio registradas.")
                .wrap(Wrap { trim: false })
                .block(titled("Apps de inicio")),
            area,
        );
        return;
    }

    let [left, right] = split_responsive(area, 55, 55);

    let pending_changes = app.startup_apps.iter().filter(|a| a.is_changed()).count();
    let items: Vec<ListItem> = app
        .startup_apps
        .iter()
        .map(|a| {
            let mark = if a.enabled {
                Span::styled("[x] ", Style::default().fg(OK).bold())
            } else {
                Span::styled("[ ] ", Style::default().fg(MUTED))
            };
            let mut spans = vec![
                mark,
                Span::raw(a.name.clone()),
                Span::styled(format!("  [{}]", a.scope.label()), Style::default().fg(MUTED)),
            ];
            if a.is_changed() {
                spans.push(Span::styled(" *", Style::default().fg(WARN).bold()));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let title = if pending_changes > 0 {
        format!("Apps al iniciar Windows ({pending_changes} cambios pendientes)")
    } else {
        format!("Apps al iniciar Windows ({} encontradas)", app.startup_apps.len())
    };

    let list = List::new(items)
        .block(titled(&title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.startup_cursor));
    f.render_stateful_widget(list, left, &mut state);

    let current = &app.startup_apps[app.startup_cursor];
    let state_text = if current.enabled {
        Span::styled("Activada (inicia con Windows)", Style::default().fg(OK).bold())
    } else {
        Span::styled("Desactivada (respaldada)", Style::default().fg(WARN).bold())
    };

    let lines = vec![
        Line::from(Span::styled(current.name.clone(), Style::default().bold())),
        Line::raw(""),
        Line::from(vec![Span::raw("Estado: "), state_text]),
        Line::raw(format!("Ámbito: {}", current.scope.label())),
        Line::raw(""),
        Line::from(Span::styled("Comando:", Style::default().fg(ACCENT).bold())),
        Line::from(Span::styled(current.command.clone(), Style::default().fg(MUTED))),
        Line::raw(""),
        Line::from(Span::styled(
            "100% reversible: al desactivar una app se guarda copia para reactivarla cuando quieras.",
            Style::default().fg(OK),
        )),
    ];

    render_scrollable_paragraph(f, right, "Detalle", lines, app.detail_scroll);
}

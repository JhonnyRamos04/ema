use super::{render_scrollable_paragraph, split_responsive, ACCENT, MUTED, OK, WARN};
use crate::app::{AiStage, App};
use crate::modules::gemini::{self, FOLLOWUP_OPTIONS, MAX_ITERATIONS, PRESET_PROBLEMS};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

pub fn draw_ai(f: &mut Frame, area: Rect, app: &App) {
    let ai_active = gemini::load_api_key().is_some();
    let key_status_text = if ai_active {
        "IA: Activa"
    } else {
        "IA: Offline (F2)"
    };

    // On compact heights when showing an answer, fold the status bar into the answer title
    // to give maximum vertical space to the response text.
    let compact_answer = app.ai_stage == AiStage::ShowAnswer
        && !app.ai_editing_key
        && !app.ai_loading
        && area.height < 22;

    let main_area = if compact_answer {
        area
    } else {
        let [top, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(8)]).areas(area);
        let key_badge = Span::styled(
            key_status_text,
            Style::default().fg(if ai_active { OK } else { WARN }).bold(),
        );
        let iter_badge = Span::styled(
            format!("Turno {}/{}", app.ai_iteration, MAX_ITERATIONS),
            Style::default().fg(ACCENT).bold(),
        );
        let net_badge = match &app.ai_detected_proxy {
            Some(_) => Span::styled("Red: Proxy (auto)", Style::default().fg(ACCENT)),
            None => Span::styled("Red: Directa", Style::default().fg(OK)),
        };
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" "),
                key_badge,
                Span::raw("  |  "),
                net_badge,
                Span::raw("  |  "),
                iter_badge,
            ]))
            .block(titled("Asistente EMA")),
            top,
        );
        rest
    };

    if app.ai_editing_key {
        draw_key_editor(f, main_area, app);
        return;
    }

    if app.ai_loading {
        let lines = vec![Line::from(Span::styled(
            "Consultando a EMA...",
            Style::default().fg(WARN).bold(),
        ))];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Consultando")),
            main_area,
        );
        return;
    }

    match app.ai_stage {
        AiStage::PickProblem => draw_problem_picker(f, main_area, app),
        AiStage::TypeCustom => draw_custom_input(f, main_area, app),
        AiStage::ShowAnswer => draw_answer_and_followup(f, main_area, app),
    }
}

fn draw_key_editor(f: &mut Frame, area: Rect, app: &App) {
    let masked = "*".repeat(app.ai_key_input.chars().count());
    let shown = if masked.is_empty() {
        Span::styled("Pega o escribe tu GEMINI_API_KEY y presiona Enter...", Style::default().fg(MUTED))
    } else {
        Span::styled(format!("{masked}_"), Style::default().fg(WARN).bold())
    };
    let lines = vec![
        Line::raw("Clave local en 'gemini.key'."),
        Line::raw(""),
        Line::from(vec![Span::raw("Clave: "), shown]),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled("Configurar GEMINI_API_KEY")),
        area,
    );
}

fn draw_problem_picker(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 60, 62);
    let tight = left.height < 13;

    let items: Vec<ListItem> = PRESET_PROBLEMS
        .iter()
        .enumerate()
        .map(|(i, (label, _))| {
            if tight {
                ListItem::new(Line::from(Span::styled(
                    format!("{}. {label}", i + 1),
                    Style::default().bold(),
                )))
            } else {
                ListItem::new(vec![
                    Line::from(Span::styled(format!("{}. {label}", i + 1), Style::default().bold())),
                    Line::raw(""),
                ])
            }
        })
        .collect();

    let list = List::new(items)
        .block(titled("¿Qué problema tiene esta PC? (elige 1)"))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.ai_choice));
    f.render_stateful_widget(list, left, &mut state);

    let info = vec![
        Line::raw("Elige un problema o escribe uno propio."),
        Line::raw(""),
        Line::from(Span::styled(
            "Enter: consultar | F2: clave IA",
            Style::default().fg(MUTED),
        )),
    ];
    render_scrollable_paragraph(f, right, "Ayuda", info, app.detail_scroll);
}

fn draw_custom_input(f: &mut Frame, area: Rect, app: &App) {
    let prompt_title = if app.ai_iteration == 0 {
        "Describe brevemente el problema (Enter para enviar)"
    } else {
        "¿Qué error o resultado apareció ahora? (Enter para enviar)"
    };
    let text = if app.ai_input.is_empty() {
        Span::styled(
            "Ej: Al instalar impresora Epson en Win7 sale error 0x0000011b...",
            Style::default().fg(MUTED),
        )
    } else {
        Span::raw(format!("{}_", app.ai_input))
    };
    let lines = vec![
        Line::raw(""),
        Line::from(vec![Span::raw(" > "), text]),
        Line::raw(""),
        Line::from(Span::styled(
            "EMA adjunta automáticamente tu versión de Windows y los últimos fallos del historial.",
            Style::default().fg(MUTED),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled(prompt_title)),
        area,
    );
}

fn draw_answer_and_followup(f: &mut Frame, area: Rect, app: &App) {
    let bottom_h = if app.ai_iteration >= MAX_ITERATIONS {
        4
    } else if area.height < 18 {
        5
    } else {
        6
    };
    let [ans_area, next_area] =
        Layout::vertical([Constraint::Min(6), Constraint::Length(bottom_h)]).areas(area);

    let mut lines = Vec::new();
    if let Some(ans) = &app.ai_answer {
        lines.push(Line::from(vec![
            Span::styled("Fuente: ", Style::default().fg(MUTED)),
            Span::styled(ans.source.clone(), Style::default().fg(OK).bold()),
        ]));
        lines.push(Line::raw(""));
        for raw in ans.body.lines() {
            let style = if raw.trim_start().starts_with("5.") || raw.contains("[REBUSCADA]") {
                Style::default().fg(WARN).bold()
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(raw.to_string(), style)));
        }
    }
    let ans_title = format!("Respuesta EMA ({}/{})", app.ai_iteration, MAX_ITERATIONS);
    render_scrollable_paragraph(f, ans_area, &ans_title, lines, app.detail_scroll);

    if app.ai_iteration >= MAX_ITERATIONS {
        let done_lines = vec![Line::from(Span::styled(
            "Se alcanzó el máximo de 4 iteraciones para esta consulta. Presiona R para nueva consulta o Esc para el menú.",
            Style::default().fg(WARN).bold(),
        ))];
        f.render_widget(
            Paragraph::new(done_lines)
                .wrap(Wrap { trim: false })
                .block(titled("Fin de consulta (4/4)")),
            next_area,
        );
    } else {
        let items: Vec<ListItem> = FOLLOWUP_OPTIONS
            .iter()
            .enumerate()
            .map(|(i, (label, _))| {
                ListItem::new(Line::from(Span::styled(
                    format!("{}. {label}", i + 1),
                    Style::default().bold(),
                )))
            })
            .collect();
        let list = List::new(items)
            .block(titled(&format!(
                "Siguiente paso (iteración {}/{})",
                app.ai_iteration + 1,
                MAX_ITERATIONS
            )))
            .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
            .highlight_symbol("> ");
        let mut state = ListState::default().with_selected(Some(app.ai_choice));
        f.render_stateful_widget(list, next_area, &mut state);
    }
}

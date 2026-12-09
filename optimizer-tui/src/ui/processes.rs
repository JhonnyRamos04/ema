use super::{
    is_compact_width, render_scrollable_paragraph, split_responsive, ACCENT, BAD, MUTED, OK, WARN,
};
use crate::app::{App, ProcessViewMode};
use crate::modules::gemini::KeySource;
use crate::modules::processes::{ProcessEntry, RiskLevel, SignatureState};
use crate::modules::virustotal::{self, VtStatus};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

fn titled(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "))
        .title_style(Style::default().fg(ACCENT).bold())
}

fn risk_color(risk: RiskLevel) -> Color {
    match risk {
        RiskLevel::Malicious => BAD,
        RiskLevel::Suspicious => WARN,
        RiskLevel::Unknown => ACCENT,
        RiskLevel::Clean => OK,
        RiskLevel::Pending | RiskLevel::System => MUTED,
    }
}

fn sig_color(sig: SignatureState) -> Color {
    match sig {
        SignatureState::Signed => OK,
        SignatureState::Unsigned => WARN,
        SignatureState::Invalid => BAD,
        SignatureState::Unavailable => MUTED,
    }
}

fn compact_vt_tag(entry: &ProcessEntry) -> (String, Color) {
    match &entry.vt {
        VtStatus::Checked(r) if r.not_found => ("404".into(), ACCENT),
        VtStatus::Checked(r) if r.malicious > 0 => {
            (format!("{}/{}", r.malicious, r.total_engines), BAD)
        }
        VtStatus::Checked(r) if r.suspicious > 0 => {
            (format!("!{}/{}", r.suspicious, r.total_engines), WARN)
        }
        VtStatus::Checked(r) => (format!("0/{}", r.total_engines), OK),
        VtStatus::Checking => ("VT...".into(), WARN),
        VtStatus::Queued => ("cola".into(), MUTED),
        VtStatus::Error(_) => ("err".into(), BAD),
        VtStatus::SkippedSystem => ("sys".into(), MUTED),
        VtStatus::NotChecked => (format!("{}M", entry.ram_mb), MUTED),
    }
}

pub fn draw_processes(f: &mut Frame, area: Rect, app: &App) {
    let [top, main_area] = Layout::vertical([Constraint::Length(3), Constraint::Min(6)]).areas(area);

    draw_status_bar(f, top, app);

    if app.proc_vt_editing_key {
        draw_vt_key_editor(f, main_area, app);
        return;
    }

    if app.proc_loading {
        let lines = vec![
            Line::from(Span::styled(
                "Enumerando procesos activos, firmas digitales y hashes SHA-256...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                "Solo lectura local (sin enviar ejecutables; las consultas a VirusTotal usan únicamente hashes).",
                Style::default().fg(MUTED),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(titled("Explorador de Procesos")),
            main_area,
        );
        return;
    }

    let visible = app.visible_process_indices();
    let [left_area, right_area] = split_responsive(main_area, 54, 50);
    let compact = is_compact_width(left_area);

    if visible.is_empty() {
        f.render_widget(
            Paragraph::new("No hay procesos que coincidan con el filtro actual. Presiona F para cambiarlo.")
                .wrap(Wrap { trim: false })
                .block(titled("Procesos (0)")),
            left_area,
        );
        render_scrollable_paragraph(
            f,
            right_area,
            "Detalle",
            vec![Line::from(Span::styled(
                "Sin elementos en este filtro.",
                Style::default().fg(MUTED),
            ))],
            0,
        );
        return;
    }

    let selected_pos = app.proc_cursor.min(visible.len() - 1);
    let items: Vec<ListItem> = visible
        .iter()
        .map(|&idx| {
            let p = &app.processes[idx];
            let risk = p.risk_level();
            let indent = if app.proc_view == ProcessViewMode::Tree && p.depth > 0 {
                let pad = "  ".repeat(p.depth.saturating_sub(1).min(3));
                format!("{pad}+- ")
            } else {
                String::new()
            };
            let (tag, tag_color) = compact_vt_tag(p);
            let name_max = if compact { 18 } else { 24 };
            let shown_name: String = p.name.chars().take(name_max).collect();

            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<9} ", risk.badge()),
                    Style::default().fg(risk_color(risk)).bold(),
                ),
                Span::styled(indent, Style::default().fg(MUTED)),
                Span::styled(shown_name, Style::default().bold()),
                Span::styled(format!(" ({}) ", p.pid), Style::default().fg(MUTED)),
                Span::styled(format!("[{tag}]"), Style::default().fg(tag_color).bold()),
            ]))
        })
        .collect();

    let list_title = format!(
        "Procesos ({}) [{}] [{}]",
        visible.len(),
        app.proc_view.label(),
        app.proc_filter.label()
    );
    let list = List::new(items)
        .block(titled(&list_title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(selected_pos));
    f.render_stateful_widget(list, left_area, &mut state);

    let entry = &app.processes[visible[selected_pos]];
    let detail_lines = build_detail_lines(entry, app.proc_confirm_kill);
    let scroll = if app.proc_confirm_kill.is_some() {
        0
    } else {
        app.detail_scroll
    };
    render_scrollable_paragraph(f, right_area, "Detalle del proceso", detail_lines, scroll);
}

fn draw_status_bar(f: &mut Frame, area: Rect, app: &App) {
    let threats = app
        .processes
        .iter()
        .filter(|p| p.risk_level() == RiskLevel::Malicious)
        .count();
    let alerts = app
        .processes
        .iter()
        .filter(|p| p.risk_level() == RiskLevel::Suspicious)
        .count();

    let key_source = virustotal::load_api_key_with_source().map(|(_, s)| s);
    let key_badge = match key_source {
        Some(KeySource::Embedded) => Span::styled("VT activo (integrado)", Style::default().fg(OK).bold()),
        Some(_) => Span::styled("VT activo", Style::default().fg(OK).bold()),
        None => Span::styled("Sin VT Key (F2)", Style::default().fg(WARN).bold()),
    };

    let mut spans = vec![
        Span::raw(" "),
        Span::styled(
            format!("Total: {}", app.processes.len()),
            Style::default().fg(ACCENT).bold(),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("Peligro: {threats}"),
            Style::default().fg(if threats > 0 { BAD } else { OK }).bold(),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("Alertas: {alerts}"),
            Style::default().fg(if alerts > 0 { WARN } else { MUTED }).bold(),
        ),
        Span::raw(" | "),
    ];

    if let Some(status) = &app.proc_vt_status {
        spans.push(Span::styled(
            status.clone(),
            Style::default().fg(if app.proc_vt_running { WARN } else { ACCENT }).bold(),
        ));
    } else {
        spans.push(key_badge);
    }

    f.render_widget(
        Paragraph::new(Line::from(spans)).block(titled("Explorador de Procesos + VirusTotal")),
        area,
    );
}

fn draw_vt_key_editor(f: &mut Frame, area: Rect, app: &App) {
    let masked = "*".repeat(app.proc_vt_key_input.chars().count());
    let shown = if masked.is_empty() {
        Span::styled(
            "Pega o escribe tu VT_API_KEY y presiona Enter...",
            Style::default().fg(MUTED),
        )
    } else {
        Span::styled(format!("{masked}_"), Style::default().fg(WARN).bold())
    };
    let lines = vec![
        Line::raw("Tu clave se guarda localmente en 'virustotal.key' y reemplaza cualquier clave integrada."),
        Line::raw("Solo se envían hashes SHA-256 (nunca se suben tus archivos)."),
        Line::raw(""),
        Line::from(vec![Span::raw("VT API Key: "), shown]),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(titled("Configurar VT_API_KEY")),
        area,
    );
}

fn build_detail_lines(entry: &ProcessEntry, confirm_kill: Option<u32>) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let risk = entry.risk_level();

    if confirm_kill == Some(entry.pid) {
        lines.push(Line::from(Span::styled(
            "CONFIRMAR TERMINACIÓN DE PROCESO",
            Style::default().fg(BAD).bold(),
        )));
        lines.push(Line::from(Span::styled(
            format!("¿Seguro que quieres cerrar '{}' (PID {})?", entry.name, entry.pid),
            Style::default().fg(WARN).bold(),
        )));
        lines.push(Line::from(Span::styled(
            "Enter / S: Terminar proceso  |  Esc / N: Cancelar",
            Style::default().fg(ACCENT).bold(),
        )));
        lines.push(Line::raw(""));
    }

    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", risk.badge()),
            Style::default().fg(risk_color(risk)).bold(),
        ),
        Span::styled(entry.name.clone(), Style::default().fg(ACCENT).bold()),
        Span::raw(format!("  (PID {})", entry.pid)),
    ]));

    let parent_desc = match &entry.parent_name {
        Some(pname) => format!("{pname} (PPID {})", entry.ppid),
        None => format!("PPID {}", entry.ppid),
    };
    lines.push(Line::raw(format!("Padre:   {parent_desc}  |  RAM: {} MB", entry.ram_mb)));
    lines.push(Line::raw(format!(
        "Ruta:    {}",
        entry
            .exe_path
            .as_deref()
            .unwrap_or("<proceso protegido del sistema>")
    )));
    lines.push(Line::from(vec![
        Span::raw("Firma:   "),
        Span::styled(
            entry.signature.label(),
            Style::default().fg(sig_color(entry.signature)).bold(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::raw("SHA-256: "),
        Span::styled(
            entry
                .sha256
                .clone()
                .unwrap_or_else(|| "Pendiente (presiona V o S para calcular)".into()),
            Style::default().fg(MUTED),
        ),
    ]));

    if !entry.heuristic_flags.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Alertas locales:",
            Style::default().fg(WARN).bold(),
        )));
        for flag in &entry.heuristic_flags {
            lines.push(Line::from(Span::styled(
                format!("  ! {flag}"),
                Style::default().fg(WARN),
            )));
        }
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "VirusTotal:",
        Style::default().fg(ACCENT).bold(),
    )));
    match &entry.vt {
        VtStatus::Checked(rep) if rep.not_found => {
            lines.push(Line::from(Span::styled(
                "  Hash no encontrado en VirusTotal (404 / desconocido).",
                Style::default().fg(ACCENT).bold(),
            )));
            if rep.from_cache {
                lines.push(Line::from(Span::styled(
                    "  Fuente: caché local (vt_cache.json)",
                    Style::default().fg(MUTED),
                )));
            }
        }
        VtStatus::Checked(rep) => {
            let det_color = if rep.malicious > 0 {
                BAD
            } else if rep.suspicious > 0 {
                WARN
            } else {
                OK
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "  Detecciones: {}/{} maliciosos | {} sospechosos",
                    rep.malicious, rep.total_engines, rep.suspicious
                ),
                Style::default().fg(det_color).bold(),
            )));
            if let Some(label) = &rep.threat_label {
                lines.push(Line::from(Span::styled(
                    format!("  Amenaza:     {label}"),
                    Style::default().fg(BAD).bold(),
                )));
            }
            if let Some(mname) = &rep.meaningful_name {
                lines.push(Line::raw(format!("  Nombre VT:   {mname}")));
            }
            if let Some(signer) = &rep.signer {
                lines.push(Line::raw(format!("  Firmante VT: {signer}")));
            }
            if rep.from_cache {
                lines.push(Line::from(Span::styled(
                    "  Fuente:      caché local (vt_cache.json)",
                    Style::default().fg(MUTED),
                )));
            }
        }
        VtStatus::Queued => {
            lines.push(Line::from(Span::styled(
                "  En cola de escaneo inteligente...",
                Style::default().fg(MUTED),
            )));
        }
        VtStatus::Checking => {
            lines.push(Line::from(Span::styled(
                "  Consultando hash en VirusTotal...",
                Style::default().fg(WARN).bold(),
            )));
        }
        VtStatus::Error(err) => {
            lines.push(Line::from(Span::styled(
                format!("  Error: {err}"),
                Style::default().fg(BAD),
            )));
        }
        VtStatus::SkippedSystem => {
            lines.push(Line::from(Span::styled(
                "  Omitido: proceso protegido del kernel/sistema.",
                Style::default().fg(MUTED),
            )));
        }
        VtStatus::NotChecked => {
            let msg = if entry.should_smart_scan() {
                "  Pendiente (S: escaneo inteligente | A: todos en paralelo | V: uno)"
            } else {
                "  Binario firmado (A: escanear todos en paralelo | V: consultar uno)"
            };
            lines.push(Line::from(Span::styled(msg, Style::default().fg(MUTED))));
        }
    }

    lines.push(Line::raw(""));
    if entry.is_critical_system {
        lines.push(Line::from(Span::styled(
            "Protegido: proceso crítico de Windows (K deshabilitado).",
            Style::default().fg(MUTED),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Acciones: A todos (4x) | S auto/pausar | V uno | K terminar | G IA",
            Style::default().fg(OK),
        )));
    }

    lines
}

use super::optimizer::live_state_badge;
use super::{is_compact_height, render_scrollable_paragraph, split_responsive, ACCENT, MUTED, OK, WARN};
use crate::app::App;
use crate::modules::network_printers::detected_arch;
use crate::modules::tweaks::{self, Profile};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState};

/// Top-level menu: choose between PC Optimization and Universal Printer Bridge.
pub fn draw_main_menu(f: &mut Frame, area: Rect, app: &App) {
    let [left, right] = split_responsive(area, 48, 58);
    let tight = left.height < 34;

    let menu_entries = [
        ("1. Optimizar esta PC", "Acelera Windows, RAM/HDD y deshacer en 1 clic."),
        ("2. Apps de inicio", "Activa o desactiva programas al arrancar."),
        ("3. Auto Diag + Fallas", "CPU, RAM y errores recientes (48h)."),
        ("4. Salud de Discos (SMART)", "Temperatura, sectores dañados y espacio."),
        ("5. Explorador de Procesos (VT)", "Árbol de procesos, hashes y VirusTotal."),
        ("6. Conectar Impresora de Red", "0x0000011b, drivers universales y red."),
        ("7. Asistente IA (EMA)", "4 soluciones + 1 rebuscada (proxy auto)."),
        ("8. Historial de cambios", "Ver qué se aplicó y deshacer última optimización."),
        ("9. Módulo CORPOSALUD", "Checklist y despliegue Zero-Touch."),
        ("0. Reparación Rápida", "Spooler, Red/DNS, pendrives USB, SFC y DISM."),
        ("C. Clonar Perfil de Oficina", "Guarda y clona proxy, red e impresoras."),
    ];

    let items: Vec<ListItem> = menu_entries
        .iter()
        .enumerate()
        .map(|(i, (title, desc))| {
            if tight {
                ListItem::new(Line::from(Span::styled(*title, Style::default().bold())))
            } else {
                let mut item_lines = vec![
                    Line::from(Span::styled(*title, Style::default().bold())),
                    Line::from(Span::styled(format!("   {desc}"), Style::default().fg(MUTED))),
                ];
                if i + 1 < menu_entries.len() {
                    item_lines.push(Line::raw(""));
                }
                ListItem::new(item_lines)
            }
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" EMA — Menú principal ")
                .title_style(Style::default().fg(ACCENT).bold()),
        )
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.menu_index));
    f.render_stateful_widget(list, left, &mut state);

    let mut lines = vec![
        Line::from(vec![
            Span::raw("Sistema detectado: "),
            Span::styled(app.os.version.label(), Style::default().fg(ACCENT).bold()),
            Span::raw(format!(" ({})", detected_arch())),
        ]),
        Line::raw(""),
    ];

    match app.menu_index {
        0 => {
            lines.push(Line::from(Span::styled(
                "Optimizador seguro en 1 clic",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Crea punto de restauración antes de tocar nada."));
            lines.push(Line::raw("  + Adapta los ajustes a Win 7, 10 u 11."));
            lines.push(Line::raw("  + Bandeja de procesos en vivo mientras aplica."));
        }
        1 => {
            lines.push(Line::from(Span::styled(
                "Gestor reversible de Apps de Inicio",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Muestra programas que arrancan con Windows."));
            lines.push(Line::raw("  + Desactiva con Espacio y aplica con Enter."));
            lines.push(Line::raw("  + Respaldo automático para reactivar cuando quieras."));
        }
        2 => {
            lines.push(Line::from(Span::styled(
                "Auto Diag + Fallas (< 5 segundos)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Inspección de CPU, RAM y salud SMART de discos."));
            lines.push(Line::raw("  + Lee errores críticos del Visor de Eventos (48h)."));
            lines.push(Line::raw("  + Envía las fallas directo a EMA IA con la tecla G."));
        }
        3 => {
            lines.push(Line::from(Span::styled(
                "Salud de Discos y Almacenamiento (SMART)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Temperatura, horas de uso y vida útil SSD."));
            lines.push(Line::raw("  + Sectores reasignados, pendientes e incorregibles."));
            lines.push(Line::raw("  + Espacio libre por partición (C:, D:, etc.)."));
        }
        4 => {
            lines.push(Line::from(Span::styled(
                "Explorador de Procesos + VirusTotal",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Árbol padre/hijo, firmas digitales y alertas locales."));
            lines.push(Line::raw("  + Escaneo automático en paralelo (y tecla A para escanear TODOS)."));
            lines.push(Line::raw("  + Terminación segura (K) y análisis con EMA IA (G)."));
        }
        5 => {
            lines.push(Line::from(Span::styled(
                "Puente Universal de Impresoras",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Prepara PCs Win10/11 servidor (0x0000011b + RPC)."));
            lines.push(Line::raw("  + Conecta clientes Win7 a servidores 32 o 64 bits."));
            lines.push(Line::raw("  + Puerto Local anti-errores y TCP/IP directo."));
        }
        6 => {
            lines.push(Line::from(Span::styled(
                "Asistente Técnico EMA (Gemini + Offline)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Selección simple de problemas (máx. 4 iteraciones)."));
            lines.push(Line::raw("  + 4 soluciones prácticas + 1 solución rebuscada."));
            lines.push(Line::raw("  + Especializado en Win 7, 10 y 11 (con base offline)."));
        }
        7 => {
            lines.push(Line::from(Span::styled(
                "Historial de operaciones",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Registro local en optimizer_history.jsonl."));
            lines.push(Line::raw("  + Fecha, módulo ejecutado y detalle paso a paso."));
            lines.push(Line::raw("  + Útil para auditoría y soporte técnico."));
        }
        8 => {
            lines.push(Line::from(Span::styled(
                "Módulo CORPOSALUD (ADM / RRHH / SALUD)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Checklist automático: .NET 3.5, Oracle 10g, Centura 1.5/2.1, SMB 1.0."));
            lines.push(Line::raw("  + Despliegue Zero-Touch (D) y desinstalación completa (U) con progreso en vivo."));
            lines.push(Line::raw("  + Auto-configura NLS_LANG, OCI32, SMB 1.0 y analiza fallas con EMA IA."));
        }
        9 => {
            lines.push(Line::from(Span::styled(
                "Reparación Rápida de Windows (1 clic)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Limpia trabajos trabados y reinicia la Cola de impresión."));
            lines.push(Line::raw("  + Restablece caché DNS, Winsock y pila TCP/IP."));
            lines.push(Line::raw("  + Desinfecta pendrives USB (archivos ocultos y virus .lnk)."));
            lines.push(Line::raw("  + Ejecuta SFC /scannow y DISM RestoreHealth con progreso en vivo."));
        }
        _ => {
            lines.push(Line::from(Span::styled(
                "Clonar Perfil de Oficina (2 pasos)",
                Style::default().fg(OK).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw("  + Guarda proxy, unidades de red e impresoras en el pendrive."));
            lines.push(Line::raw("  + Aplica la misma configuración en una PC nueva o formateada."));
            lines.push(Line::raw("  + Ahorra 30–40 min por migración sin configurar nada a mano."));
        }
    }

    if !app.can_apply() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "Aviso: no se está ejecutando como administrador.",
            Style::default().fg(WARN).bold(),
        )));
    }

    render_scrollable_paragraph(f, right, "Información", lines, app.detail_scroll);
}

/// Home screen: one decision only — which profile.
pub fn draw_home(f: &mut Frame, area: Rect, app: &App) {
    if app.undo_running {
        let [top, tray] = Layout::vertical([Constraint::Min(6), Constraint::Length(10)]).areas(area);
        let lines = vec![
            Line::from(Span::styled(
                "Revirtiendo última optimización de EMA...",
                Style::default().fg(WARN).bold(),
            )),
            Line::raw(""),
            Line::raw("Restaurando valores originales de registro, servicios y tareas."),
        ];
        render_scrollable_paragraph(f, top, "Deshacer cambios", lines, 0);
        super::optimizer::draw_activity_tray(f, tray, &app.undo_log);
        return;
    }

    let [left, right] = split_responsive(area, 45, 45);
    let tight = is_compact_height(left) || left.height < 15;

    let items: Vec<ListItem> = Profile::ALL
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut title = vec![Span::styled(format!("{}. {}", i + 1, p.title()), Style::default().bold())];
            if *p == Profile::Recommended {
                title.push(Span::styled("  (sugerido)", Style::default().fg(OK)));
            }
            if tight {
                ListItem::new(vec![
                    Line::from(title),
                    Line::from(Span::styled(format!("   {}", p.summary()), Style::default().fg(MUTED))),
                ])
            } else {
                ListItem::new(vec![
                    Line::from(title),
                    Line::from(Span::styled(format!("   {}", p.summary()), Style::default().fg(MUTED))),
                    Line::raw(""),
                ])
            }
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" ¿Qué quieres hacer? ")
                .title_style(Style::default().fg(ACCENT).bold()),
        )
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
    let mut state = ListState::default().with_selected(Some(app.profile_index));
    f.render_stateful_widget(list, left, &mut state);

    let lines = profile_preview_lines(app);
    render_scrollable_paragraph(f, right, app.profile().title(), lines, app.detail_scroll);
}

fn profile_preview_lines(app: &App) -> Vec<Line<'static>> {
    let profile = app.profile();
    let mut lines = Vec::new();

    if app.undo_confirm {
        if let Some(snap) = &app.undo_snapshot {
            lines.push(Line::from(Span::styled(
                "CONFIRMAR DESHACER OPTIMIZACIÓN",
                Style::default().fg(WARN).bold(),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!("Perfil a revertir: {}", snap.summary_line())));
            lines.push(Line::raw(
                "Se restaurarán los valores originales exactos en pocos segundos.",
            ));
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![
                Span::styled(" Enter / S ", Style::default().fg(Color::Black).bg(WARN).bold()),
                Span::raw(" Sí, revertir ahora   "),
                Span::styled(" Esc / N ", Style::default().fg(Color::Black).bg(MUTED)),
                Span::raw(" Cancelar"),
            ]));
            lines.push(Line::raw(""));
        }
    } else if let Some(snap) = &app.undo_snapshot {
        lines.push(Line::from(vec![
            Span::styled("[Z] Deshacer disponible: ", Style::default().fg(OK).bold()),
            Span::styled(snap.summary_line(), Style::default().fg(MUTED)),
        ]));
        lines.push(Line::raw(""));
    }

    if app.tweak_scan_loading {
        lines.push(Line::from(Span::styled(
            "Verificando estado real de optimizaciones en Windows...",
            Style::default().fg(WARN).bold(),
        )));
    } else {
        let (applied, partial, pending) = app.tweak_summary_counts();
        let total = applied + partial + pending;
        if total > 0 {
            let summary_color = if partial == 0 && pending == 0 {
                OK
            } else if applied > 0 {
                WARN
            } else {
                MUTED
            };
            lines.push(Line::from(vec![
                Span::raw("Estado actual en Windows: "),
                Span::styled(
                    format!("{applied}/{total} aplicados"),
                    Style::default().fg(summary_color).bold(),
                ),
                Span::styled(
                    format!(" ({partial} parciales, {pending} pendientes)"),
                    Style::default().fg(MUTED),
                ),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "Antes de cualquier cambio se crea un punto de restauración",
        Style::default().fg(OK).bold(),
    )));
    lines.push(Line::from(Span::styled(
        "para que puedas volver atrás si algo no te convence.",
        Style::default().fg(MUTED),
    )));
    lines.push(Line::raw(""));

    if profile == Profile::Custom {
        lines.push(Line::raw("Verás la lista completa con el estado real"));
        lines.push(Line::raw("[OK] / [PARC] / [PEND] de cada cambio en Windows."));
    } else {
        lines.push(Line::from(Span::styled("Esta opción va a:", Style::default().bold())));
        let selection = tweaks::default_selection(&app.tweaks, profile);
        for (i, (t, on)) in app.tweaks.iter().zip(selection).enumerate() {
            if on {
                let badge = live_state_badge(
                    app.tweak_states.get(i).and_then(|s| s.as_ref()),
                    app.tweak_scan_loading,
                );
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    badge,
                    Span::raw(t.title),
                ]));
            }
        }
    }

    if !app.can_apply() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "No se está ejecutando como administrador: puedes mirar,",
            Style::default().fg(WARN).bold(),
        )));
        lines.push(Line::from(Span::styled(
            "pero para aplicar cambios usa clic derecho > 'Ejecutar como administrador'.",
            Style::default().fg(WARN),
        )));
    }

    lines
}

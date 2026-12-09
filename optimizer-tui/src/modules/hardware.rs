//! Concurrent Hardware & Event Log Diagnostics ("Auto Diag + Fallas").
//!
//! Runs CPU, RAM, Disk/SMART, and 48h Windows Event Log probes in parallel using
//! native Windows tools (`wmic.exe`, `wevtutil.exe`) so it finishes in < 5s on
//! Windows 7 SP1, Windows 10, and Windows 11 (32 & 64 bits) with zero PowerShell.

use crate::utils::registry::system_tool;
use std::process::Command;
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthLevel {
    Ok,
    Warning,
    Critical,
}

impl HealthLevel {
    pub fn badge(&self) -> &'static str {
        match self {
            HealthLevel::Ok => "[ OK ]",
            HealthLevel::Warning => "[AVISO]",
            HealthLevel::Critical => "[FALLA]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiskHealth {
    pub model: String,
    pub size_gb: u64,
    pub status: String,
    pub smart_predict_fail: bool,
    pub serial: String,
}

#[derive(Debug, Clone)]
pub struct EventAlert {
    pub log_name: String,
    pub event_id: String,
    pub source: String,
    pub summary: String,
    pub is_critical: bool,
}

#[derive(Debug, Clone)]
pub struct DiagnosticReport {
    pub cpu_name: String,
    pub cpu_current_mhz: u32,
    pub cpu_max_mhz: u32,
    pub cpu_load_pct: u32,
    pub cpu_throttled: bool,
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub ram_used_pct: u32,
    pub disks: Vec<DiskHealth>,
    pub events: Vec<EventAlert>,
    pub overall: HealthLevel,
    pub highlights: Vec<String>,
}

impl DiagnosticReport {
    /// Produces a compact sanitized summary suitable for EMA's Gemini Assistant.
    pub fn to_ai_prompt(&self) -> String {
        let mut s = format!(
            "Auto-diagnóstico EMA (estado general: {}):\n- CPU: {} ({} / {} MHz, carga {}%{})\n- RAM: {}% usada ({} / {} MB)\n",
            self.overall.badge(),
            self.cpu_name,
            self.cpu_current_mhz,
            self.cpu_max_mhz,
            self.cpu_load_pct,
            if self.cpu_throttled { ", POSIBLE THROTTLING" } else { "" },
            self.ram_used_pct,
            self.ram_used_mb,
            self.ram_total_mb
        );
        if self.disks.is_empty() {
            s.push_str("- Discos: No se pudieron leer vía WMI.\n");
        } else {
            for d in &self.disks {
                s.push_str(&format!(
                    "- Disco: {} ({} GB, estado WMI: {}, SMART alerta: {})\n",
                    d.model,
                    d.size_gb,
                    d.status,
                    if d.smart_predict_fail { "SI" } else { "NO" }
                ));
            }
        }
        if self.events.is_empty() {
            s.push_str("- Errores recientes (48h): Ninguno registrado en System ni Application.\n");
        } else {
            s.push_str("- Errores recientes (48h):\n");
            for ev in self.events.iter().take(5) {
                s.push_str(&format!(
                    "  * [{}] ID {} ({}): {}\n",
                    ev.log_name, ev.event_id, ev.source, ev.summary
                ));
            }
        }
        if self.overall == HealthLevel::Ok {
            s.push_str(
                "No se detectaron fallas automáticas. Explica qué observaste en los valores reales, por qué el diagnóstico dio OK (o si faltó algún dato) y NO inventes errores.",
            );
        } else {
            s.push_str(
                "Analiza SOLO las fallas y avisos reales de este reporte (sin inventar otros). Explica qué notaste y dame 4 soluciones prácticas + 1 solución rebuscada.",
            );
        }
        s
    }
}

/// Runs all hardware and Event Log inspections concurrently.
pub fn run_diagnostics(dry_run: bool) -> DiagnosticReport {
    if dry_run || !cfg!(target_os = "windows") {
        return simulated_report();
    }

    let (cpu, ram, disks, events) = thread::scope(|s| {
        let h_cpu = s.spawn(probe_cpu);
        let h_ram = s.spawn(probe_ram);
        let h_disks = s.spawn(probe_disks);
        let h_events = s.spawn(probe_event_logs);

        (
            h_cpu.join().unwrap_or_default(),
            h_ram.join().unwrap_or((0, 0)),
            h_disks.join().unwrap_or_default(),
            h_events.join().unwrap_or_default(),
        )
    });

    build_report(cpu, ram, disks, events)
}

#[derive(Default)]
struct CpuProbe {
    name: String,
    current_mhz: u32,
    max_mhz: u32,
    load_pct: u32,
}

fn build_report(
    cpu: CpuProbe,
    (ram_total_mb, ram_free_mb): (u64, u64),
    disks: Vec<DiskHealth>,
    events: Vec<EventAlert>,
) -> DiagnosticReport {
    let ram_used_mb = ram_total_mb.saturating_sub(ram_free_mb);
    let ram_used_pct = if ram_total_mb > 0 {
        ((ram_used_mb * 100) / ram_total_mb) as u32
    } else {
        0
    };

    let cpu_throttled =
        cpu.max_mhz > 0 && cpu.current_mhz > 0 && cpu.current_mhz * 100 < cpu.max_mhz * 55 && cpu.load_pct >= 60;

    let mut overall = HealthLevel::Ok;
    let mut highlights = Vec::new();

    if cpu_throttled {
        overall = HealthLevel::Warning;
        highlights.push(format!(
            "CPU limitada en frecuencia ({} MHz de {} MHz): revisar temperatura o plan de energía.",
            cpu.current_mhz, cpu.max_mhz
        ));
    }

    if ram_used_pct >= 90 {
        overall = HealthLevel::Critical;
        highlights.push(format!(
            "RAM al {ram_used_pct}%: el equipo está saturado de memoria."
        ));
    } else if ram_used_pct >= 80 {
        if overall == HealthLevel::Ok {
            overall = HealthLevel::Warning;
        }
        highlights.push(format!(
            "Uso de RAM elevado ({ram_used_pct}%): considera desactivar apps de inicio."
        ));
    }

    for d in &disks {
        if d.smart_predict_fail || !d.status.eq_ignore_ascii_case("ok") {
            overall = HealthLevel::Critical;
            highlights.push(format!(
                "ALERTA DE DISCO ({}): estado '{}' / SMART en riesgo. Haz respaldo urgente.",
                d.model, d.status
            ));
        }
    }

    let crit_events = events.iter().filter(|e| e.is_critical).count();
    if crit_events > 0 {
        overall = HealthLevel::Critical;
        highlights.push(format!(
            "Se detectaron {crit_events} errores críticos en las últimas 48h (BSOD / Disco / Servicio)."
        ));
    } else if !events.is_empty() {
        if overall == HealthLevel::Ok {
            overall = HealthLevel::Warning;
        }
        highlights.push(format!(
            "{} errores recientes registrados en el Visor de Eventos (48h).",
            events.len()
        ));
    }

    if highlights.is_empty() {
        highlights.push("Sin fallas críticas detectadas en CPU, RAM, discos ni eventos (48h).".into());
    }

    DiagnosticReport {
        cpu_name: if cpu.name.is_empty() {
            "Procesador desconocido".into()
        } else {
            cpu.name
        },
        cpu_current_mhz: cpu.current_mhz,
        cpu_max_mhz: cpu.max_mhz,
        cpu_load_pct: cpu.load_pct,
        cpu_throttled,
        ram_total_mb,
        ram_used_mb,
        ram_used_pct,
        disks,
        events,
        overall,
        highlights,
    }
}

fn simulated_report() -> DiagnosticReport {
    let cpu = CpuProbe {
        name: "Intel(R) Core(TM) i5-4590 @ 3.30GHz (Simulado)".into(),
        current_mhz: 2950,
        max_mhz: 3300,
        load_pct: 28,
    };
    let disks = vec![
        DiskHealth {
            model: "KINGSTON SA400S37240G (SSD)".into(),
            size_gb: 240,
            status: "OK".into(),
            smart_predict_fail: false,
            serial: "50026B7783A10001".into(),
        },
        DiskHealth {
            model: "WDC WD5000AAKX-001CA0 (HDD)".into(),
            size_gb: 500,
            status: "OK".into(),
            smart_predict_fail: false,
            serial: "WD-WMAYUM902114".into(),
        },
    ];
    let events = vec![
        EventAlert {
            log_name: "System".into(),
            event_id: "7031".into(),
            source: "Service Control Manager".into(),
            summary: "El servicio Cola de impresión (Spooler) terminó inesperadamente.".into(),
            is_critical: false,
        },
        EventAlert {
            log_name: "System".into(),
            event_id: "51".into(),
            source: "Disk".into(),
            summary: "Error detectado en el dispositivo \\Device\\Harddisk1 durante paginación.".into(),
            is_critical: true,
        },
    ];
    build_report(cpu, (8192, 2450), disks, events)
}

fn run_wmic(args: &[&str]) -> String {
    Command::new(system_tool("wmic.exe"))
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn probe_cpu() -> CpuProbe {
    let out = run_wmic(&[
        "cpu",
        "get",
        "Name,CurrentClockSpeed,MaxClockSpeed,LoadPercentage",
        "/format:list",
    ]);
    let mut cpu = CpuProbe::default();
    for (k, v) in parse_kv_blocks(&out).into_iter().next().unwrap_or_default() {
        match k.as_str() {
            "Name" => cpu.name = v,
            "CurrentClockSpeed" => cpu.current_mhz = v.parse().unwrap_or(0),
            "MaxClockSpeed" => cpu.max_mhz = v.parse().unwrap_or(0),
            "LoadPercentage" => cpu.load_pct = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    cpu
}

fn probe_ram() -> (u64, u64) {
    let out = run_wmic(&[
        "OS",
        "get",
        "TotalVisibleMemorySize,FreePhysicalMemory",
        "/format:list",
    ]);
    let mut total_kb = 0u64;
    let mut free_kb = 0u64;
    for (k, v) in parse_kv_blocks(&out).into_iter().next().unwrap_or_default() {
        match k.as_str() {
            "TotalVisibleMemorySize" => total_kb = v.parse().unwrap_or(0),
            "FreePhysicalMemory" => free_kb = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    (total_kb / 1024, free_kb / 1024)
}

fn probe_disks() -> Vec<DiskHealth> {
    let out = run_wmic(&[
        "diskdrive",
        "get",
        "Model,Size,Status,SerialNumber",
        "/format:list",
    ]);
    let smart_out = run_wmic(&[
        "/namespace:\\\\root\\wmi",
        "path",
        "MSStorageDriver_FailurePredictStatus",
        "get",
        "PredictFailure",
        "/format:list",
    ]);
    let smart_flags: Vec<bool> = parse_kv_blocks(&smart_out)
        .into_iter()
        .map(|block| {
            block
                .into_iter()
                .find(|(k, _)| k == "PredictFailure")
                .map(|(_, v)| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        })
        .collect();

    let mut disks = Vec::new();
    for (i, block) in parse_kv_blocks(&out).into_iter().enumerate() {
        let mut model = String::new();
        let mut size_bytes = 0u64;
        let mut status = "OK".to_string();
        let mut serial = String::new();
        for (k, v) in block {
            match k.as_str() {
                "Model" => model = v,
                "Size" => size_bytes = v.parse().unwrap_or(0),
                "Status" => {
                    if !v.is_empty() {
                        status = v;
                    }
                }
                "SerialNumber" => serial = v,
                _ => {}
            }
        }
        if !model.is_empty() {
            disks.push(DiskHealth {
                model,
                size_gb: size_bytes / 1_000_000_000,
                status,
                smart_predict_fail: smart_flags.get(i).copied().unwrap_or(false),
                serial,
            });
        }
    }
    disks
}

fn probe_event_logs() -> Vec<EventAlert> {
    let mut alerts = Vec::new();
    // 48 hours = 172,800,000 ms. Level=1 (Critical) or Level=2 (Error).
    let query = "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 172800000]]]";
    for log_name in ["System", "Application"] {
        let output = Command::new(system_tool("wevtutil.exe"))
            .args(["qe", log_name, "/c:6", "/rd:true", "/f:text", "/q", query])
            .output()
            .ok();
        if let Some(out) = output.filter(|o| o.status.success()) {
            let text = String::from_utf8_lossy(&out.stdout);
            alerts.extend(parse_wevtutil_text(log_name, &text));
        }
    }
    alerts.truncate(10);
    alerts
}

/// Parses `wmic ... /format:list` output into blocks of `(key, value)` pairs.
pub fn parse_kv_blocks(text: &str) -> Vec<Vec<(String, String)>> {
    let mut blocks = Vec::new();
    let mut current = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            current.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks
}

/// Parses `wevtutil qe ... /f:text` output into compact `EventAlert` items.
pub fn parse_wevtutil_text(log_name: &str, text: &str) -> Vec<EventAlert> {
    let mut alerts = Vec::new();
    let mut event_id = String::new();
    let mut source = String::new();
    let mut summary = String::new();
    let mut in_desc = false;

    let flush = |alerts: &mut Vec<EventAlert>, id: &mut String, src: &mut String, sum: &mut String| {
        if !id.is_empty() {
            let critical = matches!(id.as_str(), "41" | "1001" | "7" | "51" | "55" | "153");
            alerts.push(EventAlert {
                log_name: log_name.to_string(),
                event_id: std::mem::take(id),
                source: if src.is_empty() {
                    "Sistema".into()
                } else {
                    std::mem::take(src)
                },
                summary: if sum.is_empty() {
                    "Error registrado en el Visor de Eventos.".into()
                } else {
                    std::mem::take(sum)
                },
                is_critical: critical,
            });
        }
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("Event[") {
            flush(&mut alerts, &mut event_id, &mut source, &mut summary);
            in_desc = false;
            continue;
        }
        if let Some(v) = line.strip_prefix("Event ID:") {
            event_id = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Source:") {
            source = v.trim().to_string();
        } else if line.starts_with("Description:") {
            in_desc = true;
            let rest = line.trim_start_matches("Description:").trim();
            if !rest.is_empty() {
                summary = rest.chars().take(90).collect();
                in_desc = false;
            }
        } else if in_desc && !line.is_empty() && summary.is_empty() {
            summary = line.chars().take(90).collect();
            in_desc = false;
        }
    }
    flush(&mut alerts, &mut event_id, &mut source, &mut summary);
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wmic_kv_blocks() {
        let sample = "\r\nModel=KINGSTON SSD\r\nSize=240057409536\r\nStatus=OK\r\n\r\nModel=WD HDD\r\nSize=500107862016\r\nStatus=Pred Fail\r\n";
        let blocks = parse_kv_blocks(sample);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0][0], ("Model".into(), "KINGSTON SSD".into()));
        assert_eq!(blocks[1][2], ("Status".into(), "Pred Fail".into()));
    }

    #[test]
    fn parses_wevtutil_events_and_flags_critical_ids() {
        let sample = "\
Event[0]:
  Log Name: System
  Source: Microsoft-Windows-Kernel-Power
  Event ID: 41
  Description:
The system has rebooted without cleanly shutting down first.
";
        let alerts = parse_wevtutil_text("System", sample);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].event_id, "41");
        assert!(alerts[0].is_critical);
    }

    #[test]
    fn dry_run_diagnostics_produces_ai_prompt() {
        let rep = run_diagnostics(true);
        assert!(!rep.disks.is_empty());
        assert!(!rep.events.is_empty());
        assert!(rep.to_ai_prompt().contains("Auto-diagnóstico EMA"));
    }
}

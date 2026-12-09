//! Disk & Storage Health Inspector (SMART attributes + Physical Drives + Logical Partitions).
//!
//! Reads Windows native WMI (`Win32_DiskDrive`, `Win32_LogicalDisk`,
//! `MSStorageDriver_FailurePredictStatus`, `MSStorageDriver_FailurePredictData`)
//! with zero external tools, working across Windows 7 SP1, 10, and 11 (32 & 64 bits).

use crate::modules::hardware::{parse_kv_blocks, HealthLevel};
use crate::utils::registry::{hidden_command, system_tool};
use serde_json::Value;
use std::thread;

#[derive(Debug, Clone, Default)]
pub struct SmartMetrics {
    pub available: bool,
    pub temperature_c: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub ssd_life_pct: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct PhysicalDisk {
    pub model: String,
    pub interface: String,
    pub size_gb: u64,
    pub status: String,
    pub serial: String,
    pub predict_failure: bool,
    pub smart: SmartMetrics,
    pub health: HealthLevel,
    pub verdict: String,
}

#[derive(Debug, Clone)]
pub struct LogicalPartition {
    pub drive: String,
    pub label: String,
    pub fs: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub used_pct: u32,
}

#[derive(Debug, Clone)]
pub struct DiskReport {
    pub disks: Vec<PhysicalDisk>,
    pub partitions: Vec<LogicalPartition>,
}

impl DiskReport {
    /// Produces a compact sanitized summary for EMA's Gemini Assistant.
    pub fn to_ai_prompt(&self) -> String {
        let mut out = String::from("Reporte de salud de discos en EMA:\n");
        let mut has_issues = false;

        if self.disks.is_empty() {
            out.push_str("- Discos físicos: No se pudieron detectar vía WMI.\n");
        } else {
            for d in &self.disks {
                if d.health != HealthLevel::Ok {
                    has_issues = true;
                }
                out.push_str(&format!(
                    "- {} ({} GB, {}, estado WMI: {}, diagnóstico: {})\n",
                    d.model, d.size_gb, d.interface, d.status, d.verdict
                ));
                if d.smart.available {
                    out.push_str(&format!(
                        "  SMART: temp={:?}°C, horas={:?}, reasignados={:?}, pendientes={:?}, incorregibles={:?}, vidaSSD={:?}%\n",
                        d.smart.temperature_c,
                        d.smart.power_on_hours,
                        d.smart.reallocated_sectors,
                        d.smart.pending_sectors,
                        d.smart.uncorrectable_sectors,
                        d.smart.ssd_life_pct
                    ));
                } else {
                    out.push_str(
                        "  SMART: No disponible vía WMI (controlador NVMe/USB no expone atributos SMART detallados).\n",
                    );
                }
            }
        }

        if self.partitions.is_empty() {
            out.push_str("- Particiones: No se detectaron particiones locales.\n");
        } else {
            for p in &self.partitions {
                if p.used_pct >= 85 {
                    has_issues = true;
                }
                out.push_str(&format!(
                    "- Partición {} ({}): {}% usada ({:.1} GB libres de {:.1} GB)\n",
                    p.drive, p.fs, p.used_pct, p.free_gb, p.total_gb
                ));
            }
        }

        if has_issues {
            out.push_str(
                "Analiza SOLO las alertas reales de este reporte (sin inventar fallas en discos sanos). Explica qué notaste y dame 4 soluciones prácticas + 1 solución rebuscada.",
            );
        } else {
            out.push_str(
                "No se detectaron fallas ni saturación en los discos/particiones. Explica qué observaste en los valores reales, aclara si algún disco no expuso SMART por WMI y NO inventes errores.",
            );
        }
        out
    }
}

/// Runs physical disk, SMART, and partition probes concurrently.
pub fn inspect_disks(dry_run: bool) -> DiskReport {
    if dry_run || !cfg!(target_os = "windows") {
        return simulated_disk_report();
    }

    let (disks, partitions) = thread::scope(|s| {
        let h_disks = s.spawn(probe_physical_disks);
        let h_parts = s.spawn(probe_partitions);
        (
            h_disks.join().unwrap_or_default(),
            h_parts.join().unwrap_or_default(),
        )
    });

    DiskReport { disks, partitions }
}

/// Evaluates overall health and plain-Spanish verdict from WMI status + SMART counters.
pub fn evaluate_disk_health(
    status: &str,
    predict_failure: bool,
    smart: &SmartMetrics,
) -> (HealthLevel, String) {
    let reallocated = smart.reallocated_sectors.unwrap_or(0);
    let pending = smart.pending_sectors.unwrap_or(0);
    let uncorrectable = smart.uncorrectable_sectors.unwrap_or(0);
    let temp = smart.temperature_c.unwrap_or(0);
    let ssd_life = smart.ssd_life_pct;

    if predict_failure || !status.eq_ignore_ascii_case("ok") || uncorrectable > 0 {
        return (
            HealthLevel::Critical,
            "CRÍTICO: Riesgo alto de fallo físico. Respalda tus archivos de inmediato.".into(),
        );
    }
    if reallocated > 0 || pending > 0 {
        return (
            HealthLevel::Warning,
            format!(
                "RIESGO: Sectores dañados/pendientes ({reallocated} reasignados, {pending} pendientes). Haz copia de seguridad."
            ),
        );
    }
    if let Some(life) = ssd_life {
        if life <= 10 {
            return (
                HealthLevel::Critical,
                format!("CRÍTICO: Vida útil del SSD muy baja ({life}%). Planifica reemplazo."),
            );
        }
        if life <= 25 {
            return (
                HealthLevel::Warning,
                format!("AVISO: Desgaste avanzado del SSD ({life}% restante)."),
            );
        }
    }
    if temp >= 55 {
        return (
            HealthLevel::Warning,
            format!("AVISO: Temperatura alta ({temp}°C). Revisa ventilación del gabinete."),
        );
    }

    if smart.available {
        (HealthLevel::Ok, "BUENO: Sin sectores dañados ni alertas SMART.".into())
    } else {
        (
            HealthLevel::Ok,
            "OK (WMI): El controlador NVMe/USB no expone atributos SMART detallados.".into(),
        )
    }
}

/// Parses the 512-byte SMART `VendorSpecific` byte array from `MSStorageDriver_FailurePredictData`.
/// Standard ATA SMART layout: 2-byte header followed by up to 30 x 12-byte attribute records.
pub fn parse_smart_vendor_bytes(bytes: &[u8]) -> SmartMetrics {
    let mut m = SmartMetrics::default();
    if bytes.len() < 14 {
        return m;
    }

    let mut offset = 2usize;
    let mut found_any = false;
    while offset + 12 <= bytes.len() {
        let id = bytes[offset];
        if id != 0 {
            found_any = true;
            let value = bytes[offset + 3];
            // 6-byte little-endian raw value (bytes 5..11)
            let raw: u64 = (bytes[offset + 5] as u64)
                | ((bytes[offset + 6] as u64) << 8)
                | ((bytes[offset + 7] as u64) << 16)
                | ((bytes[offset + 8] as u64) << 24)
                | ((bytes[offset + 9] as u64) << 32)
                | ((bytes[offset + 10] as u64) << 40);

            match id {
                0x05 => m.reallocated_sectors = Some(raw & 0xFFFF_FFFF),
                0x09 => m.power_on_hours = Some(raw & 0x00FF_FFFF),
                0x0C => m.power_cycles = Some(raw & 0xFFFF_FFFF),
                0xC2 | 0xBE => {
                    let c = bytes[offset + 5];
                    if (10..=100).contains(&c) && m.temperature_c.is_none() {
                        m.temperature_c = Some(c);
                    }
                }
                0xC5 => m.pending_sectors = Some(raw & 0xFFFF_FFFF),
                0xC6 => m.uncorrectable_sectors = Some(raw & 0xFFFF_FFFF),
                0xE7 | 0xE9 => {
                    if (1..=100).contains(&value) && m.ssd_life_pct.is_none() {
                        m.ssd_life_pct = Some(value);
                    }
                }
                _ => {}
            }
        }
        offset += 12;
    }
    m.available = found_any;
    m
}

/// Parses `VendorSpecific={16,0,5,51,0,100,...}` from WMIC `/format:list`.
pub fn parse_wmic_byte_array(raw: &str) -> Vec<u8> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    trimmed
        .split(',')
        .filter_map(|tok| tok.trim().parse::<u8>().ok())
        .collect()
}

/// Decodes command stdout that may be UTF-8, UTF-16LE (with or without BOM), or lossy ANSI.
pub fn decode_cmd_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    // Heuristic: NUL bytes in odd positions indicate UTF-16LE without BOM (common with wmic).
    let sample_len = bytes.len().min(64);
    let odd_nuls = bytes[..sample_len]
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|&&b| b == 0)
        .count();
    if sample_len >= 4 && odd_nuls * 4 >= sample_len {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).to_string()
}

fn run_wmic(args: &[&str]) -> String {
    hidden_command(system_tool("wmic.exe"))
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| decode_cmd_output(&o.stdout))
        .unwrap_or_default()
}

fn run_powershell(script: &str) -> Option<String> {
    let ps_path = system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
    let full_script = format!(
        "$OutputEncoding = [System.Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; {script}"
    );
    let out = hidden_command(&ps_path)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-Command", &full_script])
        .output()
        .or_else(|_| {
            hidden_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-Command", &full_script])
                .output()
        })
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = decode_cmd_output(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Parses JSON produced by `Get-PhysicalDisk` + `Get-StorageReliabilityCounter` (Win10/11, HDD/SSD/M.2 NVMe).
pub fn parse_ps_physical_disks_json(json_text: &str) -> Vec<PhysicalDisk> {
    let Ok(val) = serde_json::from_str::<Value>(json_text.trim()) else {
        return Vec::new();
    };
    let rows: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut disks = Vec::new();
    for row in rows {
        let model = row["Model"].as_str().unwrap_or("").trim().to_string();
        if model.is_empty() {
            continue;
        }
        let bus = row["Interface"].as_str().unwrap_or("").trim();
        let media = row["MediaType"].as_str().unwrap_or("").trim();
        let interface = match (bus.is_empty(), media.is_empty() || media.eq_ignore_ascii_case("Unspecified")) {
            (false, false) => format!("{bus} ({media})"),
            (false, true) => bus.to_string(),
            (true, false) => media.to_string(),
            (true, true) => "SATA/NVMe".into(),
        };
        let size_bytes = row["Size"].as_u64().unwrap_or(0);
        let raw_status = row["Status"].as_str().unwrap_or("OK").trim();
        let status = if raw_status.eq_ignore_ascii_case("Healthy") || raw_status.is_empty() {
            "OK".to_string()
        } else {
            raw_status.to_string()
        };
        let predict_failure = raw_status.eq_ignore_ascii_case("Unhealthy");
        let serial = row["Serial"].as_str().unwrap_or("").trim().to_string();

        let temp = row["Temp"]
            .as_i64()
            .filter(|&v| (1..=120).contains(&v))
            .map(|v| v as u8);
        let hours = row["Hours"].as_i64().filter(|&v| v >= 0).map(|v| v as u64);
        let wear = row["Wear"].as_i64().filter(|&v| (0..=100).contains(&v));
        let ssd_life_pct = wear.map(|w| 100u8.saturating_sub(w as u8));
        let read_err = row["ReadErr"].as_i64().filter(|&v| v >= 0).map(|v| v as u64);
        let write_err = row["WriteErr"].as_i64().filter(|&v| v >= 0).map(|v| v as u64);
        let uncorr = match (read_err, write_err) {
            (Some(r), Some(w)) => Some(r.saturating_add(w)),
            (Some(r), None) => Some(r),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        };

        let available = temp.is_some() || hours.is_some() || ssd_life_pct.is_some() || uncorr.is_some();
        let smart = SmartMetrics {
            available,
            temperature_c: temp,
            power_on_hours: hours,
            power_cycles: None,
            reallocated_sectors: None,
            pending_sectors: None,
            uncorrectable_sectors: uncorr,
            ssd_life_pct,
        };

        let (health, verdict) = evaluate_disk_health(&status, predict_failure, &smart);
        disks.push(PhysicalDisk {
            model,
            interface,
            size_gb: size_bytes / 1_000_000_000,
            status,
            serial,
            predict_failure,
            smart,
            health,
            verdict,
        });
    }
    disks
}

/// Parses JSON produced by `Get-CimInstance Win32_LogicalDisk` / `Get-WmiObject`.
pub fn parse_ps_partitions_json(json_text: &str) -> Vec<LogicalPartition> {
    let Ok(val) = serde_json::from_str::<Value>(json_text.trim()) else {
        return Vec::new();
    };
    let rows: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut parts = Vec::new();
    for row in rows {
        let drive = row["DeviceID"].as_str().unwrap_or("").trim().to_string();
        let size = row["Size"].as_u64().unwrap_or(0);
        if drive.is_empty() || size == 0 {
            continue;
        }
        let free = row["FreeSpace"].as_u64().unwrap_or(0);
        let label = row["VolumeName"].as_str().unwrap_or("").trim();
        let fs = row["FileSystem"].as_str().unwrap_or("").trim();
        let used = size.saturating_sub(free);
        let used_pct = ((used * 100) / size) as u32;

        parts.push(LogicalPartition {
            drive,
            label: if label.is_empty() { "Sin etiqueta".into() } else { label.to_string() },
            fs: if fs.is_empty() { "NTFS".into() } else { fs.to_string() },
            total_gb: size as f64 / 1_073_741_824.0,
            free_gb: free as f64 / 1_073_741_824.0,
            used_pct,
        });
    }
    parts
}

fn probe_physical_disks_powershell() -> Vec<PhysicalDisk> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @(Get-PhysicalDisk | ForEach-Object {
  $rc = $_ | Get-StorageReliabilityCounter
  [PSCustomObject]@{
    Model = [string]$_.FriendlyName
    Interface = [string]$_.BusType
    MediaType = [string]$_.MediaType
    Size = [uint64]$_.Size
    Status = [string]$_.HealthStatus
    Serial = [string]$_.SerialNumber
    Temp = if ($rc -and $null -ne $rc.Temperature) { [int]$rc.Temperature } else { -1 }
    Hours = if ($rc -and $null -ne $rc.PowerOnHours) { [int64]$rc.PowerOnHours } else { -1 }
    Wear = if ($rc -and $null -ne $rc.Wear) { [int]$rc.Wear } else { -1 }
    ReadErr = if ($rc -and $null -ne $rc.ReadErrorsTotal) { [int64]$rc.ReadErrorsTotal } else { -1 }
    WriteErr = if ($rc -and $null -ne $rc.WriteErrorsTotal) { [int64]$rc.WriteErrorsTotal } else { -1 }
  }
})
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress }
"#;
    if let Some(json) = run_powershell(script) {
        let parsed = parse_ps_physical_disks_json(&json);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    // Secondary PowerShell fallback: Win32_DiskDrive via CIM (works even if Storage module is absent)
    let cim_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @(Get-CimInstance Win32_DiskDrive | ForEach-Object {
  [PSCustomObject]@{
    Model = [string]$_.Model
    Interface = [string]$_.InterfaceType
    MediaType = ''
    Size = [uint64]$_.Size
    Status = [string]$_.Status
    Serial = [string]$_.SerialNumber
    Temp = -1; Hours = -1; Wear = -1; ReadErr = -1; WriteErr = -1
  }
})
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress }
"#;
    if let Some(json) = run_powershell(cim_script) {
        let parsed = parse_ps_physical_disks_json(&json);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    Vec::new()
}

pub fn probe_physical_disks() -> Vec<PhysicalDisk> {
    // 1. Primary on Win10/11: Storage CIM (`Get-PhysicalDisk` + `Get-StorageReliabilityCounter`)
    //    Detects HDD, SATA SSD, and M.2 NVMe + real NVMe temperature/wear/hours without needing wmic.exe.
    let ps_disks = probe_physical_disks_powershell();
    if !ps_disks.is_empty() {
        return ps_disks;
    }

    // 2. Legacy fallback (Windows 7 SP1): WMIC + ATA SMART WMI tables
    let drives_out = run_wmic(&[
        "diskdrive",
        "get",
        "Model,InterfaceType,Size,Status,SerialNumber",
        "/format:list",
    ]);
    let predict_out = run_wmic(&[
        "/namespace:\\\\root\\wmi",
        "path",
        "MSStorageDriver_FailurePredictStatus",
        "get",
        "PredictFailure",
        "/format:list",
    ]);
    let smart_out = run_wmic(&[
        "/namespace:\\\\root\\wmi",
        "path",
        "MSStorageDriver_FailurePredictData",
        "get",
        "VendorSpecific",
        "/format:list",
    ]);

    let predict_flags: Vec<bool> = parse_kv_blocks(&predict_out)
        .into_iter()
        .map(|b| {
            b.into_iter()
                .find(|(k, _)| k == "PredictFailure")
                .map(|(_, v)| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        })
        .collect();

    let smart_list: Vec<SmartMetrics> = parse_kv_blocks(&smart_out)
        .into_iter()
        .map(|b| {
            b.into_iter()
                .find(|(k, _)| k == "VendorSpecific")
                .map(|(_, v)| parse_smart_vendor_bytes(&parse_wmic_byte_array(&v)))
                .unwrap_or_default()
        })
        .collect();

    let mut disks = Vec::new();
    for (i, block) in parse_kv_blocks(&drives_out).into_iter().enumerate() {
        let mut model = String::new();
        let mut interface = String::new();
        let mut size_bytes = 0u64;
        let mut status = "OK".to_string();
        let mut serial = String::new();

        for (k, v) in block {
            match k.as_str() {
                "Model" => model = v,
                "InterfaceType" => interface = v,
                "Size" => size_bytes = v.parse().unwrap_or(0),
                "Status" if !v.is_empty() => status = v,
                "SerialNumber" => serial = v,
                _ => {}
            }
        }
        if model.is_empty() {
            continue;
        }
        let predict_failure = predict_flags.get(i).copied().unwrap_or(false);
        let smart = smart_list.get(i).cloned().unwrap_or_default();
        let (health, verdict) = evaluate_disk_health(&status, predict_failure, &smart);

        disks.push(PhysicalDisk {
            model,
            interface: if interface.is_empty() { "SATA/NVMe".into() } else { interface },
            size_gb: size_bytes / 1_000_000_000,
            status,
            serial,
            predict_failure,
            smart,
            health,
            verdict,
        });
    }
    disks
}

fn probe_partitions() -> Vec<LogicalPartition> {
    // 1. Primary on Win10/11: CIM Win32_LogicalDisk (works even without wmic.exe)
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  [PSCustomObject]@{
    DeviceID = [string]$_.DeviceID
    VolumeName = [string]$_.VolumeName
    FileSystem = [string]$_.FileSystem
    Size = [uint64]$_.Size
    FreeSpace = [uint64]$_.FreeSpace
  }
})
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress }
"#;
    if let Some(json) = run_powershell(ps_script) {
        let parsed = parse_ps_partitions_json(&json);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    // 2. Legacy fallback (Windows 7 SP1): WMIC DriveType=3 -> Local fixed disks
    let out = run_wmic(&[
        "logicaldisk",
        "where",
        "DriveType=3",
        "get",
        "DeviceID,VolumeName,FileSystem,Size,FreeSpace",
        "/format:list",
    ]);
    let mut parts = Vec::new();
    for block in parse_kv_blocks(&out) {
        let mut drive = String::new();
        let mut label = String::new();
        let mut fs = String::new();
        let mut size = 0u64;
        let mut free = 0u64;
        for (k, v) in block {
            match k.as_str() {
                "DeviceID" => drive = v,
                "VolumeName" => label = v,
                "FileSystem" => fs = v,
                "Size" => size = v.parse().unwrap_or(0),
                "FreeSpace" => free = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        if drive.is_empty() || size == 0 {
            continue;
        }
        let used = size.saturating_sub(free);
        let used_pct = ((used * 100) / size) as u32;
        parts.push(LogicalPartition {
            drive,
            label: if label.is_empty() { "Sin etiqueta".into() } else { label },
            fs: if fs.is_empty() { "NTFS".into() } else { fs },
            total_gb: size as f64 / 1_073_741_824.0,
            free_gb: free as f64 / 1_073_741_824.0,
            used_pct,
        });
    }
    parts
}

fn simulated_disk_report() -> DiskReport {
    let smart_ssd = SmartMetrics {
        available: true,
        temperature_c: Some(36),
        power_on_hours: Some(4120),
        power_cycles: Some(680),
        reallocated_sectors: Some(0),
        pending_sectors: Some(0),
        uncorrectable_sectors: Some(0),
        ssd_life_pct: Some(92),
    };
    let (h1, v1) = evaluate_disk_health("OK", false, &smart_ssd);

    let smart_hdd = SmartMetrics {
        available: true,
        temperature_c: Some(43),
        power_on_hours: Some(18450),
        power_cycles: Some(2310),
        reallocated_sectors: Some(4),
        pending_sectors: Some(1),
        uncorrectable_sectors: Some(0),
        ssd_life_pct: None,
    };
    let (h2, v2) = evaluate_disk_health("OK", false, &smart_hdd);

    DiskReport {
        disks: vec![
            PhysicalDisk {
                model: "KINGSTON SA400S37240G (SSD)".into(),
                interface: "SATA".into(),
                size_gb: 240,
                status: "OK".into(),
                serial: "50026B7783A10001".into(),
                predict_failure: false,
                smart: smart_ssd,
                health: h1,
                verdict: v1,
            },
            PhysicalDisk {
                model: "WDC WD5000AAKX-001CA0 (HDD)".into(),
                interface: "SATA".into(),
                size_gb: 500,
                status: "OK".into(),
                serial: "WD-WMAYUM902114".into(),
                predict_failure: false,
                smart: smart_hdd,
                health: h2,
                verdict: v2,
            },
        ],
        partitions: vec![
            LogicalPartition {
                drive: "C:".into(),
                label: "Windows".into(),
                fs: "NTFS".into(),
                total_gb: 223.5,
                free_gb: 48.2,
                used_pct: 78,
            },
            LogicalPartition {
                drive: "D:".into(),
                label: "Datos".into(),
                fs: "NTFS".into(),
                total_gb: 465.7,
                free_gb: 31.0,
                used_pct: 93,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ata_smart_vendor_specific_attributes() {
        let mut buf = vec![0u8; 2 + 12 * 4];
        // Record 0: ID 0x05 (Reallocated = 3)
        buf[2] = 0x05;
        buf[2 + 3] = 99;
        buf[2 + 5] = 3;
        // Record 1: ID 0x09 (Power-On Hours = 1000 = 0x03E8)
        buf[14] = 0x09;
        buf[14 + 5] = 0xE8;
        buf[14 + 6] = 0x03;
        // Record 2: ID 0xC2 (Temperature = 41C)
        buf[26] = 0xC2;
        buf[26 + 5] = 41;
        // Record 3: ID 0xE7 (SSD life = 88%)
        buf[38] = 0xE7;
        buf[38 + 3] = 88;

        let smart = parse_smart_vendor_bytes(&buf);
        assert!(smart.available);
        assert_eq!(smart.reallocated_sectors, Some(3));
        assert_eq!(smart.power_on_hours, Some(1000));
        assert_eq!(smart.temperature_c, Some(41));
        assert_eq!(smart.ssd_life_pct, Some(88));

        let (level, _) = evaluate_disk_health("OK", false, &smart);
        assert_eq!(level, HealthLevel::Warning);
    }

    #[test]
    fn parses_wmic_byte_array_format() {
        let parsed = parse_wmic_byte_array("{16, 0, 5, 51, 255}");
        assert_eq!(parsed, vec![16, 0, 5, 51, 255]);
    }

    #[test]
    fn parses_powershell_nvme_and_hdd_json_single_and_array() {
        let single_nvme = r#"{"Model":"Samsung SSD 980 500GB","Interface":"NVMe","MediaType":"SSD","Size":500107862016,"Status":"Healthy","Serial":"S64DNF0R12345","Temp":42,"Hours":1250,"Wear":6,"ReadErr":0,"WriteErr":0}"#;
        let disks = parse_ps_physical_disks_json(single_nvme);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].interface, "NVMe (SSD)");
        assert_eq!(disks[0].size_gb, 500);
        assert_eq!(disks[0].status, "OK");
        assert_eq!(disks[0].health, HealthLevel::Ok);
        assert_eq!(disks[0].smart.temperature_c, Some(42));
        assert_eq!(disks[0].smart.power_on_hours, Some(1250));
        assert_eq!(disks[0].smart.ssd_life_pct, Some(94));

        let parts_json = r#"[{"DeviceID":"C:","VolumeName":"Windows","FileSystem":"NTFS","Size":500107862016,"FreeSpace":100000000000}]"#;
        let parts = parse_ps_partitions_json(parts_json);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].drive, "C:");
        assert_eq!(parts[0].used_pct, 80);
    }

    #[test]
    fn decodes_utf16le_and_utf8_outputs() {
        assert_eq!(decode_cmd_output(b"Model=NVMe"), "Model=NVMe");
        let utf16_bom = [0xFF, 0xFE, b'O', 0, b'K', 0];
        assert_eq!(decode_cmd_output(&utf16_bom), "OK");
        let utf16_nobom = [b'C', 0, b':', 0, b'=', 0, b'1', 0];
        assert_eq!(decode_cmd_output(&utf16_nobom), "C:=1");
    }
}

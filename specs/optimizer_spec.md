# SYSTEM / PROJECT DIRECTIVE: Windows Universal TUI Optimizer & Diagnostic Tool (Rust)

## 1. Project Overview & Identity
We are building a lightweight, single-binary Terminal User Interface (TUI) utility in **Rust** designed to diagnose, optimize, and troubleshoot Windows workstations across legacy and modern environments (**Windows 7 SP1, Windows 10, and Windows 11**).

The tool replaces heavy GUI suites and runtime-dependent PowerShell scripts with a high-performance native executable targeting environments with strict hardware/resource constraints, isolated offline networks, or legacy systems without modern .NET or PowerShell 5.1+ runtimes.

---

## 2. Core Functional Pillars

### A. Modular OS Optimizer (Fork / Adaptation from APBOptimizer)
- Decouple execution paths based on runtime OS detection (`Win32_OperatingSystem` via WMI/Win32 APIs).
- **Windows 10 / Windows 11 profile:**
  - Modern AppX debloat, modern telemetry disabling, GameDVR, Edge background tasks, telemetry scheduled tasks.
- **Windows 7 profile:**
  - Strict Win32 / Command-line native tweaks (`reg.exe`, `sc.exe`, `dism.exe`).
  - WinSxS cleanup, legacy unnecessary service throttling, Aero optimization for low-end iGPUs, enforcement of TLS 1.2 registry patches (crucial for API/HTTPS connectivity in legacy Windows).
- **Mandatory Safety Pre-check:** Automatic Restore Point or VSS snapshot trigger before applying any registry or system service mutations.

### B. Hardware & Event Diagnostics ("Auto Diag + Fallas")
- Non-blocking, concurrent inspection (< 5s runtime):
  - Storage drive health via SMART attributes (HDD vs SSD detection, reallocated sectors).
  - CPU frequency throttling and RAM physical allocation thresholds.
  - Critical system errors via Windows Event Log (`System` / `Application` event IDs for BSODs, disk I/O errors, crashing services over the last 24–48 hours).
- Local audit log export: Generate structured local JSON / text reports tracking hardware serials, detected faults, and executed modifications.

### C. Network & Printer Bridge
- Direct mitigation for Point & Print and RPC sharing errors (e.g., error `0x0000011b` / `RpcAuthnLevelPrivacyEnabled` registry policy fixes).
- Automated printer connection:
  - Mode 1: UNC shared printer on host/server (`\\server\printer`) with auto-restarting print spooler.
  - Mode 2: Direct TCP/IP network printer port injection.

### D. AI Troubleshooter (Gemini API Integration)
- Context payload construction: Saniitize collected EventLog alerts, hardware specs, and failing service logs (stripping personal data).
- Send minimal JSON payloads to the Gemini API (`gemini-1.5-flash` or similar low-latency model) using an API key stored via local config or environment variable.
- Enforce strict AI output formatting: Exactly 3 actionable root causes and copy-pasteable CLI commands for the technician.
- Offline fallback: Built-in offline knowledge matrix for common administrative/network errors when internet access is down.

---

## 3. Rust Architectural Blueprint & Tech Stack

### Target & Toolchain Requirements
- Primary target: `x86_64-pc-windows-msvc` (with fallback compatibility to `i686-pc-windows-msvc` for legacy 32-bit machines).
- Static linking wherever possible to ensure zero runtime dependencies (`msvcrt` / static C runtime).

### Recommended Crates
- **TUI & Terminal Backend:** `ratatui` + `crossterm` (must ensure legacy console compatibility for Windows 7 ConHost without modern ANSI virtual terminal sequences).
- **System Internals & Windows APIs:** `windows-rs` or `winapi` for direct Win32 calls (registry, service manager, WMI querying).
- **Async Runtime / HTTP:** `tokio` (single-threaded or current-thread runtime to minimize memory footprint) + `reqwest` (with rustls-tls to avoid schannel handshake issues on legacy Windows).
- **Serialization / CLI State:** `serde`, `serde_json`.

### Recommended Workspace Layout
```text
optimizer-tui/
├── Cargo.toml
├── src/
│   ├── main.rs                 # App entry point, terminal init, panic hooks
│   ├── app.rs                  # Core event loop, view router, keybind state
│   ├── ui/                     # Ratatui widgets, views, and themes
│   │   ├── mod.rs
│   │   ├── dashboard.rs        # Summary overview & detected OS
│   │   ├── optimizer.rs        # Tweak checklist & profile selector
│   │   ├── diagnostics.rs      # System health & Event Log viewer
│   │   ├── printers.rs         # Network & printer pairing workflow
│   │   └── ai_assistant.rs     # Gemini response panel & interactive CLI
│   ├── modules/
│   │   ├── mod.rs
│   │   ├── os_detect.rs        # WMI / Win32 OS version resolver
│   │   ├── tweaks/
│   │   │   ├── mod.rs
│   │   │   ├── win7.rs         # Legacy registry/services engine
│   │   │   └── win_modern.rs   # Win 10/11 tweaks
│   │   ├── hardware.rs         # Disk, RAM, CPU SMART checks
│   │   ├── network_printers.rs # RPC fix, print spooler, UNC mapper
│   │   └── gemini.rs           # API client, payload sanitization, fallback DB
│   └── utils/
│       ├── registry.rs         # Safe wrappers around Win32 Registry API
│       └── rollback.rs         # VSS / System Restore point triggers

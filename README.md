# EMA — Optimizador y Asistente Universal de Windows (TUI)

Herramienta portátil de un solo ejecutable en **Rust** para diagnosticar, optimizar y dar soporte a equipos con **Windows 7 SP1, Windows 10 y Windows 11** (32 y 64 bits), pensada para hardware modesto y redes corporativas con proxy.

## Descarga directa (última versión)

> Requiere sesión iniciada en GitHub con acceso a este repositorio privado.

| Paquete | Contenido | Archivo | Descarga |
| --- | --- | --- | --- |
| **Paquete completo (Win 7 + 10 + 11 + CORPOSALUD)** | `ema-win10-11.exe`, `ema-win7.exe` y `corposalud_pkg/` | `ema-windows-bundle.zip` | [Descargar ema-windows-bundle.zip](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-windows-bundle.zip) |

Ver todas las versiones en [GitHub Releases](https://github.com/JhonnyRamos04/ema/releases).

---

## Uso rápido

1. Descargar `ema-windows-bundle.zip` y descomprimirlo completo en el pendrive o carpeta local.
2. Ejecutar el binario correspondiente (`ema-win10-11.exe` o `ema-win7.exe`) con **clic derecho → Ejecutar como administrador**.
3. Navegar con `↑ / ↓`, `Enter`, `PgUp / PgDn` (scroll en ventanas chicas) y `Esc` para volver.

Opciones CLI:

```cmd
ema-win10-11.exe --dry-run            # Modo simulación (no modifica el sistema)
ema-win10-11.exe --simulate-os win7   # Simula perfil Windows 7
ema-win10-11.exe --help               # Muestra ayuda
```

---

## Módulos incluidos

1. **Optimizar esta PC:** perfiles **Recomendado**, **PC Modesta (4 GB / HDD)**, **Básico** y **Personalizado** con punto de restauración nativo previo, **deshacer instantáneo (`Z`)** con respaldo exacto de valores previos, verificación visual en vivo (`[OK]` / `[x/y]` / `[PEND]`), tweaks de RAM y arranque HDD (`SysMain`, `WSearch`, apps UWP en segundo plano, efectos visuales livianos, ahorro de RAM en Edge/Chrome y servicios ociosos), desactivación de clima/widgets (Win 10/11) y parche TLS 1.2 en Win7.
2. **Apps de inicio:** activación/desactivación reversible de programas al arranque en `HKCU`, `HKLM` (64-bit) y `WOW6432Node` (32-bit).
3. **Auto Diag + Fallas:** CPU, RAM, discos y errores críticos del Visor de Eventos (últimas 48h).
4. **Salud de Discos (SMART):** detección de HDD, SATA SSD y M.2 NVMe (temperatura, horas de uso, vida útil SSD y espacio en particiones).
5. **Explorador de Procesos + VirusTotal:** árbol de procesos, firmas digitales, SHA-256 local y consulta paralela de hashes en VirusTotal.
6. **Conectar Impresora de Red:** parches `0x0000011b` / RPC / Point & Print, guardado persistente de credenciales (`cmdkey`), descubrimiento en red (`F3`), selector de drivers universales (`F2`, `.inf` opcional), puerto local UNC, TCP/IP directo y página de prueba (`P`).
7. **Asistente IA (EMA):** soporte técnico con Gemini, detección automática de proxy o conexión directa (WinINET `HKCU`/`HKLM`, WinHTTP y env) y base offline.
8. **Historial de cambios:** auditoría local en `optimizer_history.jsonl` y reversión rápida (`Z`) de la última optimización aplicada.
9. **Módulo CORPOSALUD:** checklist automático (incluyendo DLLs runtime 32-bit), auto-configuración Windows (`A`), despliegue **Zero-Touch (`D`)** en modos **Común (solo faltantes) / Todo / Personalizado** con comparativa en vivo desde `corposalud_pkg/` (`oracle_10g.zip`, Centura 1.5/2.1, DLLs VC++ legacy, `SQL.INI`, `tnsnames.ora`, fuentes, registro, `PATH`, `ociw32.dll`, `SMB 1.0` y `.NET 3.5` opcional) y **desinstalación completa (`U`)** con confirmación previa.
10. **Reparación Rápida (`0`):** limpieza/reinicio de Cola de Impresión, reset de red/DNS/Winsock, **desinfección rápida de pendrives USB** (recupera archivos ocultos y elimina `autorun.inf` y accesos `.lnk` maliciosos), `sfc /scannow` y `DISM /RestoreHealth` en 1 clic con progreso en vivo.
11. **Clonar Perfil de Oficina (`C`):** captura en 1 paso el proxy WinINET, unidades de red mapeadas e impresoras de red en `ema_perfil_oficina.json` (en el pendrive) y clona la misma configuración en un equipo nuevo o formateado.

---

## Compilación desde código fuente

1. Copiar [.env.example](.env.example) a `.env` (ignorado por git) y completar `GEMINI_API_KEY` y/o `VT_API_KEY` si se desea incrustarlas en compilación.
2. Compilar ambos binarios + armar carpeta portátil `dist/ema/`:

```bash
./scripts/build_bundle.sh
```

O compilar manualmente desde `optimizer-tui/`:

```bash
# Windows 10 / 11
cargo zigbuild --release --target i686-pc-windows-gnu

# Windows 7 SP1
cargo +nightly zigbuild --release --target i686-win7-windows-gnu -Z build-std=std,panic_abort

# Tests
cargo test
```

Para opciones de distribución y ejecución remota (SMB, Releases, Cloudflare), ver [specs/remote_execution_options.md](specs/remote_execution_options.md).

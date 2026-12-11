# EMA — Optimizador y Asistente Universal de Windows (TUI)

Herramienta portátil de un solo ejecutable en **Rust** para diagnosticar, optimizar y dar soporte a equipos con **Windows 7 SP1, Windows 10 y Windows 11** (32 y 64 bits), pensada para hardware modesto y redes corporativas con proxy.

## Descarga directa (última versión)

> Requiere sesión iniciada en GitHub con acceso a este repositorio privado.

| Paquete / Sistema | Archivo | Descarga |
| --- | --- | --- |
| **Bundle completo (Win 7 + 10 + 11)** | `ema-windows-bundle.zip` | [Descargar ema-windows-bundle.zip](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-windows-bundle.zip) |
| **Paquete CORPOSALUD Zero-Touch** | `corposalud_pkg.zip` | [Descargar corposalud_pkg.zip](https://github.com/JhonnyRamos04/ema/releases/latest/download/corposalud_pkg.zip) |
| **Windows 10 / 11** (32 y 64 bits) | `ema-win10-11.exe` | [Descargar ema-win10-11.exe](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-win10-11.exe) |
| **Windows 7 SP1** (32 y 64 bits) | `ema-win7.exe` | [Descargar ema-win7.exe](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-win7.exe) |

Ver todas las versiones en [GitHub Releases](https://github.com/JhonnyRamos04/ema/releases).

---

## Uso rápido

1. Descargar `ema-windows-bundle.zip` y descomprimirlo en el pendrive o carpeta local.
2. *(Opcional — CORPOSALUD)* Descargar `corposalud_pkg.zip` y descomprimir la carpeta `corposalud_pkg/` **al lado de `ema-win10-11.exe`**.
3. Ejecutar con **clic derecho → Ejecutar como administrador**.
4. Navegar con `↑ / ↓`, `Enter`, `PgUp / PgDn` (scroll en ventanas chicas) y `Esc` para volver.

Opciones CLI:

```cmd
ema-win10-11.exe --dry-run            # Modo simulación (no modifica el sistema)
ema-win10-11.exe --simulate-os win7   # Simula perfil Windows 7
ema-win10-11.exe --help               # Muestra ayuda
```

---

## Módulos incluidos

1. **Optimizar esta PC:** perfiles Seguro, Recomendado y Personalizado con punto de restauración previo, verificación visual en vivo (`[OK]` / `[x/y]` / `[PEND]`), desactivación de clima/widgets (Win 10/11) y parche TLS 1.2 en Win7.
2. **Apps de inicio:** activación/desactivación reversible de programas al arranque.
3. **Auto Diag + Fallas:** CPU, RAM, discos y errores críticos del Visor de Eventos (últimas 48h).
4. **Salud de Discos (SMART):** detección de HDD, SATA SSD y M.2 NVMe (temperatura, horas de uso, vida útil SSD y espacio en particiones).
5. **Explorador de Procesos + VirusTotal:** árbol de procesos, firmas digitales, SHA-256 local y consulta paralela de hashes en VirusTotal.
6. **Conectar Impresora de Red:** parches `0x0000011b` / RPC / Point & Print, guardado persistente de credenciales (`cmdkey`), descubrimiento en red (`F3`), selector de drivers universales (`F2`, `.inf` opcional), puerto local UNC, TCP/IP directo y página de prueba (`P`).
7. **Asistente IA (EMA):** soporte técnico con Gemini, detección automática de proxy o conexión directa (WinINET `HKCU`/`HKLM`, WinHTTP y env) y base offline.
8. **Historial de cambios:** auditoría local en `optimizer_history.jsonl`.
9. **Módulo CORPOSALUD:** checklist automático, auto-configuración Windows (`A`) y despliegue **Zero-Touch (`D`)** con progreso en vivo desde `corposalud_pkg/` (Oracle 10g silencioso, Centura 1.5/2.1, `SQL.INI`, `tnsnames.ora`, fuentes, registro, `PATH`, `ociw32.dll`, `.NET 3.5` y `SMB 1.0`).
10. **Reparación Rápida (`0`):** limpieza/reinicio de Cola de Impresión, reset de red/DNS/Winsock, `sfc /scannow` y `DISM /RestoreHealth` en 1 clic con progreso en vivo.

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

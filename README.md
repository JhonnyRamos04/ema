# EMA — Optimizador y Asistente Universal de Windows (TUI)

Herramienta portátil de un solo ejecutable en **Rust** para diagnosticar, optimizar y dar soporte a equipos con **Windows 7 SP1, Windows 10 y Windows 11** (32 y 64 bits), pensada para hardware modesto y redes corporativas con proxy.

## Descarga directa (última versión)

> Requiere sesión iniciada en GitHub con acceso a este repositorio privado.

| Sistema | Archivo | Descarga |
| --- | --- | --- |
| **Windows 10 / 11** (32 y 64 bits) | `ema-win10-11.exe` | [Descargar ema-win10-11.exe](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-win10-11.exe) |
| **Windows 7 SP1** (32 y 64 bits) | `ema-win7.exe` | [Descargar ema-win7.exe](https://github.com/JhonnyRamos04/ema/releases/latest/download/ema-win7.exe) |

Ver todas las versiones en [GitHub Releases](https://github.com/JhonnyRamos04/ema/releases).

---

## Uso rápido

1. Descargar el ejecutable correspondiente al sistema operativo.
2. Ejecutar con **clic derecho → Ejecutar como administrador**.
3. Navegar con `↑ / ↓`, `Enter`, `PgUp / PgDn` (scroll en ventanas chicas) y `Esc` para volver.

Opciones CLI:

```cmd
ema-win10-11.exe --dry-run            # Modo simulación (no modifica el sistema)
ema-win10-11.exe --simulate-os win7   # Simula perfil Windows 7
ema-win10-11.exe --help               # Muestra ayuda
```

---

## Módulos incluidos

1. **Optimizar esta PC:** perfiles Seguro, Recomendado y Personalizado con punto de restauración previo (y parche TLS 1.2 en Win7).
2. **Apps de inicio:** activación/desactivación reversible de programas al arranque.
3. **Auto Diag + Fallas:** CPU, RAM, discos y errores críticos del Visor de Eventos (últimas 48h).
4. **Salud de Discos (SMART):** detección de HDD, SATA SSD y M.2 NVMe (temperatura, horas de uso, vida útil SSD y espacio en particiones).
5. **Conectar Impresora de Red:** parches `0x0000011b` / RPC Named Pipes / Point & Print, puerto local UNC y TCP/IP directo.
6. **Asistente IA (EMA):** soporte técnico con Gemini (respeta proxy del sistema Windows automáticamente) y base offline.
7. **Historial de cambios:** auditoría local en `optimizer_history.jsonl`.
8. **Módulo CORPOSALUD:** checklist automático (`.NET 3.5`, Oracle 10g, `NLS_LANG`, Centura 1.5/2.1, `ociw32.dll`, SMB 1.0, regional y red) + auto-configuración en 1 clic.
9. **Explorador de Procesos + VirusTotal:** árbol de procesos, firmas digitales, SHA-256 local y consulta paralela de hashes en VirusTotal.

---

## Compilación desde código fuente

1. Copiar [.env.example](.env.example) a `.env` (ignorado por git) y completar `GEMINI_API_KEY` y/o `VT_API_KEY` si se desea incrustarlas en compilación.
2. Compilar desde `optimizer-tui/`:

```bash
# Windows 10 / 11
cargo zigbuild --release --target i686-pc-windows-gnu

# Windows 7 SP1
cargo +nightly zigbuild --release --target i686-win7-windows-gnu -Z build-std=std,panic_abort

# Tests
cargo test
```

Para opciones de distribución y ejecución remota (SMB, Releases, Cloudflare), ver [specs/remote_execution_options.md](specs/remote_execution_options.md).

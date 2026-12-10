# Opciones de Distribución y Ejecución Remota de EMA (One-Liner)

Este documento resume cómo distribuir y ejecutar `ema-win10-11.exe` y `ema-win7.exe` mediante un comando corto en **CMD** o **PowerShell** sin llevar instalador ni pendrive, considerando PCs detrás de **proxy corporativo** y la protección de las **API Keys incrustadas** (`GEMINI_API_KEY` y `VT_API_KEY`).

---

## Comparativa rápida

| Opción | Costo | Protege API Keys | Funciona detrás de proxy | Compatibilidad Win7 | Complejidad |
| --- | --- | --- | --- | --- | --- |
| **1. Carpeta compartida LAN (SMB)** | Gratis (red interna) | Alta (nunca sale a internet) | Sí (no usa proxy) | Total | Muy baja |
| **2. GitHub Releases (repo privado)** | Gratis (2 GiB/archivo) | Alta (requiere token) | Sí (HTTPS estándar) | Requiere TLS 1.2 | Baja |
| **3. Cloudflare Pages + Function** | Gratis (25 MiB/archivo) | Alta (clave en servidor) | Sí (HTTPS estándar) | Requiere TLS 1.2 | Media |
| **4. Cloudflare R2 + Worker** | Gratis (10 GB / 10M req) | Alta (clave en Worker) | Sí (HTTPS estándar) | Requiere TLS 1.2 | Media |

> **Recomendación general:**
> - Dentro de la institución (red local): **Opción 1 (SMB)** o servidor HTTP interno.
> - Desde cualquier red con internet y proxy: **Opción 3 (Cloudflare Pages con clave)** o **Opción 2 (GitHub Releases privado con token de solo lectura)**.

---

## Regla de seguridad obligatoria

Los ejecutables compilados con `.env` llevan incrustadas `GEMINI_API_KEY` y `VT_API_KEY`.

- **Nunca** subir ejecutables con claves incrustadas a una URL pública abierta (ni a un repo público de GitHub).
- Si se usa un host público en internet: proteger siempre la descarga con clave/token **o** compilar binarios sin claves incrustadas y cargarlas en sitio con `F2`.

---

## Opción 1: Red local (SMB / Carpeta compartida)

Ideal cuando todas las PCs alcanzan un servidor interno (ej. `10.34.0.1`). No depende de internet, proxy ni TLS 1.2 en Windows 7.

### Estructura en el servidor

```text
\\SERVIDOR\soporte\ema\
├── ema.cmd
├── ema-win10-11.exe
└── ema-win7.exe
```

### Script lanzador (`ema.cmd`)

Copia el binario correspondiente a `%TEMP%` antes de ejecutarlo para evitar bloqueos si varias PCs abren EMA al mismo tiempo:

```cmd
@echo off
setlocal
set "SRC=%~dp0"
set "BIN=ema-win10-11.exe"

ver | find "6.1." >nul
if %errorlevel%==0 set "BIN=ema-win7.exe"

copy /Y "%SRC%%BIN%" "%TEMP%\ema.exe" >nul
start "" "%TEMP%\ema.exe"
```

### Cómo ejecutarlo desde cualquier PC (Win7 / 10 / 11)

En `Win + R` o CMD:

```cmd
\\SERVIDOR\soporte\ema\ema.cmd
```

---

## Opción 2: GitHub Releases (repositorio privado `JhonnyRamos04/ema`)

Aprovecha el repositorio privado existente sin crear cuentas nuevas. Límite de **2 GiB por archivo** y tráfico ilimitado.

### Publicación (desde la máquina de compilación)

```bash
gh release create v0.1.0 \
  dist/ema-win10-11.exe \
  dist/ema-win7.exe \
  --title "EMA v0.1.0" \
  --notes "Binarios Windows 7 y Windows 10/11"
```

### Ejecución en Windows 10 / 11 (PowerShell)

Requiere un **Fine-Grained Personal Access Token** con permiso únicamente de `Contents: Read` sobre `JhonnyRamos04/ema`:

```powershell
$t = "GITHUB_TOKEN_SOLO_LECTURA"
$h = @{ Authorization = "Bearer $t"; Accept = "application/vnd.github+json" }
$r = Invoke-RestMethod "https://api.github.com/repos/JhonnyRamos04/ema/releases/latest" -Headers $h
$a = $r.assets | Where-Object { $_.name -eq "ema-win10-11.exe" } | Select-Object -First 1
Invoke-WebRequest $a.url -Headers @{ Authorization = "Bearer $t"; Accept = "application/octet-stream" } -OutFile "$env:TEMP\ema.exe"
& "$env:TEMP\ema.exe"
```

> PowerShell en Windows 10/11 utiliza automáticamente el proxy configurado en Windows.

---

## Opción 3: Cloudflare Pages + Function con clave

Gratis, sin tarjeta de crédito, límite de **25 MiB por archivo** (los ejecutables actuales pesan ~8.1 MB y ~4.7 MB). Permite una URL corta y protegida por una clave propia.

### Arquitectura

```text
proyecto-ema-dist/
├── functions/
│   └── run.js            # Valida ?k=CLAVE y devuelve el script ema.ps1
├── bin/
│   ├── ema-win10-11.exe  # Servido solo si el token/clave coincide
│   └── ema-win7.exe
```

### Flujo de ejecución

1. El técnico ejecuta una sola línea en PowerShell (Win10/11):
   ```powershell
   irm "https://ema-dist.pages.dev/run?k=TU_CLAVE" | iex
   ```
2. La Function verifica `k` contra una variable secreta configurada en Cloudflare Pages (`EMA_DOWNLOAD_KEY`).
3. Si coincide, devuelve un micro-script PowerShell que descarga el binario en `%TEMP%\ema.exe` (usando el proxy del sistema) y lo inicia.
4. Si no coincide, responde `HTTP 403`.

### Comando en Windows 7 (CMD)

En Windows 7, PowerShell 2.0 no incluye `irm` y requiere forzar TLS 1.2 (disponible si el equipo tiene .NET 4.5+ / KB3140245):

```cmd
powershell -Command "[Net.ServicePointManager]::SecurityProtocol=3072;(New-Object Net.WebClient).DownloadFile('https://ema-dist.pages.dev/bin?os=win7&k=TU_CLAVE','%TEMP%\ema.exe')" && %TEMP%\ema.exe
```

> Si el Windows 7 no tiene soporte de TLS 1.2 aún, usar la **Opción 1 (SMB)** o copiar el ejecutable una primera vez para correr el parche TLS 1.2 que ya incluye EMA.

---

## Opción 4: Cloudflare R2 + Worker

Misma experiencia que la Opción 3, pero separando el almacenamiento de los binarios en un bucket R2 (**10 GB gratis**, **10 millones de lecturas/mes**, **0 costo de transferencia**).

- **Cuándo elegirla:** solo si los binarios superan los 25 MiB o si se desea subir nuevos ejecutables sin hacer deploy de Pages.
- **Requisito:** Cloudflare solicita tarjeta para activar R2 (no cobra dentro del plan gratuito).

---

## Checklist antes de implementar

- [ ] Definir si el despliegue será **solo red interna (LAN)** o **por internet**.
- [ ] Confirmar si el proxy institucional permite `github.com` o `*.pages.dev`.
- [ ] Si se aloja en internet, verificar que la descarga esté protegida con clave/token o compilar sin API Keys incrustadas.
- [ ] Validar en un equipo Windows 7 real si soporta TLS 1.2 antes de depender de descargas HTTPS.

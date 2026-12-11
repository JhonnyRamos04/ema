<#
.SYNOPSIS
    Captures a clean, compressed CORPOSALUD Zero-Touch package from a working Windows PC.
.DESCRIPTION
    Exports installed Centura 1.5 / 2.1 directories (without ociw32.dll conflicts),
    Centura registry keys, PATH entries, SQL.INI, tnsnames.ora, and custom fonts into
    a portable `corposalud_pkg` directory ready for EMA automated deployment.
#>

param(
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
    $OutDir = Join-Path $ScriptRoot "corposalud_pkg"
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Write-Step([string]$Msg) {
    Write-Host "[EMA-CAPTURE] $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "  [OK] $Msg" -ForegroundColor Green
}

function Write-Warn([string]$Msg) {
    Write-Host "  [AVISO] $Msg" -ForegroundColor Yellow
}

function Compress-CleanDirectory {
    param(
        [Parameter(Mandatory)][string]$SourceDir,
        [Parameter(Mandatory)][string]$ZipPath,
        [string[]]$ExcludeFileNames = @("ociw32.dll", "oci32.dll")
    )

    if (Test-Path $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }

    $tempStage = Join-Path ([System.IO.Path]::GetTempPath()) ("ema_stage_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempStage -Force | Out-Null

    try {
        # Copy directory tree resiliently so a single AV-quarantined/locked file (e.g. daemon32.exe)
        # never aborts the entire capture.
        $skippedFiles = 0
        $srcRoot = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\')
        Get-ChildItem -LiteralPath $srcRoot -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $rel = $_.FullName.Substring($srcRoot.Length).TrimStart('\')
            $destPath = Join-Path $tempStage $rel
            if ($_.PSIsContainer) {
                New-Item -ItemType Directory -Path $destPath -Force -ErrorAction SilentlyContinue | Out-Null
            } else {
                $parentDir = Split-Path -Parent $destPath
                if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
                    New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction SilentlyContinue | Out-Null
                }
                try {
                    Copy-Item -LiteralPath $_.FullName -Destination $destPath -Force -ErrorAction Stop
                } catch {
                    $skippedFiles++
                    Write-Warn "Omitido (bloqueado/antivirus/no legible): $rel"
                }
            }
        }
        if ($skippedFiles -gt 0) {
            Write-Warn "Total de archivos omitidos en ${SourceDir}: $skippedFiles"
        }

        # Strip conflicting Oracle DLLs from the captured Centura image
        foreach ($badName in $ExcludeFileNames) {
            Get-ChildItem -Path $tempStage -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ieq $badName } |
                ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force
                    Write-Ok "Omitido archivo conflictivo: $($_.Name)"
                }
        }

        [System.IO.Compression.ZipFile]::CreateFromDirectory(
            $tempStage,
            $ZipPath,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $false
        )
    }
    finally {
        if (Test-Path $tempStage) {
            Remove-Item -LiteralPath $tempStage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Export-RegKeyIfExists {
    param(
        [Parameter(Mandatory)][string]$KeyPath,
        [Parameter(Mandatory)][string]$OutFile
    )
    if (-not (Test-Path -LiteralPath "Registry::$KeyPath")) {
        return $false
    }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & reg.exe export $KeyPath $OutFile /y 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "Registro exportado: $KeyPath"
            return $true
        }
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    return $false
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  EMA - Capturador de Paquete CORPOSALUD (Zero-Touch)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$regDir    = Join-Path $OutDir "reg"
$configDir = Join-Path $OutDir "config"
$fontsDir  = Join-Path $OutDir "fonts"
$dllsDir   = Join-Path $OutDir "dlls"
$extrasDir = Join-Path $OutDir "extras"

foreach ($d in @($OutDir, $regDir, $configDir, $fontsDir, $dllsDir, $extrasDir)) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

$manifest = [ordered]@{
    schema_version  = 3
    captured_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    source_machine  = $env:COMPUTERNAME
    oracle_10g      = $null
    centura_15      = $null
    centura_21      = $null
    registry_files  = @()
    config_files    = @()
    runtime_dlls    = @()
    fonts_count     = 0
}

# 0. Capture Oracle 10g Client (pre-installed home, no Java 1.4.2 OUI installer needed!)
$oraCandidates = @(
    "C:\Oracle\product\10.1.0\Client_1",
    "C:\oracle\product\10.1.0\client_1"
)
$oraDir = $oraCandidates | Where-Object { Test-Path (Join-Path $_ "bin\ociw32.dll") } | Select-Object -First 1
if (-not $oraDir) {
    $oraDir = $oraCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ($oraDir) {
    Write-Step "Capturando Oracle 10g Client desde $oraDir ..."
    $zipOra = Join-Path $OutDir "oracle_10g.zip"
    Compress-CleanDirectory -SourceDir $oraDir -ZipPath $zipOra -ExcludeFileNames @()
    $mb = [math]::Round((Get-Item $zipOra).Length / 1MB, 2)
    $manifest.oracle_10g = [ordered]@{
        file       = "oracle_10g.zip"
        target_dir = "C:\Oracle\product\10.1.0\Client_1"
        size_mb    = $mb
        sha256     = Get-FileSha256 $zipOra
    }
    Write-Ok "oracle_10g.zip creado ($mb MB)"
} else {
    Write-Warn "No se encontro Oracle 10g Client en C:\Oracle\product\10.1.0\Client_1 (omitido)."
}

# 1. Capture Centura 1.5
$c15Dir = "C:\Centura"
if (Test-Path $c15Dir) {
    Write-Step "Capturando Centura 1.5 desde $c15Dir ..."
    $zip15 = Join-Path $OutDir "centura_15.zip"
    Compress-CleanDirectory -SourceDir $c15Dir -ZipPath $zip15
    $mb = [math]::Round((Get-Item $zip15).Length / 1MB, 2)
    $manifest.centura_15 = [ordered]@{
        file        = "centura_15.zip"
        target_dir  = "C:\Centura"
        size_mb     = $mb
        sha256      = Get-FileSha256 $zip15
    }
    Write-Ok "centura_15.zip creado ($mb MB)"

    $sqlIni15 = Join-Path $c15Dir "SQL.INI"
    if (Test-Path $sqlIni15) {
        Copy-Item -LiteralPath $sqlIni15 -Destination (Join-Path $configDir "SQL_15.INI") -Force
        $manifest.config_files += "config/SQL_15.INI"
    }
} else {
    Write-Warn "No se encontro Centura 1.5 en $c15Dir (omitido)."
}

# 2. Capture Centura 2.1
$c21Candidates = @("C:\Program Files (x86)\Centura", "C:\Program Files\Centura")
$c21Dir = $c21Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($c21Dir) {
    Write-Step "Capturando Centura 2.1 desde $c21Dir ..."
    $zip21 = Join-Path $OutDir "centura_21.zip"
    Compress-CleanDirectory -SourceDir $c21Dir -ZipPath $zip21
    $mb = [math]::Round((Get-Item $zip21).Length / 1MB, 2)
    $manifest.centura_21 = [ordered]@{
        file        = "centura_21.zip"
        target_dir  = $c21Dir
        size_mb     = $mb
        sha256      = Get-FileSha256 $zip21
    }
    Write-Ok "centura_21.zip creado ($mb MB)"

    $sqlIni21 = Join-Path $c21Dir "SQL.INI"
    if (Test-Path $sqlIni21) {
        Copy-Item -LiteralPath $sqlIni21 -Destination (Join-Path $configDir "SQL_21.INI") -Force
        $manifest.config_files += "config/SQL_21.INI"
    }
} else {
    Write-Warn "No se encontro Centura 2.1 en Program Files (omitido)."
}

# 3. Export Oracle & Centura registry hives
Write-Step "Exportando claves de registro de Oracle y Centura..."
$regTargets = @(
    @{ Key = "HKLM\SOFTWARE\WOW6432Node\ORACLE";  File = "oracle_hklm_wow64.reg" },
    @{ Key = "HKLM\SOFTWARE\ORACLE";              File = "oracle_hklm.reg" },
    @{ Key = "HKLM\SOFTWARE\WOW6432Node\Centura"; File = "centura_hklm_wow64.reg" },
    @{ Key = "HKLM\SOFTWARE\Centura";             File = "centura_hklm.reg" },
    @{ Key = "HKCU\Software\Centura";             File = "centura_hkcu.reg" }
)
foreach ($rt in $regTargets) {
    $dest = Join-Path $regDir $rt.File
    if (Export-RegKeyIfExists -KeyPath $rt.Key -OutFile $dest) {
        $manifest.registry_files += "reg/$($rt.File)"
    }
}

# 4. Export Centura-related PATH entries
Write-Step "Capturando entradas de Centura en PATH..."
$sysPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$centuraPaths = ($sysPath -split ';') | Where-Object { $_ -match 'centura' } | Select-Object -Unique
if ($centuraPaths) {
    $centuraPaths | Set-Content -Path (Join-Path $configDir "centura_paths.txt") -Encoding UTF8
    $manifest.config_files += "config/centura_paths.txt"
    Write-Ok ("PATH capturado: " + ($centuraPaths -join "; "))
} else {
    Write-Warn "No se encontraron rutas de Centura en el PATH del sistema."
}

# 5. Capture tnsnames.ora from Oracle Client
Write-Step "Buscando tnsnames.ora en Oracle 10g Client..."
$tnsCandidates = @(
    "C:\Oracle\product\10.1.0\Client_1\NETWORK\ADMIN\tnsnames.ora",
    "C:\oracle\product\10.1.0\client_1\NETWORK\ADMIN\tnsnames.ora"
)
$tnsPath = $tnsCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($tnsPath) {
    Copy-Item -LiteralPath $tnsPath -Destination (Join-Path $configDir "tnsnames.ora") -Force
    $manifest.config_files += "config/tnsnames.ora"
    Write-Ok "tnsnames.ora copiado desde $tnsPath"
} else {
    Write-Warn "No se encontro tnsnames.ora en C:\Oracle (puedes copiarlo manualmente a config\tnsnames.ora)."
}

# 6. Capture known CORPOSALUD fonts if installed in Windows\Fonts
Write-Step "Buscando fuentes conocidas de CORPOSALUD en C:\Windows\Fonts..."
$knownFonts = @("BOD_CR.TTF", "barcoding.ttf")
$fontsCopied = 0
foreach ($fontName in $knownFonts) {
    $src = Join-Path "C:\Windows\Fonts" $fontName
    if (Test-Path $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $fontsDir $fontName) -Force
        $fontsCopied++
    }
}
$manifest.fonts_count = $fontsCopied
if ($fontsCopied -gt 0) {
    Write-Ok "$fontsCopied fuentes copiadas a fonts\ (puedes agregar otras .ttf de ADMON ahi mismo)."
} else {
    Write-Warn "No se encontraron fuentes conocidas en C:\Windows\Fonts. Copia tus .ttf de ADMON dentro de fonts\."
}

# 6b. Capture 32-bit legacy runtime DLLs required by Centura 1.5 / 2.1
Write-Step "Capturando DLLs de runtime 32-bit (MSVCP50, MSVCP60, CTL3D32, VC++ legacy)..."
$sys32Dir = if (Test-Path "C:\Windows\SysWOW64") { "C:\Windows\SysWOW64" } else { "C:\Windows\System32" }
$dllSearchDirs = @($sys32Dir, "C:\Centura", "C:\Program Files (x86)\Centura", "C:\Program Files\Centura") |
    Where-Object { Test-Path $_ }
$runtimeDllNames = @(
    "msvcp50.dll",
    "msvcp60.dll",
    "msvcrt20.dll",
    "msvcrt40.dll",
    "msvcirt.dll",
    "mfc42.dll",
    "ctl3d32.dll",
    "olepro32.dll",
    "cbtti15.dll"
)
$dllsCopied = 0
foreach ($dllName in $runtimeDllNames) {
    $found = $null
    foreach ($dir in $dllSearchDirs) {
        $candidate = Join-Path $dir $dllName
        if (Test-Path -LiteralPath $candidate) {
            $found = $candidate
            break
        }
    }
    if ($found) {
        Copy-Item -LiteralPath $found -Destination (Join-Path $dllsDir $dllName) -Force
        $manifest.runtime_dlls += "dlls/$dllName"
        $dllsCopied++
        Write-Ok "Capturada $dllName desde $found"
    } else {
        Write-Warn "No se encontro $dllName en las rutas del sistema."
    }
}
Write-Ok "$dllsCopied DLL(s) de runtime copiadas a dlls\."

# 7. Write manifest.json
$manifestPath = Join-Path $OutDir "manifest.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $manifestPath -Encoding UTF8

$totalBytes = (Get-ChildItem -Path $OutDir -Recurse -File | Measure-Object -Property Length -Sum).Sum
$totalMb = [math]::Round($totalBytes / 1MB, 2)

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  CAPTURA COMPLETADA ($totalMb MB en total)" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "Carpeta generada: $OutDir"
Write-Host ""
Write-Host "Siguientes pasos para completar tu paquete Zero-Touch:" -ForegroundColor Yellow
Write-Host "  1. Copia ORACLE10G.iso dentro de: $OutDir"
Write-Host "  2. (Opcional) Copia fuentes .ttf adicionales de ADMON dentro de: $fontsDir"
Write-Host "  3. (Opcional) Copia instaladores de doPDF / Adobe Reader dentro de: $extrasDir"
Write-Host "  4. Lleva la carpeta 'corposalud_pkg' junto a ema-win10-11.exe en tu pendrive."
Write-Host ""

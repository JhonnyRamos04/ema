@echo off
setlocal
title EMA - Capturador de Paquete CORPOSALUD

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [AVISO] Ejecuta este archivo con clic derecho -^> "Ejecutar como administrador"
    echo para asegurar lectura completa de Program Files y Registro.
    echo.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0capture_corposalud_pkg.ps1"
echo.
pause

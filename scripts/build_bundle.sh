#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TUI_DIR="$ROOT_DIR/optimizer-tui"
BUNDLE_DIR="$ROOT_DIR/dist/ema"

echo "[EMA] Building Win10/11 (i686-pc-windows-gnu)..."
(cd "$TUI_DIR" && cargo zigbuild --release --target i686-pc-windows-gnu)

echo "[EMA] Building Win7 SP1 (i686-win7-windows-gnu)..."
(cd "$TUI_DIR" && cargo +nightly zigbuild --release --target i686-win7-windows-gnu -Z build-std=std,panic_abort)

echo "[EMA] Assembling portable bundle in $BUNDLE_DIR ..."
mkdir -p "$BUNDLE_DIR"
cp "$TUI_DIR/target/i686-pc-windows-gnu/release/optimizer-tui.exe" "$ROOT_DIR/dist/ema-win10-11.exe"
cp "$TUI_DIR/target/i686-win7-windows-gnu/release/optimizer-tui.exe" "$ROOT_DIR/dist/ema-win7.exe"
cp "$ROOT_DIR/dist/ema-win10-11.exe" "$BUNDLE_DIR/ema-win10-11.exe"
cp "$ROOT_DIR/dist/ema-win7.exe" "$BUNDLE_DIR/ema-win7.exe"

if [ -d "$ROOT_DIR/corposalud_pkg" ]; then
    rm -rf "$BUNDLE_DIR/corposalud_pkg"
    cp -a "$ROOT_DIR/corposalud_pkg" "$BUNDLE_DIR/corposalud_pkg"
    echo "[EMA] Included corposalud_pkg/ in bundle."
else
    echo "[EMA] WARNING: corposalud_pkg/ not found at $ROOT_DIR/corposalud_pkg (skipped)."
fi

cat > "$BUNDLE_DIR/LEEME.txt" <<'EOF'
EMA - Paquete Portatil (Win 7 / 10 / 11 + CORPOSALUD Zero-Touch)
=================================================================

1. Copia esta carpeta 'ema' completa a tu pendrive.
2. En la PC destino, ejecuta con clic derecho -> "Ejecutar como administrador":
   - ema-win10-11.exe (Windows 10 / 11, 32 o 64 bits)
   - ema-win7.exe     (Windows 7 SP1, 32 o 64 bits)
3. Para instalar Oracle 10g + Centura 1.5/2.1 + configs + fuentes + SMB 1.0:
   - Entra en "9. Modulo CORPOSALUD"
   - Verifica que diga "Paquete Zero-Touch: Oracle 10g ISO + Centura 1.5 + Centura 2.1..."
   - Presiona la tecla D (Desplegar) y espera a que termine.
   - Para revertir/desinstalar el modulo CORPOSALUD completo, presiona U (Desinstalar).
4. Luego conecta a \\10.34.0.1 y crea el acceso directo del sistema en el Escritorio.
EOF

ZIP_PATH="$ROOT_DIR/dist/ema-windows-bundle.zip"
rm -f "$ZIP_PATH"
echo "[EMA] Creating complete archive $ZIP_PATH ..."
(cd "$ROOT_DIR/dist" && zip -qr "$ZIP_PATH" ema)

echo "[EMA] Bundle ready:"
du -sh "$BUNDLE_DIR"
ls -lh "$BUNDLE_DIR" "$ZIP_PATH"

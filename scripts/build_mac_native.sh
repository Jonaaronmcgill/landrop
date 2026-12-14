#!/usr/bin/env bash
# build_mac_native.sh - build a real macOS dist/LanDrop.app (native window via pywebview + PyInstaller,
# menu bar icon via pystray + Pillow). Installs python/requirements.txt into an isolated venv.
# Run this ON the Mac (Intel or Apple Silicon): it builds for the Mac you run it on.
#   ./scripts/build_mac_native.sh                 # native arch
#   UNIVERSAL=1 ./scripts/build_mac_native.sh     # universal2 (needs a universal2 python.org Python)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || { echo "python3 not found. Install it from https://www.python.org/downloads/ (or: brew install python)"; exit 1; }
echo "Using $($PY --version) on $(uname -m)"

# isolated build environment (kept out of the repo by .gitignore)
$PY -m venv build/mac-venv
# shellcheck disable=SC1091
source build/mac-venv/bin/activate
python -m pip install --upgrade pip >/dev/null
python -m pip install -r python/requirements.txt

EXTRA=()
if [ -f assets/landrop.icns ]; then EXTRA+=(--icon "$ROOT/assets/landrop.icns"); fi
# menu-bar icon image used by pystray (the app also draws one with Pillow if it is missing)
if [ -f assets/landrop.png ]; then EXTRA+=(--add-data "$ROOT/assets/landrop.png:."); fi
if [ "${UNIVERSAL:-0}" = "1" ]; then EXTRA+=(--target-arch universal2); fi

python -m PyInstaller --noconfirm --windowed --onedir --name LanDrop \
  --osx-bundle-identifier io.github.landrop.app \
  --hidden-import pystray._darwin --collect-submodules webview \
  --distpath "$ROOT/dist" --workpath "$ROOT/build" --specpath "$ROOT/build" \
  ${EXTRA[@]+"${EXTRA[@]}"} "$ROOT/python/landrop_native.py"

APP="dist/LanDrop.app"
[ -d "$APP" ] || { echo "Build failed: $APP not created"; exit 1; }

# macOS asks permission for local-network access; give it a friendly reason, then re-sign ad hoc.
/usr/libexec/PlistBuddy -c "Add :NSLocalNetworkUsageDescription string LanDrop finds and sends files to other devices on your network." "$APP/Contents/Info.plist" 2>/dev/null || true
codesign --force --deep --sign - "$APP" 2>/dev/null || true

echo ""
echo "SUCCESS: $ROOT/$APP"
echo "Drag it to /Applications. First launch: right-click -> Open (Gatekeeper), and click Allow for incoming connections / local network."
echo "If macOS says the app is damaged:  xattr -dr com.apple.quarantine \"$ROOT/$APP\""

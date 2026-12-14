#!/usr/bin/env bash
# package_release.sh - build every downloadable LanDrop release asset from this source tree.
#   ./scripts/package_release.sh [OUTPUT_DIR]        (default: dist/release)
# Produces:
#   LanDrop.exe, LanDrop-mac-intel, LanDrop-mac-arm64, LanDrop-linux   standalone Go builds
#   LanDrop-Mac-Bundle.zip          both Mac binaries + Start_Mac.command + build_mac_native.sh (builds the
#                                   native LanDrop.app on a Mac) + landrop_native.py + requirements + icons
#   browser-fallback/               browser-based fallback (unzipped) + LanDrop-Browser-Fallback.zip
#   SHA256SUMS.txt, README-RELEASE-ASSETS.txt
# Zips are written deterministically (sorted entries, fixed timestamps), so rebuilding from the same
# source gives the same archives. The native Windows exe / macOS .app must be built on those systems.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="${1:-$ROOT/dist/release}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
VERSION="$(sed -n 's/^const appVersion = "\(.*\)"/\1/p' "$ROOT/go/config.go")"
[ -n "$VERSION" ] || { echo "could not read appVersion from go/config.go"; exit 1; }
echo "Packaging LanDrop v$VERSION into $OUT"

# 1. keep every UI copy + landrop_native.py + browser-fallback/ in sync with go/index.html
python3 "$ROOT/python/tools/build_native.py"

# 2. standalone Go binaries
"$ROOT/scripts/build_go_all.sh" >/dev/null
for f in LanDrop.exe LanDrop-mac-intel LanDrop-mac-arm64 LanDrop-linux; do
  cp "$ROOT/dist/$f" "$OUT/$f"
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# 3. Mac bundle (flat layout)
M="$STAGE/LanDrop-Mac"
mkdir -p "$M/assets"
cp "$ROOT/LICENSE" "$ROOT/scripts/Start_Mac.command" "$M/"
cp "$ROOT/dist/LanDrop-mac-intel" "$ROOT/dist/LanDrop-mac-arm64" "$M/"
cp "$ROOT/python/landrop_native.py" "$ROOT/python/requirements.txt" "$M/"
cp "$ROOT/assets/landrop.icns" "$ROOT/assets/landrop.png" "$M/assets/"
sed -e 's|^# build_mac_native.sh - |# build_mac_native.sh (Mac bundle layout) - |' \
    -e 's|^ROOT="$(cd "$SCRIPT_DIR/.." \&\& pwd)"|ROOT="$SCRIPT_DIR"   # flat bundle layout|' \
    -e 's|-r python/requirements.txt|-r requirements.txt|' \
    -e 's|"$ROOT/python/landrop_native.py"|"$ROOT/landrop_native.py"|' \
    "$ROOT/scripts/build_mac_native.sh" > "$M/build_mac_native.sh"
grep -q 'flat bundle layout' "$M/build_mac_native.sh" || { echo "build_mac_native.sh layout patch failed"; exit 1; }
cat > "$M/README-MAC.txt" <<EOF
LanDrop - Mac bundle (v$VERSION)
=============================
Quick start (no Python needed): double-click Start_Mac.command
  - picks LanDrop-mac-intel or LanDrop-mac-arm64 automatically and opens LanDrop in your browser.
  - If macOS blocks it: right-click Start_Mac.command -> Open,
    or run:  xattr -dr com.apple.quarantine ./Start_Mac.command ./LanDrop-mac-intel ./LanDrop-mac-arm64

Real Mac app with its own window + menu bar icon (needs Python 3 on the Mac, build once):
  ./build_mac_native.sh
  -> dist/LanDrop.app  (drag to Applications; first launch right-click -> Open)
  It installs requirements.txt (pywebview, pystray, Pillow, cryptography, pyinstaller) in an isolated venv.

New in v$VERSION: Quick-Connect QR code, Send to Phone links, Quick Text/Link, folder drag-and-drop,
live MB/s + ETA, resume after Wi-Fi drops, Cancel, trusted devices + optional PIN, custom save folder,
menu bar icon with Launch at Login, notifications (with Mute), optional local HTTPS and saved settings.

Port 45846 busy (e.g. another LanDrop is open)? LanDrop silently uses 45847, 45848 ... and announces it to the other devices.

Phones: scan the Quick-Connect QR code (QR button in the header), or open the address shown in the
LanDrop header (http://<your-lan-ip>:45846) in Safari on the same WiFi. Everything stays on your network.
EOF
chmod 755 "$M/Start_Mac.command" "$M/build_mac_native.sh" "$M/LanDrop-mac-intel" "$M/LanDrop-mac-arm64"

# 4. browser fallback
B="$STAGE/LanDrop-Browser-Fallback"
mkdir -p "$B"
cp "$ROOT/LICENSE" "$ROOT/browser-fallback/README.md" "$ROOT/browser-fallback/index.html" "$ROOT/browser-fallback/landrop.py" \
   "$ROOT/browser-fallback/Start_Browser_Mac.command" "$ROOT/browser-fallback/Start_Browser_Windows.bat" "$B/"
chmod 755 "$B/Start_Browser_Mac.command" "$B/landrop.py"
rm -rf "$OUT/browser-fallback"
cp -R "$B" "$OUT/browser-fallback"

# 5. deterministic zips
python3 - "$STAGE" "$OUT" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
def zipdir(name, zpath):
    root = os.path.join(stage, name)
    entries = []
    for dp, dns, fns in os.walk(root):
        for fn in fns:
            entries.append(os.path.join(dp, fn))
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(entries):
            arc = os.path.relpath(p, stage).replace(os.sep, "/")
            zi = zipfile.ZipInfo(arc, date_time=(2026, 1, 1, 0, 0, 0))
            mode = 0o755 if os.access(p, os.X_OK) else 0o644
            zi.external_attr = (0o100000 | mode) << 16
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as f:
                z.writestr(zi, f.read())
zipdir("LanDrop-Mac", os.path.join(out, "LanDrop-Mac-Bundle.zip"))
zipdir("LanDrop-Browser-Fallback", os.path.join(out, "LanDrop-Browser-Fallback.zip"))
PY

# 6. checksums + notes
( cd "$OUT" && sha256sum LanDrop-mac-intel LanDrop-mac-arm64 LanDrop-linux LanDrop.exe LanDrop-Mac-Bundle.zip LanDrop-Browser-Fallback.zip > SHA256SUMS.txt )
cat > "$OUT/README-RELEASE-ASSETS.txt" <<EOF
LanDrop v$VERSION - GitHub Release assets (prepared, NOT published)
================================================================
Attach these files to the GitHub Release for tag v$VERSION:

  LanDrop-mac-intel              Standalone Go build, macOS Intel (amd64), no Python needed
  LanDrop-mac-arm64              Standalone Go build, macOS Apple Silicon (arm64), no Python needed
  LanDrop-linux                  Standalone Go build, Linux amd64 (also used by the test suite)
  LanDrop.exe                    Standalone Go build, Windows amd64, opens the UI in the browser
  LanDrop-Mac-Bundle.zip         Mac bundle: both Mac binaries + Start_Mac.command + build_mac_native.sh
                                 (builds the native LanDrop.app with menu bar icon on the Mac) +
                                 landrop_native.py + requirements.txt + icons + LICENSE
  browser-fallback/              Browser-based fallback (unzipped copy): landrop.py + index.html UI +
                                 Windows/macOS launchers + README + LICENSE. Needs Python 3.8+ only.
  LanDrop-Browser-Fallback.zip   The same browser-fallback/ contents zipped for download
  SHA256SUMS.txt                 SHA-256 checksums of the downloadable files above

  LanDropNative.exe              NOT YET PRESENT - the native-window Windows app (with tray icon) is built
                                 with PyInstaller, which cannot cross-compile from Linux. Build it ON WINDOWS
                                 from this source tree:
                                     powershell -ExecutionPolicy Bypass -File .\scripts\build_windows_native.ps1
                                 then copy dist\LanDropNative.exe into this folder as the v$VERSION asset.

  LanDrop.app                    Native macOS app: must be built on a Mac with
                                     ./scripts/build_mac_native.sh
                                 then zipped for upload, e.g.
                                     ditto -c -k --keepParent dist/LanDrop.app LanDrop-mac-app.zip

Everything works 100% offline on your local network: no CDNs, no internet services, no accounts.
The Go binaries here were built from go/ with scripts/build_go_all.sh; zips by scripts/package_release.sh.
Nothing has been pushed, tagged or published.
EOF
echo "Done:"
ls -l "$OUT"

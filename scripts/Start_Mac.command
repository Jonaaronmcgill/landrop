#!/bin/bash
# LanDrop for Mac - picks the right standalone binary (Intel vs Apple Silicon). No Python needed.
# Looks for the binaries next to this script, or in ../dist (repo layout).
cd "$(dirname "$0")"

ARCH="$(uname -m)"
# A Terminal running under Rosetta reports x86_64 on Apple Silicon; detect the real hardware.
if [ "$ARCH" = "x86_64" ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then ARCH="arm64"; fi

if [ "$ARCH" = "arm64" ]; then NAME="LanDrop-mac-arm64"; else NAME="LanDrop-mac-intel"; fi

BIN=""
for d in "." "../dist"; do
  if [ -f "$d/$NAME" ]; then BIN="$d/$NAME"; break; fi
done

if [ -z "$BIN" ]; then
  echo "Could not find $NAME next to this script or in ../dist."
  echo "Build it first with:  ./scripts/build_go_all.sh"; read -r -p "Press Enter to close..." _; exit 1
fi
chmod +x "$BIN" 2>/dev/null
xattr -dr com.apple.quarantine "$BIN" 2>/dev/null   # downloaded files are quarantined by Gatekeeper

echo "Starting LanDrop ($ARCH)... close this window or press Ctrl+C to quit."
exec "$BIN" "$@"

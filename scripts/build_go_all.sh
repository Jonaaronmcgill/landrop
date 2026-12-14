#!/usr/bin/env bash
# build_go_all.sh - cross-compile the standalone Go edition of LanDrop (no Python needed to run).
#   ./scripts/build_go_all.sh
# Outputs into dist/:
#   LanDrop.exe          Windows amd64
#   LanDrop-mac-intel    macOS Intel (amd64)
#   LanDrop-mac-arm64    macOS Apple Silicon (arm64)
#   LanDrop-linux        Linux amd64
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST="$ROOT/dist"

command -v go >/dev/null 2>&1 || { echo "Go is not installed. Get it from https://go.dev/dl/"; exit 1; }
mkdir -p "$DIST"
cd "$ROOT/go"

build() { # GOOS GOARCH output
  echo "  -> $3 ($1/$2)"
  CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -ldflags "-s -w" -o "$DIST/$3" .
}

echo "Building standalone LanDrop binaries with $(go version)"
build windows amd64 LanDrop.exe
build darwin  amd64 LanDrop-mac-intel
build darwin  arm64 LanDrop-mac-arm64
build linux   amd64 LanDrop-linux

echo ""
echo "Done. Binaries in $DIST:"
ls -l "$DIST"

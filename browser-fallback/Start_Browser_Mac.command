#!/bin/bash
# LanDrop Browser Fallback launcher for macOS / Linux - needs Python 3 only.
cd "$(dirname "$0")" || exit 1

PY=""
for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
        PY="$c"; break
    fi
done
if [ -z "$PY" ]; then
    echo "Python 3.8 or newer was not found."
    echo "Install it from https://www.python.org/downloads/ (macOS: or run  xcode-select --install)."
    read -r -p "Press Return to close..."
    exit 1
fi

"$PY" landrop.py "$@"
status=$?
if [ $status -ne 0 ]; then
    echo
    echo "LanDrop stopped with an error (code $status)."
    read -r -p "Press Return to close..."
fi

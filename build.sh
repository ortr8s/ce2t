#!/bin/sh
set -eu
cd "$(dirname "$0")"

case "$(uname -s)" in
    Linux) platform=linux ;;
    Darwin) platform=macos ;;
    *) echo "build.sh builds on Linux and macOS; on Windows run build.ps1" >&2; exit 1 ;;
esac

if [ "$platform" = linux ]; then
    # PyInstaller needs objdump and objcopy, staticx objcopy and patchelf. None come from
    # pip, so stop before the build rather than after PyInstaller has run.
    missing=""
    for tool in objdump objcopy patchelf; do
        command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
    done
    if [ -n "$missing" ]; then
        echo "Missing build tools:$missing" >&2
        echo "On Debian or Ubuntu: sudo apt install binutils patchelf" >&2
        exit 1
    fi
fi

[ -d .venv ] || python3 -m venv .venv
python=.venv/bin/python

"$python" -m pip install --quiet -e ".[build]"
"$python" -m PyInstaller --clean --noconfirm ce2t.spec
if [ "$platform" = linux ]; then
    "$python" -m staticx dist/ce2t dist/ce2t-static
    echo "Built dist/ce2t and dist/ce2t-static"
else
    echo "Built dist/ce2t"
fi

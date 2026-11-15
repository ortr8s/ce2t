#!/bin/sh
# Build the single-file Linux binaries: dist/ce2t (needs the build host's glibc or newer)
# and dist/ce2t-static (no libc dependency). staticx needs patchelf on PATH.
set -eu
cd "$(dirname "$0")"

[ -d .venv ] || python3 -m venv .venv
python=.venv/bin/python

"$python" -m pip install --quiet -e ".[build]"
"$python" -m PyInstaller --clean --noconfirm ce2t.spec
"$python" -m staticx dist/ce2t dist/ce2t-static
echo "Built dist/ce2t and dist/ce2t-static"

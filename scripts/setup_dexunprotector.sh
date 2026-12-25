#!/usr/bin/env bash
# Install karjok/dexunprotector into a project-local venv so FSR can unpack
# DexProtector-protected APKs during deep analysis (marker-gated).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VENV="${DEXUNPROTECTOR_VENV:-$ROOT/tools/dexunprotector-venv}"
REPO="${DEXUNPROTECTOR_REPO:-https://github.com/karjok/dexunprotector.git}"

if command -v uv >/dev/null 2>&1 || [ -x "$HOME/.local/bin/uv" ]; then
  UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
  "$UV" venv "$VENV"
  "$UV" pip install --python "$VENV/bin/python" "$REPO"
else
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --upgrade pip
  "$VENV/bin/pip" install "$REPO"
fi

"$VENV/bin/dexunprotector" --version
echo "dexunprotector: $VENV/bin/dexunprotector"

#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
PORT=$(grep -m1 -E '^[[:space:]]+port:' config.yaml 2>/dev/null | awk '{print $2}')
echo "[*] Hannibal -> http://localhost:${PORT:-8000}"
uv run hannibal

#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
echo "[*] Hannibal -> http://localhost:8000"
uv run hannibal

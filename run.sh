#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
PORT=$(grep -m1 -E '^[[:space:]]+port:' config.yaml 2>/dev/null | awk '{print $2}')
echo "[*] Hannibal -> http://localhost:${PORT:-8000}"

# Local-API auth token. The app owns the token contract (path, 0600 perms, encoding)
# and honors a HANNIBAL_API_TOKEN override, so ask it to ensure-or-generate the token
# rather than re-implementing minting here. Only echo the one-shot bootstrap link when
# the token was freshly generated (first run): after that the browser holds the
# year-long hb_auth cookie, so we avoid re-printing the secret to stdout/journald on
# every boot. When the operator pins their own env token, they already have it.
NEW_TOKEN=0
if [ -z "${HANNIBAL_API_TOKEN:-}" ] && [ ! -f data/api_token ]; then NEW_TOKEN=1; fi
TOKEN=$(uv run python -c 'from src.api.auth import ensure_api_token; print(ensure_api_token())')
if [ "$NEW_TOKEN" = "1" ]; then
  echo "[*] First run — open this once to authorize this browser:"
  echo "    http://127.0.0.1:${PORT:-8000}/api/auth/bootstrap?k=${TOKEN}"
else
  echo "[*] Auth on. If this browser isn't authorized yet, open http://127.0.0.1:${PORT:-8000}/"
  echo "    and paste the token from data/api_token (or your HANNIBAL_API_TOKEN)."
fi

uv run hannibal

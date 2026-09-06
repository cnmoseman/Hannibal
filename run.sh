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
BOOT_URL="http://127.0.0.1:${PORT:-8000}/api/auth/bootstrap?k=${TOKEN}"

# True when the API auth kill-switch is off — then there's no gate to bootstrap.
_auth_off() {
  case "$(printf '%s' "${HANNIBAL_API_AUTH:-}" | tr 'A-Z' 'a-z')" in
    off|0|false|no) return 0 ;; *) return 1 ;;
  esac
}

# Open a URL in the operator's default browser, picking the right launcher per platform. Native
# Linux (Kali — the usual HC host) uses xdg-open and only when a desktop session exists; WSL opens
# the Windows browser; macOS uses open. A headless box matches nothing and just no-ops.
_open_url() {
  local url="$1"
  if grep -qi microsoft /proc/version 2>/dev/null; then
    # WSL → Windows default browser. NOTE: `explorer.exe <url>` is UNRELIABLE — launched from a
    # WSL-path CWD it ignores the URL and opens a File Explorer window instead. So prefer wslview,
    # then PowerShell Start-Process (CWD-independent, opens the default browser), then a cmd.exe
    # `start` run from a Windows CWD; bare explorer.exe is only a last resort.
    if command -v wslview >/dev/null 2>&1; then wslview "$url"
    elif command -v powershell.exe >/dev/null 2>&1; then powershell.exe -NoProfile -Command "Start-Process '$url'"
    elif command -v cmd.exe >/dev/null 2>&1; then ( cd /mnt/c 2>/dev/null && cmd.exe /c start "" "$url" )
    else explorer.exe "$url"; fi
  elif command -v xdg-open >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    xdg-open "$url"
  elif command -v open >/dev/null 2>&1; then
    open "$url"
  fi
}

# Auto-open the browser straight to the bootstrap URL so HC lands authenticated with no token
# paste. Default on; opt out with HANNIBAL_NO_OPEN=1 (headless/SSH boxes, or if you keep a tab
# open). Skipped when auth is off (nothing to bootstrap).
WILL_OPEN=0
if [ "${HANNIBAL_NO_OPEN:-}" != "1" ] && ! _auth_off; then WILL_OPEN=1; fi

if [ "$NEW_TOKEN" = "1" ]; then
  echo "[*] First run — authorizing this browser at:"
  echo "    ${BOOT_URL}"
elif [ "$WILL_OPEN" = "1" ]; then
  echo "[*] Auth on. Opening your browser to sign in — if it doesn't, browse to"
  echo "    http://127.0.0.1:${PORT:-8000}/ and paste the token from data/api_token."
else
  echo "[*] Auth on. If this browser isn't authorized yet, open http://127.0.0.1:${PORT:-8000}/"
  echo "    and paste the token from data/api_token (or your HANNIBAL_API_TOKEN)."
fi

# Wait (detached, best-effort) for the server to accept connections, then open the browser. Runs in
# a backgrounded subshell so it never blocks or fails startup; all output is swallowed.
if [ "$WILL_OPEN" = "1" ]; then
  (
    up=0
    for _ in $(seq 1 60); do
      (exec 3<>"/dev/tcp/127.0.0.1/${PORT:-8000}") 2>/dev/null && { up=1; break; }
      sleep 0.5
    done
    # Only open once the server is actually listening — never pop a dead tab if startup failed.
    [ "$up" = 1 ] && { sleep 1; _open_url "$BOOT_URL"; }
  ) >/dev/null 2>&1 &
fi

uv run hannibal

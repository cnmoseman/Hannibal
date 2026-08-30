#!/usr/bin/env bash
# smoke-lead-door.sh — verify the LEAD dashboard door (nginx-lead, published on CP_LEAD_PORT).
# Run it ON the box after deploying nginx-lead. Proves the three properties that must hold:
#
#   1. certless            -> REJECTED (ssl_verify_client on; no app reached)
#   2. an OPERATOR cert     -> REJECTED at the TLS handshake (signed by the operator root, not
#                              the lead CA) — proves the two doors are cryptographically isolated
#   3. the LEAD cert        -> REACHES THE APP (verified by the lead CA; the app then asks for
#                              the lead password with 401 "lead auth required")
#   (4, optional) LEAD cert + correct lead creds -> 2xx (full end-to-end), if LEAD_USER/PASS set.
#
# Probes https://localhost:${CP_LEAD_PORT} — `localhost` is a real server-cert SAN and hairpins
# on the box (do NOT use the public IP here; use CP_SMOKE_HOST to override for a tunnelled probe).
# Exit 0 = PASS, non-zero = FAIL (or setup error).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Read ONLY the keys we need — never `source` the .env (secrets + space-containing values).
LEAD_USER=""; LEAD_PASS=""; PORT="8219"
if [ -f .env ]; then
  while IFS= read -r _l; do
    _l="${_l%$'\r'}"
    case "$_l" in
      CP_LEAD_PORT=*) PORT="${_l#CP_LEAD_PORT=}" ;;
      LEAD_USER=*)    LEAD_USER="${_l#LEAD_USER=}" ;;
      LEAD_PASS=*)    LEAD_PASS="${_l#LEAD_PASS=}" ;;
    esac
  done < .env
  unset _l
fi

HOST="${CP_SMOKE_HOST:-localhost}"
PORT="${CP_SMOKE_PORT:-$PORT}"   # $PORT holds the value parsed from .env (default 8219)
BASE="https://${HOST}:${PORT}"
COMPOSE="docker compose -f docker-compose.yml"
OP="${CP_SMOKE_OPERATOR:-alice}"   # a known-good OPERATOR identity (wrong CA for this door)

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAILED=1; }
FAILED=0
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

echo "== pulling lead + operator certs and the team root out of the stack =="
_read() { $COMPOSE exec -T command-post cat "/certs/$1" > "$TMP/$2" 2>/dev/null && [ -s "$TMP/$2" ]; }
if ! _read root_ca.crt root.crt \
   || ! _read lead.crt lead.crt || ! _read lead.key lead.key \
   || ! _read "${OP}.crt" op.crt || ! _read "${OP}.key" op.key; then
  echo "FAIL  could not read /certs/{root_ca,lead,${OP}}.* from the command-post container." >&2
  echo "      Is the stack up and has cert-init generated the lead CA? Try: $COMPOSE run --rm cert-init" >&2
  exit 2
fi

# "Reached the app" = an HTTP status came back with a body the APP produced (FastAPI renders
# {"detail":"lead auth required"} on the 401, or a dashboard/2xx). A bare nginx rejection or a
# TLS handshake failure yields curl 000 / a 4xx with no app JSON — that is NOT reaching the app.
_reached_app() { # <http_code> <body-file>
  case "$1" in 200|201|204|301|302) return 0 ;; esac
  [ "$1" = "401" ] && grep -qiE '"detail"|lead auth' "$2" 2>/dev/null && return 0
  return 1
}

# ── 1. certless -> rejected (no client cert, ssl_verify_client on). ──
echo "== probe 1: certless (expect rejected, app NOT reached) =="
B1="$TMP/b1"; C1="$(curl -s -o "$B1" -w '%{http_code}' --max-time 15 \
  --cacert "$TMP/root.crt" "$BASE/" 2>/dev/null || echo 000)"
if _reached_app "$C1" "$B1"; then
  fail "certless request REACHED THE APP (HTTP $C1) — the door is not enforcing client certs"
else
  pass "certless request rejected before the app (HTTP/curl '$C1')"
fi

# ── 2. operator cert -> rejected at the handshake (wrong CA for this door). ──
echo "== probe 2: OPERATOR cert '${OP}' (expect TLS handshake REJECTION — cross-door isolation) =="
B2="$TMP/b2"; C2="$(curl -s -o "$B2" -w '%{http_code}' --max-time 15 \
  --cacert "$TMP/root.crt" --cert "$TMP/op.crt" --key "$TMP/op.key" "$BASE/" 2>/dev/null || echo 000)"
if _reached_app "$C2" "$B2"; then
  fail "an OPERATOR cert REACHED THE APP on the lead door (HTTP $C2) — doors are NOT isolated; the lead door trusts the operator CA"
else
  pass "operator cert rejected by the lead door (HTTP/curl '$C2') — the operator CA is not trusted here"
fi

# ── 3. lead cert -> reaches the app (verified by the lead CA). ──
echo "== probe 3: LEAD cert (expect to reach the app: 401 'lead auth required') =="
B3="$TMP/b3"; C3="$(curl -s -o "$B3" -w '%{http_code}' --max-time 15 \
  --cacert "$TMP/root.crt" --cert "$TMP/lead.crt" --key "$TMP/lead.key" "$BASE/" 2>/dev/null || echo 000)"
if _reached_app "$C3" "$B3"; then
  pass "lead cert VERIFIED — request reached the app (HTTP $C3)"
else
  fail "lead cert did NOT reach the app (HTTP/curl '$C3') — the lead CA is not trusted or nginx-lead is down"
fi

# ── 4. (optional) full end-to-end with the real lead password. ──
if [ -n "$LEAD_USER" ] && [ -n "$LEAD_PASS" ]; then
  echo "== probe 4: LEAD cert + lead password (expect 2xx end-to-end) =="
  B4="$TMP/b4"; C4="$(curl -s -o "$B4" -w '%{http_code}' --max-time 15 \
    --cacert "$TMP/root.crt" --cert "$TMP/lead.crt" --key "$TMP/lead.key" \
    -u "${LEAD_USER}:${LEAD_PASS}" "$BASE/" 2>/dev/null || echo 000)"
  case "$C4" in
    200|301|302) pass "authenticated lead reached the dashboard (HTTP $C4)" ;;
    *)           fail "authenticated lead got HTTP '$C4' (expected 2xx/3xx) — check LEAD_USER/LEAD_PASS or the app" ;;
  esac
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "===== LEAD DOOR SMOKE PASS — :${PORT} is lead-cert-only and cryptographically isolated from the operator door ====="
  exit 0
else
  echo "===== LEAD DOOR SMOKE FAIL — investigate before trusting the lead door ====="
  exit 1
fi

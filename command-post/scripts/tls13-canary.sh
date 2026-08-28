#!/usr/bin/env bash
# TLS 1.3 canary — the live re-verify the S6 deferral is waiting on.
#
# The production mTLS door (:8443) is pinned to TLS 1.2 because TLS 1.3 with
# `ssl_verify_client optional` once deferred the client-cert request to
# post-handshake auth on the deployed nginx/OpenSSL image, so nginx 400'd a
# VALID operator. Rather than flip the whole fleet's door and risk an outage,
# nginx also runs a CANARY listener on :8444 that offers TLS 1.2 + 1.3. This
# script proves — against a RUNNING stack — whether a real client cert is
# verified under TLS 1.3 on THIS image:
#
#   1. certless over TLS 1.3            -> must be REJECTED (403): mTLS still holds.
#   2. valid client cert over TLS 1.3   -> must REACH THE APP (not 403): the cert
#                                          was verified during/after the 1.3 handshake.
#
# BOTH pass  => TLS 1.3 client-cert auth works here; it is safe to promote 1.3 to
#               the production :8443 door (ssl_protocols TLSv1.2 TLSv1.3) and retire
#               this canary.
# #2 gives 403 => the post-handshake-auth bug is still present on this image; leave
#                 the production door on TLS 1.2.
#
# Run (stack already up): bash scripts/tls13-canary.sh
# The canary port is published to LOOPBACK by default, so run this ON the box (or
# over an SSH tunnel). Override CANARY_HOST/CANARY_PORT for a remote/tunnelled probe.
# Exit 0 = PASS (safe to promote), non-zero = FAIL (keep 1.2).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[ -f .env ] && set -a && . ./.env && set +a || true

# `localhost` (NOT a bare 127.0.0.1) because we verify the SERVER cert against the team
# root — no `-k`. The CP server leaf carries dNSName SANs `command-post nginx localhost`
# and NO IP SAN, so curl to https://127.0.0.1 would fail hostname verification (000) and
# false-FAIL the canary. `localhost` is a real SAN and still resolves to the loopback-
# published :8444, so the default path works. Override for a remote/tunnelled probe.
CANARY_HOST="${CANARY_HOST:-localhost}"
CANARY_PORT="${CANARY_PORT:-8444}"
BASE="https://${CANARY_HOST}:${CANARY_PORT}"
COMPOSE="docker compose -f docker-compose.yml"
# A client leaf minted by cert-init into the shared /certs volume (alice is trusted +
# enrolled in the demo engagement) — reused here as a known-good operator identity.
OP="${CANARY_OPERATOR:-alice}"

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAILED=1; }
FAILED=0

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

# curl must actually be able to negotiate TLS 1.3 for this probe to mean anything.
if ! curl --help all 2>/dev/null | grep -q -- '--tlsv1.3'; then
  echo "FAIL  this curl has no --tlsv1.3 support; cannot run the canary." >&2
  exit 2
fi

echo "== pulling a known-good client cert (${OP}) + team root out of the stack =="
if ! $COMPOSE exec -T command-post cat "/certs/${OP}.crt" > "$TMP/op.crt" 2>/dev/null \
   || ! $COMPOSE exec -T command-post cat "/certs/${OP}.key" > "$TMP/op.key" 2>/dev/null \
   || ! $COMPOSE exec -T command-post cat "/certs/root_ca.crt" > "$TMP/root.crt" 2>/dev/null \
   || ! [ -s "$TMP/op.crt" ] || ! [ -s "$TMP/op.key" ] || ! [ -s "$TMP/root.crt" ]; then
  echo "FAIL  could not read /certs/${OP}.{crt,key} + root_ca.crt from the command-post" >&2
  echo "      container. Is the stack up? Try: $COMPOSE up -d --build" >&2
  exit 2
fi

# ── 1. certless over TLS 1.3 -> must be rejected (403). Confirms the canary door
#       still ENFORCES mTLS; it is not an open TLS-1.3 bypass. ──────────────────
echo "== probe 1: certless over TLS 1.3 (expect 403) =="
C1="$(curl -s -o /dev/null -w '%{http_code} %{ssl_version}' --max-time 15 \
  --tlsv1.3 --tls-max 1.3 --cacert "$TMP/root.crt" \
  "$BASE/v1/pull" 2>/dev/null || echo '000 -')"
CODE1="${C1%% *}"; VER1="${C1##* }"
if [ "$CODE1" = "403" ]; then
  pass "certless push rejected under TLS 1.3 (403, negotiated ${VER1})"
else
  fail "certless push got HTTP/curl '$CODE1' (ver ${VER1}); expected 403 — mTLS enforcement?"
fi

# ── 2. valid client cert over TLS 1.3 -> must REACH THE APP (not 403). If the
#       cert is verified, nginx forwards the identity and the app's authz runs, so the
#       response carries an app JSON body (2xx {"events":..}, or {"error":".."} — e.g.
#       'engagement_id required' when trusted, or 'untrusted client certificate' when the
#       leaf's fingerprint isn't in trust.json). ANY app JSON body proves nginx verified +
#       forwarded the cert under TLS 1.3. The bug-persists signal is the OTHER 403: nginx's
#       own `return 403` (an HTML page, no JSON) — the cert was never verified. So we key
#       on "did an app JSON body come back?", NOT on the status code — a 403 alone is
#       ambiguous (nginx-unverified vs app-untrusted), and they must not be conflated. ─
echo "== probe 2: valid ${OP} client cert over TLS 1.3 (expect to reach the app, not 403) =="
BODY="$TMP/resp.json"
C2="$(curl -s -o "$BODY" -w '%{http_code} %{ssl_version}' --max-time 15 \
  --tlsv1.3 --tls-max 1.3 --cacert "$TMP/root.crt" \
  --cert "$TMP/op.crt" --key "$TMP/op.key" \
  "$BASE/v1/pull" 2>/dev/null || echo '000 -')"
CODE2="${C2%% *}"; VER2="${C2##* }"
# Reached the app iff the body is an app JSON response (any of these keys). This is what
# separates an app-layer 403 (cert verified + forwarded, just untrusted) from nginx's own
# HTML 403 (cert never verified) — see the comment above.
REACHED_APP=0
grep -qE '"(error|events|count|next_cursor)"' "$BODY" 2>/dev/null && REACHED_APP=1
case "$CODE2" in 200|201|204) REACHED_APP=1 ;; esac
if [ "$VER2" != "TLSv1.3" ]; then
  fail "handshake did NOT negotiate TLS 1.3 (got '${VER2}', code $CODE2) — canary inconclusive"
elif [ "$REACHED_APP" = "1" ]; then
  pass "client cert VERIFIED under TLS 1.3 — request reached the app (HTTP $CODE2, ${VER2}); nginx handled 1.3 client-cert auth"
elif [ "$CODE2" = "403" ]; then
  fail "nginx did NOT verify the client cert under TLS 1.3 (bare 403, no app body) — the post-handshake-auth bug persists on this image; keep the production door on TLS 1.2"
else
  fail "inconclusive: HTTP '$CODE2' (ver ${VER2}) with no app JSON body; expected a 2xx or an app {\"error\":..} response"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "===== TLS 1.3 CANARY PASS — safe to promote TLSv1.3 to the production :8443 door ====="
  exit 0
else
  echo "===== TLS 1.3 CANARY FAIL — leave the production :8443 door pinned to TLS 1.2 ====="
  exit 1
fi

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
# Pick up ONLY the canary's own overrides from .env — never `source` the whole file.
# The compose .env holds secrets (LEAD_PASS, CP_PROXY_SECRET, …) and unquoted values with
# spaces (e.g. CA_NAME=Foo Bar CA); sourcing it with `set -a` would export every secret
# into this script's environment AND run a space-containing value as a command. So we read
# line by line and export only the CANARY_*/CP_CANARY* keys, quoting the whole KEY=VALUE so
# spaces stay in the value and nothing is executed.
if [ -f .env ]; then
  while IFS= read -r _envline; do
    case "$_envline" in
      CANARY_*=*|CP_CANARY*=*) export "$_envline" ;;
    esac
  done < .env
  unset _envline
fi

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

# curl must support BOTH flags we rely on: --tlsv1.3 (min = 1.3) AND --tls-max 1.3 (max =
# 1.3, added in 7.54). Without --tls-max, curl would abort every probe on the unknown
# option -> code 000 -> a false FAIL that looks like an image defect. `--help all` itself
# is 7.73+, so fall back to `--help` (and, failing that, a version floor) rather than
# reporting "no TLS 1.3" for a curl that actually has it.
_curlhelp="$(curl --help all 2>/dev/null || curl --help 2>/dev/null || true)"
if ! printf '%s' "$_curlhelp" | grep -q -- '--tlsv1.3' \
   || ! printf '%s' "$_curlhelp" | grep -q -- '--tls-max'; then
  echo "FAIL  this curl lacks --tlsv1.3 and/or --tls-max (need curl >= 7.54); cannot run the canary." >&2
  exit 2
fi
unset _curlhelp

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
echo "== probe 1: certless over TLS 1.3 (expect nginx 403) =="
# We FORCE 1.3-only (--tlsv1.3 --tls-max 1.3), but do NOT assume curl honored the max: the
# ACTUAL negotiated version is read from curl's own "SSL connection using TLSv1.x" line
# (authoritative, and independent of -w %{ssl_version}, which some curl builds reject). We
# then ASSERT it was 1.3 before drawing any conclusion — a probe that silently ran on 1.2
# proves nothing about 1.3. This certless probe must be nginx's OWN 403 (no app JSON body);
# an app body here would mean a certless request reached the app = an mTLS bypass.
ERR1="$TMP/probe1.err"; B1="$TMP/resp1.json"
CODE1="$(curl -s -o "$B1" -w '%{http_code}' --max-time 15 -v \
  --tlsv1.3 --tls-max 1.3 --cacert "$TMP/root.crt" \
  "$BASE/v1/pull" 2>"$ERR1" || echo '000')"
VER1="$(grep -oaE 'SSL connection using TLSv[0-9.]+' "$ERR1" 2>/dev/null | grep -oaE 'TLSv[0-9.]+' | head -1 || true)"
[ -n "$VER1" ] || VER1='?'
APP1=0
grep -qE '"(error|events|count|next_cursor)"' "$B1" 2>/dev/null && APP1=1
if [ "$VER1" != "TLSv1.3" ]; then
  fail "certless probe did not negotiate TLS 1.3 (negotiated '${VER1}', code $CODE1) — canary inconclusive"
elif [ "$APP1" = "1" ]; then
  fail "certless request REACHED THE APP under TLS 1.3 (HTTP $CODE1 with an app JSON body) — mTLS BYPASS; the door is not enforcing client certs"
elif [ "$CODE1" = "403" ]; then
  pass "certless push rejected by nginx under TLS 1.3 (403, no app body, negotiated ${VER1})"
else
  fail "certless push got HTTP/curl '$CODE1' (ver ${VER1}); expected nginx 403 — mTLS enforcement?"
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
ERR2="$TMP/probe2.err"
CODE2="$(curl -s -o "$BODY" -w '%{http_code}' --max-time 15 -v \
  --tlsv1.3 --tls-max 1.3 --cacert "$TMP/root.crt" \
  --cert "$TMP/op.crt" --key "$TMP/op.key" \
  "$BASE/v1/pull" 2>"$ERR2" || echo '000')"
VER2="$(grep -oaE 'SSL connection using TLSv[0-9.]+' "$ERR2" 2>/dev/null | grep -oaE 'TLSv[0-9.]+' | head -1 || true)"
[ -n "$VER2" ] || VER2='?'
# Reached the app iff the body is an app JSON response (any of these keys). This is what
# separates an app-layer 403 (cert verified + forwarded, just untrusted) from nginx's own
# HTML 4xx (cert never verified) — see the comment above.
REACHED_APP=0
grep -qE '"(error|events|count|next_cursor)"' "$BODY" 2>/dev/null && REACHED_APP=1
case "$CODE2" in 200|201|204) REACHED_APP=1 ;; esac
# Only PASS once we've CONFIRMED the handshake was TLS 1.3 (VER2) — a probe that ran on 1.2
# proves nothing. The historical bug surfaced as nginx returning 400 OR 403 to a VALID
# operator (cert deferred to post-handshake auth, no app body), so both codes with no app
# body are the bug-persists signal; anything else with no app body is genuinely inconclusive.
if [ "$VER2" != "TLSv1.3" ]; then
  fail "probe 2 did not negotiate TLS 1.3 (negotiated '${VER2}', code $CODE2) — canary inconclusive; is the :8444 canary listener up and offering 1.3?"
elif [ "$REACHED_APP" = "1" ]; then
  pass "client cert VERIFIED under TLS 1.3 — request reached the app (HTTP $CODE2, ${VER2}); nginx handled 1.3 client-cert auth"
elif [ "$CODE2" = "403" ] || [ "$CODE2" = "400" ]; then
  fail "nginx did NOT verify the client cert under TLS 1.3 (bare $CODE2, no app body) — the post-handshake-auth bug persists on this image; keep the production door on TLS 1.2"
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

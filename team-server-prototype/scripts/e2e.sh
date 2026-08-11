#!/usr/bin/env bash
# Command Post P0 end-to-end acceptance.
#
# Brings the whole topology up, waits for both one-shot operator agents to push
# their sample batch over mTLS, then asserts the facts landed in Postgres and
# that an unauthenticated (no client cert) push is REJECTED.
#
#   step-ca issues certs -> operator mTLS push -> rows in findings_agg + event_log
#                        -> no-client-cert request is refused.
#
# Run: make e2e   (or: bash scripts/e2e.sh)
# Exit 0 = PASS, non-zero = FAIL. Set E2E_KEEP=1 to leave the stack running.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Load .env defaults if present (POSTGRES_USER / _DB / _PASSWORD live there).
[ -f .env ] && set -a && . ./.env && set +a || true
PG_USER="${POSTGRES_USER:-hannibal}"
PG_DB="${POSTGRES_DB:-command_post}"
NGINX_PORT="${NGINX_PORT:-8443}"

# Pin the base compose file explicitly: the acceptance gate must test the
# committed topology, not whatever docker-compose.override.yml (auto-merged by
# Compose) happens to sit in the dir. A stray override that points the operators
# at a real local Hannibal DB makes them push 0 findings and silently reds the
# gate; -f docker-compose.yml keeps this deterministic.
COMPOSE="docker compose -f docker-compose.yml"
OPERATORS="operator-alice operator-bob"

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAILED=1; }
FAILED=0

cleanup() {
  if [ "${E2E_KEEP:-0}" = "1" ]; then
    echo "E2E_KEEP=1 — leaving stack up (docker compose down -v to clean)."
  else
    echo "== tearing down =="
    $COMPOSE down -v >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== clean slate (wipe any prior volumes so certs/trust/data don't leak in) =="
$COMPOSE down -v >/dev/null 2>&1 || true

echo "== bringing up topology (build) =="
$COMPOSE up -d --build

# ── wait for each one-shot operator to run its push and exit ─────────────────
wait_operator() {
  local svc="$1" cid state code tries=0 max=60
  while :; do
    cid="$($COMPOSE ps -aq "$svc" 2>/dev/null | head -n1 || true)"
    if [ -n "$cid" ]; then
      state="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || echo '')"
      if [ "$state" = "exited" ]; then
        code="$(docker inspect -f '{{.State.ExitCode}}' "$cid")"
        if [ "$code" = "0" ]; then
          pass "$svc pushed and exited 0"
        else
          fail "$svc exited non-zero ($code)"
          $COMPOSE logs --no-color "$svc" 2>/dev/null | tail -n 30 || true
        fi
        return 0
      fi
    fi
    tries=$((tries + 1))
    if [ "$tries" -ge "$max" ]; then
      fail "$svc did not finish within $((max * 3))s (state=${state:-none})"
      $COMPOSE logs --no-color "$svc" 2>/dev/null | tail -n 30 || true
      return 0
    fi
    sleep 3
  done
}

echo "== waiting for operator pushes =="
for op in $OPERATORS; do wait_operator "$op"; done

# ── assert the pushed facts persisted in Postgres ───────────────────────────
psql_scalar() {
  $COMPOSE exec -T postgres psql -U "$PG_USER" -d "$PG_DB" -tAc "$1" 2>/dev/null | tr -d '[:space:]'
}

echo "== asserting Postgres state =="
AGG="$(psql_scalar 'SELECT count(*) FROM findings_agg;')"
EVT="$(psql_scalar 'SELECT count(*) FROM event_log;')"
AGG="${AGG:-0}"; EVT="${EVT:-0}"

if [ "$AGG" -ge 1 ] 2>/dev/null; then pass "findings_agg rows = $AGG (>=1)"; else fail "findings_agg rows = ${AGG} (<1)"; fi
if [ "$EVT" -ge 1 ] 2>/dev/null; then pass "event_log rows = $EVT (>=1)"; else fail "event_log rows = ${EVT} (<1)"; fi

# ── negative test: a push with NO client cert must be rejected ──────────────
# -k skips SERVER verification only (we don't ship the CA to the host); we send
# NO --cert, so mutual TLS has no client leaf. nginx (ssl_verify_client on) must
# refuse: TLS error (curl non-zero -> code 000) or HTTP 400/403 — never 2xx.
echo "== negative test: no-client-cert push =="
CODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 \
  -X POST "https://localhost:${NGINX_PORT}/v1/push" \
  -H 'Content-Type: application/json' -d '{}' 2>/dev/null || echo '000')"
case "$CODE" in
  200|201|204) fail "no-cert push was ACCEPTED (HTTP $CODE)" ;;
  *)           pass "no-cert push rejected (HTTP/curl code $CODE)" ;;
esac

echo
if [ "$FAILED" -eq 0 ]; then
  echo "===== E2E PASS ====="
  exit 0
else
  echo "===== E2E FAIL ====="
  exit 1
fi

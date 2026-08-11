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

# ── enrollment: a lead issues a token, a NEW operator self-enrolls ──────────
echo "== enrollment: lead issues token -> operator redeems =="
# 1. Lead mints a token via the :8000 management door (from inside the CP container).
ENROLL_TOKEN="$($COMPOSE exec -T command-post python - <<'PY' 2>/dev/null
import os, httpx
r = httpx.post("http://localhost:8000/admin/operators",
               auth=(os.environ["COMMAND_POST_LEAD_USER"], os.environ["COMMAND_POST_LEAD_PASS"]),
               json={"operator_id": "eve", "engagements": ["eng-1"]}, timeout=10)
print(r.json().get("token", "") if r.status_code == 201 else "")
PY
)"
ENROLL_TOKEN="$(printf '%s' "$ENROLL_TOKEN" | tr -d '[:space:]')"
if [ -n "$ENROLL_TOKEN" ]; then pass "lead issued an enrollment token"; else fail "lead token issuance failed"; fi

# 2. Operator generates a keypair + CN-only CSR locally. CN-only (no SANs) is the
#    shape the signer's policy accepts and what the HC "Join" flow will produce;
#    openssl -subj adds no auto-SAN (unlike `step certificate create`).
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/e2e_eve.key 2>/dev/null
openssl req -new -key /tmp/e2e_eve.key -out /tmp/e2e_eve.csr -subj "/CN=operator:eve" 2>/dev/null

# 3. Redeem at /v1/enroll over :8443 with NO client cert (the token is the gate).
$COMPOSE exec -T command-post cat /certs/root_ca.crt > /tmp/e2e_root.crt 2>/dev/null
python3 - "$ENROLL_TOKEN" > /tmp/e2e_enroll.json <<'PY'
import json, sys
print(json.dumps({"token": sys.argv[1], "csr": open("/tmp/e2e_eve.csr").read()}))
PY
ECODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 --cacert /tmp/e2e_root.crt \
  -X POST "https://localhost:${NGINX_PORT}/v1/enroll" \
  -H 'Content-Type: application/json' --data @/tmp/e2e_enroll.json 2>/dev/null || echo '000')"
if [ "$ECODE" = "200" ]; then pass "operator eve enrolled via token (HTTP 200)"; else fail "enroll returned HTTP $ECODE"; fi

# 4. The freshly enrolled operator is now trusted in Postgres.
EVE="$(psql_scalar "SELECT count(*) FROM operator_certs WHERE operator_id='eve' AND revoked_at IS NULL;")"
EVE="${EVE:-0}"
if [ "$EVE" -ge 1 ] 2>/dev/null; then pass "eve has a live cert in the trust store"; else fail "eve absent from operator_certs"; fi

# 5. The management surface must NOT be reachable via the mTLS operator door.
ACODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 \
  "https://localhost:${NGINX_PORT}/admin/operators" 2>/dev/null || echo '000')"
if [ "$ACODE" = "404" ]; then pass "/admin blocked on the operator door (404)"; else fail "/admin reachable on :8443 (HTTP $ACODE)"; fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "===== E2E PASS ====="
  exit 0
else
  echo "===== E2E FAIL ====="
  exit 1
fi

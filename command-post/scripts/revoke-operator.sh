#!/usr/bin/env bash
# revoke-operator.sh — offboard an operator: untrust ALL of their certs and drop every
# engagement grant, live (their pushes stop being accepted on the very next request).
# Drives the lead API (POST /admin/operators/<id>/revoke) on the loopback lead door.
#
# Usage:  ./scripts/revoke-operator.sh <operator-id>
set -euo pipefail

OP="${1:?usage: revoke-operator.sh <operator-id>}"
BASE="${CP_LEAD_URL:-http://localhost:8009}"

cd "$(dirname "$0")/.." || exit 1
[ -f .env ] || { echo "no .env — run from the deployed prototype dir"; exit 1; }
LU="$(grep '^LEAD_USER=' .env | cut -d= -f2-)"
LP="$(grep '^LEAD_PASS=' .env | cut -d= -f2-)"
PORT="$(grep '^CP_PUBLIC_PORT=' .env | cut -d= -f2-)"; PORT="${PORT:-8443}"

echo "[1/2] revoking operator '${OP}' ..."
RESP="$(curl -sS -u "${LU}:${LP}" -X POST -w $'\n%{http_code}' \
  "${BASE}/admin/operators/${OP}/revoke")"
CODE="$(printf '%s' "${RESP}" | tail -1)"
BODY="$(printf '%s' "${RESP}" | sed '$d')"
echo "  HTTP ${CODE}: ${BODY}"
if [ "${CODE}" = "404" ]; then echo "  operator not found (nothing to revoke)"; exit 1; fi
[ "${CODE}" = "200" ] || { echo "  revoke did not succeed"; exit 1; }

echo "[2/2] verifying the old cert is now rejected ..."
BUNDLE="${HOME}/operators/${OP}"
if [ -f "${BUNDLE}/${OP}.crt" ]; then
  # Probe the local mTLS door on THIS deploy's public port. A revoked cert is CA-valid (nginx
  # lets it in) but the app rejects the untrusted fingerprint -> 403, independent of engagement.
  C="$(curl -s --connect-timeout 8 \
        --cert "${BUNDLE}/${OP}.crt" --key "${BUNDLE}/${OP}.key" --cacert "${BUNDLE}/ca.crt" \
        -o /dev/null -w '%{http_code}' \
        "https://localhost:${PORT}/v1/assignments?engagement_id=eng-1" || echo "conn-failed")"
  echo "  ${OP}'s cert now returns: ${C}   (403 = correctly untrusted)"
else
  echo "  (no local bundle at ${BUNDLE} to test with — revoke recorded server-side)"
fi
echo "Done. Delete the now-useless bundle: rm -rf ${BUNDLE}"

#!/usr/bin/env bash
# mint-operator.sh — onboard one operator end-to-end via the real enrollment flow.
#
# Runs on the Command Post box. As the LEAD it: (1) issues a one-time join token for
# {operator_id, engagements} via POST /admin/operators, (2) generates the operator's
# EC P-256 keypair + a CN-only CSR (operator:<id>, NO SANs — the signer requires exactly
# that), (3) redeems the token at POST /v1/enroll so the signer mints the leaf and the CP
# records its fingerprint (trusted + enrolled, live), and (4) writes a hand-off bundle
# (key + cert + team CA + connect info). Talks to the app on the loopback lead door
# (127.0.0.1:8009), so it never needs a client cert itself.
#
# Usage:  ./scripts/mint-operator.sh <operator-id> [engagement-id]
set -euo pipefail

OP="${1:?usage: mint-operator.sh <operator-id> [engagement-id]}"
ENG="${2:-eng-1}"
BASE="${CP_LEAD_URL:-http://localhost:8009}"

cd "$(dirname "$0")/.." || exit 1
[ -f .env ] || { echo "no .env — run from the deployed prototype dir"; exit 1; }
LU="$(grep '^LEAD_USER=' .env | cut -d= -f2-)"
LP="$(grep '^LEAD_PASS=' .env | cut -d= -f2-)"
# Operator-facing base URL for CONNECT.txt: built from THIS deploy's SERVER_FQDN + CP_PUBLIC_PORT
# (no hardcoded host). Override with CP_PUBLIC_URL if operators reach the CP by another name.
# SERVER_FQDN may hold several space-separated SANs; take the FIRST token as the
# operator-facing host (normally the public IP), else override via CP_PUBLIC_URL.
FQDN="$(grep '^SERVER_FQDN=' .env | cut -d= -f2- | awk '{print $1}')"
PORT="$(grep '^CP_PUBLIC_PORT=' .env | cut -d= -f2-)"; PORT="${PORT:-8443}"
PUB="${CP_PUBLIC_URL:-https://${FQDN:-<command-post-host>}:${PORT}}"

OUT="${HOME}/operators/${OP}"
mkdir -p "${OUT}"; chmod 700 "${OUT}"

# The engagement value MUST be the engagement ID the operator's Hannibal Client pushes
# under (shown in HC -> Settings / the engagement card), NOT the friendly display name.
# A name that is not a real id mints a cert fine but fails later at push time with a
# 403 "<operator> not enrolled in <id>". The CP has no engagement list to validate
# against (it learns ids from pushes), so this is surfaced loudly rather than enforced.
echo ">>> engagement id -> '${ENG}'"
echo "    ^ must EXACTLY match the HC engagement ID the operator's client pushes under"
echo "      (shown in HC -> Settings / on the engagement card), which may differ from"
echo "      the display name. Copy it from there rather than assuming it equals the name."

echo "[1/4] issuing join token for '${OP}' (engagements: ${ENG}) ..."
# ENG may be a comma-separated list -> JSON array (the operator is enrolled in each).
ENG_JSON="$(python3 -c 'import sys,json;print(json.dumps([e for e in sys.argv[1].split(",") if e]))' "${ENG}")"
# No -f: keep the server's error body (the reason) on a 4xx/5xx instead of discarding it.
RESP="$(curl -sS -u "${LU}:${LP}" -H 'Content-Type: application/json' \
  -d "{\"operator_id\":\"${OP}\",\"engagements\":${ENG_JSON}}" \
  -w $'\n%{http_code}' "${BASE}/admin/operators" || echo $'\n000')"
TCODE="$(printf '%s' "${RESP}" | tail -1)"
TOKJSON="$(printf '%s' "${RESP}" | sed '$d')"
[ "${TCODE}" = "201" ] || { echo "  FAILED to issue token (HTTP ${TCODE}): ${TOKJSON}"; exit 1; }
TOKEN="$(printf '%s' "${TOKJSON}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')"
[ -n "${TOKEN}" ] || { echo "  token missing in response: ${TOKJSON}"; exit 1; }

echo "[2/4] generating operator keypair + CN-only CSR ..."
openssl ecparam -name prime256v1 -genkey -noout -out "${OUT}/${OP}.key" 2>/dev/null
chmod 600 "${OUT}/${OP}.key"
openssl req -new -key "${OUT}/${OP}.key" -subj "/CN=operator:${OP}" -out "${OUT}/${OP}.csr" 2>/dev/null

echo "[3/4] redeeming token at /v1/enroll ..."
printf '%s' "${TOKEN}" > "${OUT}/.tok"
python3 - "${OUT}/.tok" "${OUT}/${OP}.csr" > "${OUT}/.body" <<'PY'
import json, sys
tok = open(sys.argv[1]).read().strip()
csr = open(sys.argv[2]).read()
print(json.dumps({"token": tok, "csr": csr}))
PY
# No -f: capture the server's error JSON (the reason) into .enr on a 4xx/5xx.
ECODE="$(curl -sS -H 'Content-Type: application/json' --data-binary @"${OUT}/.body" \
  -o "${OUT}/.enr" -w '%{http_code}' "${BASE}/v1/enroll" || echo 000)"
case "${ECODE}" in 2*) ;; *) echo "  ENROLL FAILED (HTTP ${ECODE}): $(cat "${OUT}/.enr" 2>/dev/null)"; exit 1;; esac
# Read the enroll response from a FILE (argv) — NOT stdin — so the heredoc below is the
# only thing on stdin (piping the JSON in AND heredoc'ing the script both claim stdin).
python3 - "${OUT}/.enr" "${OUT}/${OP}.crt" "${OUT}/ca.crt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write(d.get("cert", ""))
open(sys.argv[3], "w").write(d.get("ca", ""))
PY
[ -s "${OUT}/${OP}.crt" ] || { echo "  ENROLL returned no cert: $(cat "${OUT}/.enr")"; exit 1; }
rm -f "${OUT}/.tok" "${OUT}/.body" "${OUT}/.enr" "${OUT}/${OP}.csr"

echo "[4/4] writing hand-off bundle ..."
cat > "${OUT}/CONNECT.txt" <<TXT
Operator     : ${OP}
Engagement ID: ${ENG}   (must match the engagement ID in your Hannibal Client, not the display name)
Command Post : ${PUB}
Files:
  ${OP}.key   private key — KEEP SECRET, never share
  ${OP}.crt   client certificate (mTLS identity operator:${OP})
  ca.crt      team CA — verify the Command Post's TLS against this
Hannibal client: set the Command Post base URL to ${PUB}, client cert ${OP}.crt,
client key ${OP}.key, and Team CA ca.crt. Verify TLS ON.
TXT

echo "BUNDLE READY -> ${OUT}"
ls -la "${OUT}"
echo "--- cert subject / validity ---"
openssl x509 -in "${OUT}/${OP}.crt" -noout -subject -dates 2>/dev/null

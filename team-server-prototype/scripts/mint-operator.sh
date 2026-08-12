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
PUB="${CP_PUBLIC_URL:-https://16.170.237.27:8218}"

cd "$(dirname "$0")/.." || exit 1
[ -f .env ] || { echo "no .env — run from the deployed prototype dir"; exit 1; }
LU="$(grep '^LEAD_USER=' .env | cut -d= -f2-)"
LP="$(grep '^LEAD_PASS=' .env | cut -d= -f2-)"

OUT="${HOME}/operators/${OP}"
mkdir -p "${OUT}"; chmod 700 "${OUT}"

echo "[1/4] issuing join token for '${OP}' (engagement ${ENG}) ..."
TOKJSON="$(curl -fsS -u "${LU}:${LP}" -H 'Content-Type: application/json' \
  -d "{\"operator_id\":\"${OP}\",\"engagements\":[\"${ENG}\"]}" \
  "${BASE}/admin/operators")"
TOKEN="$(printf '%s' "${TOKJSON}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')"
[ -n "${TOKEN}" ] || { echo "  FAILED to get token: ${TOKJSON}"; exit 1; }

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
curl -fsS -H 'Content-Type: application/json' --data-binary @"${OUT}/.body" "${BASE}/v1/enroll" > "${OUT}/.enr"
# Read the enroll response from a FILE (argv) — NOT stdin — so the heredoc below is the
# only thing on stdin (piping the JSON in AND heredoc'ing the script both claim stdin).
python3 - "${OUT}/.enr" "${OUT}/${OP}.crt" "${OUT}/ca.crt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write(d.get("cert", ""))
open(sys.argv[3], "w").write(d.get("ca", ""))
PY
[ -s "${OUT}/${OP}.crt" ] || { echo "  ENROLL FAILED: $(cat "${OUT}/.enr")"; exit 1; }
rm -f "${OUT}/.tok" "${OUT}/.body" "${OUT}/.enr" "${OUT}/${OP}.csr"

echo "[4/4] writing hand-off bundle ..."
cat > "${OUT}/CONNECT.txt" <<TXT
Operator     : ${OP}
Engagement   : ${ENG}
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

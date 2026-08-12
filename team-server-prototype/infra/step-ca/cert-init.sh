#!/usr/bin/env sh
# cert-init — compose one-shot. Mints the Command Post server cert + per-operator
# mTLS leaf certs against the auto-initialised step-ca, then writes
# /certs/trust.json (the SINGLE source of app trust + RBAC). Idempotent: once the
# certs exist a re-run is a no-op. Supersedes the old in-container `step ca init`
# — the CA container now auto-inits via DOCKER_STEPCA_INIT_* and this script only
# ISSUES against it (cert-issuance lives in bootstrap.sh, sourced below).
set -eu

CA_URL="${CA_URL:-https://step-ca:9000}"
OUT_DIR="${OUT_DIR:-/certs}"
CA_HOME="${CA_HOME:-/stepca}"                 # step-ca's shared home (ro); root lives here
PROVISIONER="${PROVISIONER:-admin@team}"
PROV_PASS="${STEPCA_INIT_PASSWORD:-}"         # == step-ca's DOCKER_STEPCA_INIT_PASSWORD
ENGAGEMENT="${ENGAGEMENT_ID:-eng-1}"
STEPPATH="${STEPPATH:-/tmp/step-init}"        # clean, writable ctx for bootstrap+issuance
ROOT="${OUT_DIR}/root_ca.crt"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export STEPPATH CA_URL OUT_DIR PROVISIONER

mkdir -p "${OUT_DIR}" "${STEPPATH}"

# Idempotent short-circuit: full set already minted -> nothing to do.
if [ -f "${OUT_DIR}/trust.json" ] && [ -f "${OUT_DIR}/command-post.crt" ] \
   && [ -f "${OUT_DIR}/alice.crt" ] && [ -f "${OUT_DIR}/bob.crt" ]; then
  echo "[cert-init] certs already present -> skip"
  exit 0
fi

# 1. Wait for the CA to publish its root (proof it finished auto-init).
echo "[cert-init] waiting for step-ca root at ${CA_HOME}/certs/root_ca.crt ..."
i=0
while [ ! -f "${CA_HOME}/certs/root_ca.crt" ]; do
  i=$((i + 1)); [ "$i" -gt 120 ] && { echo "[cert-init] FAIL: CA root never appeared" >&2; exit 1; }
  sleep 1
done
cp "${CA_HOME}/certs/root_ca.crt" "${ROOT}"

# 2. Bootstrap trust from the root's sha256 fingerprint (retry until CA answers).
ROOT_FP="$(step certificate fingerprint "${ROOT}")"
echo "[cert-init] root_fp=${ROOT_FP}"
echo "[cert-init] bootstrapping trust against ${CA_URL} ..."
i=0
until step ca bootstrap --ca-url "${CA_URL}" --fingerprint "${ROOT_FP}" --force >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 120 ] && { echo "[cert-init] FAIL: CA never became reachable" >&2; exit 1; }
  sleep 1
done

# 3. Provisioner password -> file for non-interactive issuance (removed on exit).
PASS_FILE="$(mktemp)"; export PASS_FILE
printf '%s' "${PROV_PASS}" > "${PASS_FILE}"
trap 'rm -f "${PASS_FILE}"' EXIT

# 3.5 Constrained ENROLLMENT provisioner. The signer uses a DEDICATED provisioner
# for /v1/enroll -- capped to short-lived certs (--x509-max-dur) and isolated from
# the admin provisioner that mints server/bootstrap certs. Defense in depth beneath
# the signer's in-code CN/SAN policy. Needs the CA's remote admin API
# (DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true). Idempotent + non-fatal: if it can't
# be created the signer falls back to the admin provisioner (SIGNER_PROVISIONER).
if ! step ca provisioner list 2>/dev/null | grep -q '"enroll@team"'; then
  echo "[cert-init] adding constrained enroll@team provisioner ..."
  if step ca provisioner add enroll@team --type JWK --create \
        --password-file "${PASS_FILE}" \
        --admin-subject "${CA_ADMIN_SUBJECT:-step}" \
        --admin-provisioner "${PROVISIONER}" \
        --admin-password-file "${PASS_FILE}" \
        --x509-max-dur 24h >/dev/null 2>&1; then
    echo "[cert-init]   enroll@team added (client leaves, <=24h)"
  else
    echo "[cert-init]   WARN: enroll@team add failed; signer will use ${PROVISIONER}" >&2
  fi
fi

# 3.6 CA-level x509 NAME POLICY on enroll@team — pushes the signer's in-code CN/SAN
# gate down into the CA itself, so even a request that reached `step ca sign` on this
# provisioner can only yield a CLIENT leaf named exactly `operator:<id>` with NO SAN of
# any kind (the shape signer/policy.py + core.certs.valid_operator_id already dictate).
#
# SCOPED TO enroll@team ONLY, on purpose: the admin@team provisioner still mints the
# server cert (dNSName SANs) and the alice/bob bootstrap leaves (rfc822 email SANs), so
# this must NEVER become an authority-wide policy — hence every command below pins
# `--provisioner enroll@team`.
#
# Idempotent + STRICTLY non-fatal: the `step ca policy` surface and its match semantics
# vary across step-ca releases and this stack pins :latest, so a miss here must never
# break enrollment — the signer stays the authoritative gate. Verify on a LIVE CA with:
#   step ca policy provisioner view --provisioner enroll@team \
#     --admin-provisioner "${PROVISIONER}" --admin-password-file <pass>
if step ca provisioner list 2>/dev/null | grep -q '"enroll@team"'; then
  echo "[cert-init] setting x509 name policy on enroll@team (operator:* CN, deny SANs) ..."
  _pol() {  # one non-fatal policy edit, always scoped to enroll@team
    step ca policy provisioner "$@" \
      --provisioner enroll@team \
      --admin-subject "${CA_ADMIN_SUBJECT:-step}" \
      --admin-provisioner "${PROVISIONER}" \
      --admin-password-file "${PASS_FILE}" >/dev/null 2>&1 \
      || echo "[cert-init]   WARN: policy step skipped (unsupported on this step-ca?): $*" >&2
  }
  _pol x509 allow cn    'operator:*'   # only operator identities; signer pins the exact id
  _pol x509 deny  dns   '*'            # no server-cert / wildcard vectors
  _pol x509 deny  email '*'            # no attacker-controllable email-domain smuggling
  _pol x509 deny  uri   '*'
  _pol x509 deny  ip    '0.0.0.0/0'
  _pol x509 deny  ip    '::/0'
  echo "[cert-init]   name policy applied (verify with: step ca policy provisioner view --provisioner enroll@team)"
fi

# 4. Mint via the cert-issuance helpers (sourced, not executed).
# shellcheck source=bootstrap.sh
. "${SCRIPT_DIR}/bootstrap.sh"
# Server SANs: the in-network names, plus an optional public FQDN (SERVER_FQDN) so
# a remote operator verifying TLS against the team CA succeeds. Unset -> lab only.
# shellcheck disable=SC2086
issue_server_cert   "command-post" "${OUT_DIR}/command-post.crt" "${OUT_DIR}/command-post.key" \
                    command-post nginx localhost ${SERVER_FQDN:+$SERVER_FQDN}
issue_operator_cert "alice" "${OUT_DIR}/alice.crt" "${OUT_DIR}/alice.key" "alice@team"
issue_operator_cert "bob"   "${OUT_DIR}/bob.crt"   "${OUT_DIR}/bob.key"   "bob@team"

# 5. trust.json — fp == `step certificate fingerprint` (sha256 of DER) of the leaf,
#    the exact value command_post/mtls.py derives from the forwarded PEM.
ALICE_FP="$(step certificate fingerprint "${OUT_DIR}/alice.crt")"
BOB_FP="$(step certificate fingerprint "${OUT_DIR}/bob.crt")"
cat > "${OUT_DIR}/trust.json" <<JSON
{"operators":{"alice":{"fp":"${ALICE_FP}","engagements":["${ENGAGEMENT}"]},"bob":{"fp":"${BOB_FP}","engagements":["${ENGAGEMENT}"]}}}
JSON

echo "[cert-init] done -> ${OUT_DIR}"
echo "[cert-init]   alice fp=${ALICE_FP} eng=${ENGAGEMENT}"
echo "[cert-init]   bob   fp=${BOB_FP} eng=${ENGAGEMENT}"
exit 0

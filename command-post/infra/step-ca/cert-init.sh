#!/usr/bin/env sh
# cert-init — compose one-shot. Mints the Command Post server cert + per-operator
# mTLS leaf certs against the auto-initialised step-ca, then writes
# /certs/trust.json (the SINGLE source of app trust + RBAC). Idempotent: once the
# certs exist a re-run does a BEST-EFFORT, non-fatal re-sync of the provisioner
# leaf-duration claims (so a live CERT_TTL change reaches the CA) and then skips cert
# re-issuance — the restart path never hard-depends on the CA. Supersedes the old
# in-container `step ca init` — the CA container now auto-inits via DOCKER_STEPCA_INIT_*
# and this script only ISSUES against it (cert-issuance lives in bootstrap.sh, sourced below).
set -eu

CA_URL="${CA_URL:-https://step-ca:9000}"
OUT_DIR="${OUT_DIR:-/certs}"
CA_HOME="${CA_HOME:-/stepca}"                 # step-ca's shared home (ro); root lives here
PROVISIONER="${PROVISIONER:-admin@team}"
PROV_PASS="${STEPCA_INIT_PASSWORD:-}"         # == step-ca's DOCKER_STEPCA_INIT_PASSWORD
ENGAGEMENT="${ENGAGEMENT_ID:-eng-1}"
CERT_TTL="${CERT_TTL:-87600h}"                # leaf lifetime for both provisioners (10y =
                                             # effectively one-time; revoke is the kill switch).
                                             # Default here so `set -u` never kills the script
                                             # if compose/.env forgets to pass it (matches
                                             # bootstrap.sh + signer). Referenced below + sourced
                                             # bootstrap.sh reads the same var.
STEPPATH="${STEPPATH:-/tmp/step-init}"        # clean, writable ctx for bootstrap+issuance
ROOT="${OUT_DIR}/root_ca.crt"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export STEPPATH CA_URL OUT_DIR PROVISIONER

mkdir -p "${OUT_DIR}" "${STEPPATH}"

# Push CERT_TTL to both provisioners' x509 max+default leaf duration. Idempotent
# (each update no-ops if already set); each failure is a non-fatal WARN so the caller
# controls fatality. $1 = provisioner-password file. Requires trust already bootstrapped.
_sync_claims() {
  for _prov in "${PROVISIONER}" enroll@team; do
    if step ca provisioner update "${_prov}" \
          --x509-max-dur "${CERT_TTL}" --x509-default-dur "${CERT_TTL}" \
          --admin-subject "${CA_ADMIN_SUBJECT:-step}" \
          --admin-provisioner "${PROVISIONER}" \
          --admin-password-file "$1" >/dev/null 2>&1; then
      echo "[cert-init]   ${_prov} max/default leaf dur -> ${CERT_TTL}"
    else
      echo "[cert-init]   WARN: could not raise ${_prov} leaf duration" >&2
    fi
  done
}

# Idempotent short-circuit: full cert set already minted. A restart must stay CA-
# INDEPENDENT for availability (nginx/command-post/signer gate on this container
# completing via service_completed_successfully), so we do a BEST-EFFORT, NON-FATAL
# provisioner-claim resync — enough to push a changed CERT_TTL to the CA when it is
# reachable — then exit 0 regardless of the CA's state. The root already exists in the
# certs volume from the first init, so no 120s wait and no `exit 1` on this path.
if [ -f "${OUT_DIR}/trust.json" ] && [ -f "${OUT_DIR}/command-post.crt" ] \
   && [ -f "${OUT_DIR}/alice.crt" ] && [ -f "${OUT_DIR}/bob.crt" ]; then
  echo "[cert-init] certs already present -> best-effort provisioner-claim resync, then skip"
  if [ -f "${ROOT}" ] && step ca bootstrap --ca-url "${CA_URL}" \
        --fingerprint "$(step certificate fingerprint "${ROOT}")" --force >/dev/null 2>&1; then
    _pf="$(mktemp)"; printf '%s' "${PROV_PASS}" > "${_pf}"
    _sync_claims "${_pf}"
    rm -f "${_pf}"
  else
    echo "[cert-init]   WARN: CA not reachable; skipped claim resync (non-fatal)" >&2
  fi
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
  echo "[cert-init] adding enroll@team provisioner ..."
  if step ca provisioner add enroll@team --type JWK --create \
        --password-file "${PASS_FILE}" \
        --admin-subject "${CA_ADMIN_SUBJECT:-step}" \
        --admin-provisioner "${PROVISIONER}" \
        --admin-password-file "${PASS_FILE}" \
        --x509-max-dur "${CERT_TTL}" >/dev/null 2>&1; then
    echo "[cert-init]   enroll@team added (max ${CERT_TTL})"
  else
    echo "[cert-init]   WARN: enroll@team add failed; signer will use ${PROVISIONER}" >&2
  fi
fi

# Ensure BOTH provisioners allow long-lived leaves up to CERT_TTL. Long-lived is DELIBERATE:
# the lead's DB-backed revoke (revoke-operator.sh -> operator_certs.revoked_at, rejected on the
# very next request) is the kill switch, NOT a 24h expiry. admin@team mints the server + bootstrap
# certs; enroll@team mints the /v1/enroll operator leaves. Idempotent (update no-ops if already set).
_sync_claims "${PASS_FILE}"

# 3.6 On CA-LEVEL enforcement of the enrollment shape (why it lives in the signer, not
# here). The signer (signer/policy.py) is the authoritative gate: it refuses any CSR
# that is not exactly CN `operator:<id>` with ZERO SANs BEFORE `step ca sign` runs. We
# wanted the CA itself to also refuse a non-conforming leaf on enroll@team, but
# open-source step-ca CANNOT express that:
#   * PROVISIONER-scoped name policy (`step ca policy provisioner ...`) — which is the
#     only thing that could target enroll@team alone — is a Certificate Manager feature
#     (https://u.step.sm/cm); on OSS every such call errors. (Verified live on step-ca
#     0.30.2: each command returns "only supported in Certificate Manager".)
#   * AUTHORITY-scoped policy (`step ca policy authority ...`, which OSS does support)
#     governs ALL provisioners, so it would still have to allow the server cert dNSName
#     SANs and the alice/bob rfc822 email SANs — it cannot say "no SAN for an enrolled
#     operator" without breaking server/bootstrap issuance.
# The correct CA-level fix is a DEDICATED enrollment intermediate CA with its own no-SAN
# authority policy (tracked in docs/deploy-aws.md, "Hardening follow-ups"). Until then
# the signer is the single, sufficient enforcement point — no policy is applied here.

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

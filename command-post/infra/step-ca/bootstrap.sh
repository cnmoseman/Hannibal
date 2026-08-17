#!/usr/bin/env sh
# bootstrap.sh — cert-ISSUANCE ONLY. NO `step ca init`: the step-ca container
# auto-initialises via DOCKER_STEPCA_INIT_* and cert-init.sh bootstraps trust,
# so this script must NEVER stand up a second CA (that was the old conflict).
#
# Two ways in:
#   * sourced by cert-init.sh, which calls the issue_* helpers directly; or
#   * run standalone to RE-MINT against an already-bootstrapped step context
#     (`docker compose run --rm cert-init /bin/sh /step-init/bootstrap.sh`).
#
# All issuance authenticates to the provisioner with a password FILE (env-fed,
# never a committed secret) — non-interactive by construction.
set -eu

OUT_DIR="${OUT_DIR:-/certs}"
CA_URL="${CA_URL:-https://step-ca:9000}"
PROVISIONER="${PROVISIONER:-admin@team}"
PASS_FILE="${PASS_FILE:-/tmp/step-prov-pass}"  # cert-init.sh exports the real path
CERT_TTL="${CERT_TTL:-23h}"                    # under the CA provisioner's default
                                               # 24h maxTLSCertDuration. Production
                                               # wants 90d leaves — raise the CA's
                                               # maxTLSCertDuration (ca.json claims)
                                               # and bump this. 23h is fine for the
                                               # ephemeral end-to-end scenario.

# issue_server_cert CN CRT KEY SAN...   (serverAuth leaf; one --san per host)
issue_server_cert() {
  cn="$1"; crt="$2"; key="$3"; shift 3
  sans=""
  for s in "$@"; do sans="${sans} --san ${s}"; done
  echo "[bootstrap] server cert ${cn} (sans:${sans} )"
  # shellcheck disable=SC2086
  step ca certificate "${cn}" "${crt}" "${key}" \
    --ca-url "${CA_URL}" \
    --provisioner "${PROVISIONER}" \
    --provisioner-password-file "${PASS_FILE}" \
    ${sans} \
    --not-after "${CERT_TTL}" \
    --force
}

# issue_operator_cert OP CRT KEY SAN    (client leaf; CN "operator:<op>" so
#   core.certs.operator_id_from_subject can recover the operator id)
issue_operator_cert() {
  op="$1"; crt="$2"; key="$3"; san="$4"
  echo "[bootstrap] operator cert operator:${op} (san=${san})"
  step ca certificate "operator:${op}" "${crt}" "${key}" \
    --ca-url "${CA_URL}" \
    --provisioner "${PROVISIONER}" \
    --provisioner-password-file "${PASS_FILE}" \
    --san "${san}" \
    --not-after "${CERT_TTL}" \
    --force
  # Fingerprint == sha256(DER); seeds trust.json / operators.cert_fingerprint.
  echo "[bootstrap] operator:${op} fp=$(step certificate fingerprint "${crt}")"
}

# Standalone: mint the default set. Assumes trust is bootstrapped and PASS_FILE
# points at the provisioner password (both handled by cert-init.sh in compose).
_main() {
  mkdir -p "${OUT_DIR}"
  issue_server_cert   "command-post" "${OUT_DIR}/command-post.crt" "${OUT_DIR}/command-post.key" \
                      command-post nginx localhost
  issue_operator_cert "alice" "${OUT_DIR}/alice.crt" "${OUT_DIR}/alice.key" "alice@team"
  issue_operator_cert "bob"   "${OUT_DIR}/bob.crt"   "${OUT_DIR}/bob.key"   "bob@team"
  echo "[bootstrap] issued command-post, alice, bob -> ${OUT_DIR}"
}

# Run _main only when executed directly — never when sourced by cert-init.sh.
case "$0" in
  *bootstrap.sh) _main "$@" ;;
esac

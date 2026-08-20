#!/usr/bin/env sh
# signer entrypoint — bootstrap step-ca trust + materialize the provisioner
# password, then run the signing API. Kept out of the app so the FastAPI process
# never shells `step ca bootstrap`; by start time it just runs `step ca sign`.
set -eu

CERT_DIR="${CERT_DIR:-/certs}"
STEPPATH="${STEPPATH:-/tmp/step-signer}"
export STEPPATH
mkdir -p "${STEPPATH}"

# Fail CLOSED at startup on a missing provisioner password: without it every
# `step ca sign` would 502 at first enrollment. Refuse to start (mirrors the app's
# empty-SIGNER_TOKEN guard) so the misconfiguration is loud and immediate.
if [ -z "${SIGNER_PROV_PASSWORD:-}" ]; then
  echo "[signer] FAIL: SIGNER_PROV_PASSWORD is empty; refusing to start" >&2
  exit 1
fi

# 1. Wait for the CA root cert-init publishes to the shared /certs volume.
i=0
while [ ! -f "${CERT_DIR}/root_ca.crt" ]; do
  i=$((i + 1)); [ "$i" -gt 120 ] && { echo "[signer] FAIL: CA root never appeared" >&2; exit 1; }
  sleep 1
done

# 2. Bootstrap trust to the CA so `step ca sign` can authenticate to it.
ROOT_FP="$(step certificate fingerprint "${CERT_DIR}/root_ca.crt")"
i=0
until step ca bootstrap --ca-url "${CA_URL}" --fingerprint "${ROOT_FP}" --force >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 120 ] && { echo "[signer] FAIL: CA unreachable" >&2; exit 1; }
  sleep 1
done

# 3. Materialize the provisioner password into the file the app hands to step.
mkdir -p "$(dirname "${SIGNER_PASS_FILE}")"
printf '%s' "${SIGNER_PROV_PASSWORD:-}" > "${SIGNER_PASS_FILE}"
chmod 600 "${SIGNER_PASS_FILE}" 2>/dev/null || true

echo "[signer] ready (provisioner=${SIGNER_PROVISIONER:-admin@team}, ttl=${CERT_TTL:-87600h})"
exec uvicorn signer.app:app --host 0.0.0.0 --port 9001 --workers 1

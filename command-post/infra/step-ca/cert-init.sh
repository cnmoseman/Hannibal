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
TTL_MARKER="${OUT_DIR}/.cert_ttl_applied"     # records the CERT_TTL last synced to the CA's
                                             # provisioner claims, so a restart only re-dials
                                             # the CA when CERT_TTL actually CHANGED.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export STEPPATH CA_URL OUT_DIR PROVISIONER

mkdir -p "${OUT_DIR}" "${STEPPATH}"

# ── Dedicated LEAD CA + lead client cert (trust anchor for the separate nginx-lead ──
# dashboard door). INDEPENDENT of the operator root_ca: the lead door trusts ONLY this
# CA, so an operator's client cert (signed by root_ca) is rejected at the TLS layer
# there, and a lead cert is rejected at the operator door — the two identities can never
# cross doors. Generated OFFLINE with `step certificate create` (self-signed CA + leaf),
# so it needs no CA authority and runs BEFORE the idempotent short-circuit below (which
# would otherwise skip it whenever the operator cert set already exists — e.g. every
# restart of a live box). Created ONCE, then left untouched, so the lead's already-imported
# cert stays valid across rebuilds. NON-FATAL by construction: a failure here must NOT abort
# cert-init (that would take the operator door down with it), so it is guarded in an `if`
# (which suspends `set -e` for the body) and partial output is cleaned for a clean retry.
_mk_lead_ca() {
  # Each step is checked with `|| return 1`: this function runs as an `if` condition, which
  # SUSPENDS `set -e` for its whole body, so a mid-sequence failure would otherwise be masked
  # by a later command's exit status and leave partial lead material judged "good".
  step certificate create "Hannibal CP Lead CA" \
      "${OUT_DIR}/lead_ca.crt" "${OUT_DIR}/lead_ca.key" \
      --profile root-ca --no-password --insecure \
      --not-after "${LEAD_CA_TTL:-87600h}" --force || return 1
  # Leaf default validity is only 24h — set it explicitly to the same long-lived TTL as
  # the operators (rotation, not expiry, is the lead's kill switch: re-run mint-lead.sh).
  step certificate create "lead" \
      "${OUT_DIR}/lead.crt" "${OUT_DIR}/lead.key" \
      --profile leaf --ca "${OUT_DIR}/lead_ca.crt" --ca-key "${OUT_DIR}/lead_ca.key" \
      --no-password --insecure --not-after "${CERT_TTL}" --force || return 1
  # PKCS#12 bundle (leaf + key + lead-CA chain) for one-click browser/OS import. Empty
  # passphrase by default (Chrome/Windows accept it); set LEAD_P12_PASS to require one.
  if [ -n "${LEAD_P12_PASS:-}" ]; then
    _lpf="$(mktemp)"; printf '%s' "${LEAD_P12_PASS}" > "${_lpf}"
    step certificate p12 "${OUT_DIR}/lead.p12" "${OUT_DIR}/lead.crt" "${OUT_DIR}/lead.key" \
        --ca "${OUT_DIR}/lead_ca.crt" --password-file "${_lpf}" --force; _rc=$?
    rm -f "${_lpf}"
    [ "${_rc}" -eq 0 ] || return 1
  else
    step certificate p12 "${OUT_DIR}/lead.p12" "${OUT_DIR}/lead.crt" "${OUT_DIR}/lead.key" \
        --ca "${OUT_DIR}/lead_ca.crt" --no-password --insecure --force || return 1
  fi
}
if [ ! -f "${OUT_DIR}/lead_ca.crt" ]; then
  echo "[cert-init] generating dedicated LEAD CA + lead client cert ..."
  if _mk_lead_ca; then
    echo "[cert-init]   lead CA + lead.p12 ready (import lead.p12 into the lead's browser)"
  else
    echo "[cert-init]   WARN: lead CA generation failed; the lead door will not start" \
         "(operator door UNAFFECTED). Cleaning partial output for a clean retry next boot." >&2
    rm -f "${OUT_DIR}/lead_ca.crt" "${OUT_DIR}/lead_ca.key" \
          "${OUT_DIR}/lead.crt" "${OUT_DIR}/lead.key" "${OUT_DIR}/lead.p12"
  fi
fi

# Push CERT_TTL to both provisioners' x509 max+default leaf duration. Idempotent
# (each update no-ops if already set). $1 = provisioner-password file. Requires trust
# already bootstrapped. Returns non-zero if ANY update failed, so the caller only
# records the marker (below) on a FULL success — a partial/failed sync is retried next boot.
_sync_claims() {
  _sc_rc=0
  for _prov in "${PROVISIONER}" enroll@team; do
    if step ca provisioner update "${_prov}" \
          --x509-max-dur "${CERT_TTL}" --x509-default-dur "${CERT_TTL}" \
          --admin-subject "${CA_ADMIN_SUBJECT:-step}" \
          --admin-provisioner "${PROVISIONER}" \
          --admin-password-file "$1" >/dev/null 2>&1; then
      echo "[cert-init]   ${_prov} max/default leaf dur -> ${CERT_TTL}"
    else
      echo "[cert-init]   WARN: could not raise ${_prov} leaf duration" >&2
      _sc_rc=1
    fi
  done
  return "${_sc_rc}"
}

# Operator mTLS trust bundle for nginx's ssl_client_certificate. step-ca is a TWO-TIER CA
# (root -> intermediate -> leaf): operator client certs are signed by the INTERMEDIATE, and
# nginx's ssl_client_certificate is BOTH its trust store AND the acceptable-CA list it
# advertises in the CertificateRequest. With root only, nginx advertises just the Root CA, so
# the agent's intermediate-issued cert is never sent (nginx sees no cert -> 403) and a
# force-sent leaf fails to verify (-> 400). Write /certs/operator_ca_bundle.crt = root +
# intermediate so nginx both advertises and trusts the intermediate. cert-init runs as root, so
# it can read step-ca's 0600 intermediate. Confirmed against the live door with openssl s_client.
#
# nginx HARD-depends on this bundle existing + parsing, so a bad write takes the operator door
# DOWN (worse than the 403 this fixes). Rules:
#   - LEAVE A COMPLETE BUNDLE ALONE: if a >=2-cert bundle already exists, only repair its perms
#     and return. We deliberately do NOT rebuild it. A rebuild on the idempotent restart path
#     would pair the fresh intermediate with the STALE ${ROOT} (root_ca.crt is not re-copied
#     here) and would also swap the intermediate out from under already-issued operator leaves.
#     A genuine step-ca re-init invalidates every operator cert and needs a full re-mint (delete
#     /certs), which is out of scope for this best-effort bundle write. This also keeps the
#     common restart fast + write-free.
#   - ATOMIC BUILD when the bundle is missing/incomplete: assemble root+intermediate in a temp,
#     verify it has >=2 certs, then `mv` into place, so nginx never sees an empty/truncated PEM.
#   - ROOT-ONLY FALLBACK (also atomic) only when the intermediate is unreadable AND no usable
#     bundle exists, so nginx can still START (mTLS 403s until a boot that can read the
#     intermediate), logging a WARN. Existing bundles are never downgraded.
# Orphaned temps from an interrupted prior run are swept first. All writes are non-fatal.
_write_operator_ca_bundle() {
  _inter="${CA_HOME}/certs/intermediate_ca.crt"
  _bundle="${OUT_DIR}/operator_ca_bundle.crt"
  rm -f "${_bundle}".tmp.* 2>/dev/null || true
  if [ -s "${_bundle}" ] && [ "$(grep -c "BEGIN CERT" "${_bundle}" 2>/dev/null)" -ge 2 ]; then
    chmod 0644 "${_bundle}" 2>/dev/null || true
    return 0
  fi
  _tmp="${_bundle}.tmp.$$"
  if [ -f "${ROOT}" ] && [ -f "${_inter}" ] \
     && cat "${ROOT}" "${_inter}" > "${_tmp}" 2>/dev/null \
     && [ "$(grep -c "BEGIN CERT" "${_tmp}" 2>/dev/null)" -ge 2 ]; then
    chmod 0644 "${_tmp}" 2>/dev/null || true
    mv -f "${_tmp}" "${_bundle}" 2>/dev/null || rm -f "${_tmp}" 2>/dev/null || true
  elif [ ! -s "${_bundle}" ] && [ -f "${ROOT}" ]; then
    rm -f "${_tmp}" 2>/dev/null || true
    echo "[cert-init]   WARN: intermediate_ca.crt unreadable; seeding ROOT-ONLY operator_ca_bundle.crt" \
         "(operator mTLS will 403 until the intermediate is readable)" >&2
    if cp "${ROOT}" "${_tmp}" 2>/dev/null; then
      chmod 0644 "${_tmp}" 2>/dev/null || true
      mv -f "${_tmp}" "${_bundle}" 2>/dev/null || rm -f "${_tmp}" 2>/dev/null || true
    fi
  else
    rm -f "${_tmp}" 2>/dev/null || true
  fi
  return 0
}

# Idempotent short-circuit: full cert set already minted.
if [ -f "${OUT_DIR}/trust.json" ] && [ -f "${OUT_DIR}/command-post.crt" ] \
   && [ -f "${OUT_DIR}/alice.crt" ] && [ -f "${OUT_DIR}/bob.crt" ]; then
  # Repair perms on the idempotent path too: an install minted by an older cert-init left the
  # PUBLIC root cert 0600 root-only, which crash-loops the non-root signer (USER app) with
  # "open /certs/root_ca.crt failed: permission denied". Safe to re-apply every boot — public
  # cert only; private keys stay 0600. Without this the skip-path (below) would exit before the
  # fresh-mint chmod ever runs, so an already-provisioned box never self-heals.
  [ -f "${ROOT}" ] && chmod 0644 "${ROOT}"
  _write_operator_ca_bundle   # (re)build the root+intermediate mTLS bundle so an already-
                              # provisioned box gains it without a full re-mint (fixes the
                              # operator-door 403/400: intermediate-issued client certs).
  # Fast path: the provisioner caps were already synced at THIS CERT_TTL. Skip with ZERO
  # CA I/O — a restart that changes nothing stays CA-INDEPENDENT (no fingerprint/bootstrap
  # round-trip), preserving startup latency + availability (downstream services gate on
  # this container via service_completed_successfully).
  if [ -f "${TTL_MARKER}" ] && [ "$(cat "${TTL_MARKER}" 2>/dev/null)" = "${CERT_TTL}" ]; then
    echo "[cert-init] certs present, CERT_TTL unchanged (${CERT_TTL}) -> skip"
    exit 0
  fi
  # CERT_TTL changed (or was never recorded): push the new cap to the CA so the signer's
  # matching --not-after request is not rejected. BOUNDED RETRY (not single-shot) so a
  # momentarily-unreachable step-ca does not silently leave the cap stale; but still
  # NON-FATAL — if the CA never answers we defer to the next boot (the marker is only
  # written on success) rather than wedging the whole stack.
  echo "[cert-init] certs present, CERT_TTL changed -> resyncing provisioner claims to ${CERT_TTL}"
  if [ -f "${ROOT}" ]; then
    _pf="$(mktemp)"; trap 'rm -f "${_pf}"' EXIT
    printf '%s' "${PROV_PASS}" > "${_pf}"
    _i=0; _boot=0
    while [ "${_i}" -lt 30 ]; do
      if step ca bootstrap --ca-url "${CA_URL}" \
            --fingerprint "$(step certificate fingerprint "${ROOT}")" --force >/dev/null 2>&1; then
        _boot=1; break
      fi
      _i=$((_i + 1)); sleep 1
    done
    if [ "${_boot}" = 1 ] && _sync_claims "${_pf}"; then
      printf '%s' "${CERT_TTL}" > "${TTL_MARKER}"
      echo "[cert-init]   provisioner claims resynced -> ${CERT_TTL}"
    else
      echo "[cert-init]   WARN: CA unreachable or sync incomplete; deferred to next boot (non-fatal)" >&2
    fi
  else
    echo "[cert-init]   WARN: no CA root present; claim resync skipped (non-fatal)" >&2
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
# The root cert is PUBLIC, and a non-root consumer reads it: the signer container runs
# as USER app (uid 10001, signer/Dockerfile) and reads root_ca.crt to bootstrap CA trust.
# The cp above inherits step-ca's 0600 root-only perms, which crash-loops the signer with
# "open /certs/root_ca.crt failed: permission denied". Make the public cert world-readable
# so any non-root reader can load it; private keys (*.key, *.p12) stay 0600 untouched.
chmod 0644 "${ROOT}"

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
# Record the applied CERT_TTL on a full success so later restarts fast-skip the CA round-trip
# (see the short-circuit above). A partial failure leaves no marker, so the next boot retries.
# `if` (not bare call) keeps set -e from aborting on a non-fatal provisioner-update failure.
if _sync_claims "${PASS_FILE}"; then printf '%s' "${CERT_TTL}" > "${TTL_MARKER}"; fi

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

# Publish the operator mTLS trust bundle now that root + intermediate are settled (see the
# _write_operator_ca_bundle definition above): nginx's ssl_client_certificate points at it.
_write_operator_ca_bundle

echo "[cert-init] done -> ${OUT_DIR}"
echo "[cert-init]   alice fp=${ALICE_FP} eng=${ENGAGEMENT}"
echo "[cert-init]   bob   fp=${BOB_FP} eng=${ENGAGEMENT}"
exit 0

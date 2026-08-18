-- Phase-2 enrolled operator->key ANCHOR cache (H1 trust anchoring). At enroll (and,
-- defence-in-depth, on the first trust-checked signed push) the CP records the operator's
-- leaf SPKI here, keyed by the cert fingerprint. The badge re-verify binds a stored tip
-- signature to one of THESE enrolled keys instead of the (tamperable) SPKI carried in the
-- operator_tip_sig row, so a DB-write attacker who inserts a self-consistent signature row
-- with their OWN key can no longer forge a 'signed/origin-proven' verdict.
--
-- THIS TABLE IS ONLY A FAST-PATH CACHE. The authoritative trust anchor is the off-box,
-- immutable mirror identity record (identity/<operator>/<fingerprint>.json, S3 Object Lock
-- GOVERNANCE, PutObject-only). A DB-write attacker CAN forge a row here, so the badge falls
-- back to this cache only when the mirror is unreachable/unconfigured and never treats a
-- DB-only anchor as fully proven (the reconciliation LOCAL_ONLY axis carries that caution).
--
-- One row per (operator, fingerprint): a cert is the hash of exactly one key, so the SPKI
-- for a fingerprint is stable; a cert rotation adds a new row rather than mutating one.

BEGIN;

CREATE TABLE IF NOT EXISTS operator_cert_keys (
    operator_id      TEXT NOT NULL,
    fingerprint      TEXT NOT NULL,              -- sha256 hex of the client leaf cert
    alg              TEXT NOT NULL DEFAULT '',   -- advisory label (verifier auto-detects)
    signer_spki_b64  TEXT NOT NULL,              -- leaf SubjectPublicKeyInfo (DER, base64)
    recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (operator_id, fingerprint)
);

-- Badge re-verify looks up every enrolled key for one operator.
CREATE INDEX IF NOT EXISTS ix_operator_cert_keys_operator
    ON operator_cert_keys (operator_id);

COMMIT;

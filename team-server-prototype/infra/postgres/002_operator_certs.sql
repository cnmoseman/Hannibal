-- Runtime, DB-backed trust store (Phase 1). Lets a lead add/revoke operators at
-- runtime: core.certs stays pure and PgStore reads trust straight from these
-- tables on every request, so there is no boot-time trust.json snapshot to go
-- stale. Applied after 001 by docker-entrypoint-initdb.d (lexical order).

BEGIN;

-- Global operator status. is_trusted_fingerprint requires 'active'. Today revoke
-- is per-cert (revoke_fingerprint tombstones one operator_certs row); this column
-- is the anchor for OPERATOR-level revoke ('active' -> 'revoked'), which lands with
-- the enrollment/revoke endpoints. Values: active | revoked.
ALTER TABLE operators ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';

-- One row per (operator, cert) over the operator's lifetime, so a cert can be
-- rotated or re-enrolled without losing history. A fingerprint is trusted iff it
-- has a row here with revoked_at IS NULL (and the operator is active). Revoke is a
-- tombstone (set revoked_at), never a DELETE, to keep the trust history auditable.
CREATE TABLE IF NOT EXISTS operator_certs (
    operator_id  TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    fingerprint  TEXT NOT NULL,                 -- sha256 hex of the client leaf cert
    enrolled_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ,                   -- NULL = live; set = revoked
    PRIMARY KEY (operator_id, fingerprint)
);

-- A LIVE fingerprint is globally unique (two operators can't share one cert), but
-- a revoked fingerprint may recur in history, so the uniqueness is partial. This
-- index also serves the is_trusted_fingerprint lookup.
CREATE UNIQUE INDEX IF NOT EXISTS ux_operator_certs_live_fp
    ON operator_certs (fingerprint) WHERE revoked_at IS NULL;

-- Backfill the trust store from the pre-existing single-cert column so a fleet
-- upgraded in place keeps working before anyone re-enrolls. Lower-case to match
-- is_trusted_fingerprint, which lower-cases the probe (an uppercase legacy value
-- would otherwise silently lose trust).
INSERT INTO operator_certs (operator_id, fingerprint)
    SELECT id, lower(cert_fingerprint) FROM operators
    ON CONFLICT (operator_id, fingerprint) DO NOTHING;

COMMIT;

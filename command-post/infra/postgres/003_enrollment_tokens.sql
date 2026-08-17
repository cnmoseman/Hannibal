-- One-time operator enrollment tokens (Phase 1). A lead mints a token for a
-- pending operator; the operator redeems it (with a CSR) at /v1/enroll. Only the
-- token HASH is stored, so a DB read cannot redeem a token. Applied after 002 by
-- docker-entrypoint-initdb.d (lexical order).

BEGIN;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash    TEXT PRIMARY KEY,               -- sha256 hex of the plaintext token
    operator_id   TEXT NOT NULL,                  -- the operator this token enrolls
    engagements   TEXT[] NOT NULL DEFAULT '{}',   -- engagements to grant on redeem
    created_by    TEXT NOT NULL DEFAULT '',       -- lead identity (named accounts later)
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,           -- short TTL; redeemable only before this
    used_at       TIMESTAMPTZ                     -- NULL until redeemed (single-use claim)
);

-- Find a lead's outstanding tokens for an operator (roster/reissue views).
CREATE INDEX IF NOT EXISTS ix_enrollment_tokens_operator
    ON enrollment_tokens (operator_id);

COMMIT;

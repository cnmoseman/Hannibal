-- Per-operator audit log (P3). Operators push their FULL local Hannibal audit_log
-- (every command, with the semantic event_type and the output/source_ip the lossy
-- command_log feed drops) to POST /v1/audit. Each engagement+operator has its OWN
-- hash chain: seq is dense per (engagement_id, operator_id), entry_hash links via
-- prev_hash back to GENESIS, and the chain commits to the semantic fields so a
-- post-ingest edit trips core.operator_audit.verify_operator_chain. Append-only,
-- one-way, deduped per (engagement, operator, fingerprint) so a retry is harmless.
-- ts is TEXT (the exact operator-supplied string, not timestamptz) so the hashed
-- value round-trips byte-identical on read and the chain still verifies.

BEGIN;

CREATE TABLE IF NOT EXISTS operator_audit (
    engagement_id  TEXT NOT NULL,
    operator_id    TEXT NOT NULL,
    seq            BIGINT NOT NULL,              -- dense per (engagement, operator) chain index
    fingerprint    TEXT NOT NULL,               -- dedup identity (incl. event_type)
    ts             TEXT NOT NULL DEFAULT '',     -- operator-supplied instant, hashed verbatim
    event_type     TEXT NOT NULL DEFAULT '',     -- proposed|approved|rejected|executed|blocked
    agent_name     TEXT NOT NULL DEFAULT '',
    command        TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    output         TEXT NOT NULL DEFAULT '',
    source_ip      TEXT NOT NULL DEFAULT '',
    exit_code      INTEGER,
    payload_hash   TEXT NOT NULL,               -- sha256 of canonical json(semantic fields)
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL,
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, operator_id, seq)
);

-- Dedup key: a replayed row (same operator, same content+event_type) collapses.
CREATE UNIQUE INDEX IF NOT EXISTS ux_operator_audit_fp
    ON operator_audit (engagement_id, operator_id, fingerprint);

-- Read path groups by engagement (then by operator in the app).
CREATE INDEX IF NOT EXISTS ix_operator_audit_engagement
    ON operator_audit (engagement_id);

COMMIT;

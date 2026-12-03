-- Command Post schema. Append-only event log + reconciled aggregate.
-- Mirrors core/ dataclasses and the server tables in command_post/.
-- Apply once at container init (docker-entrypoint-initdb.d).

BEGIN;

-- Operators known to the fleet. cert_fingerprint is the mTLS trust anchor;
-- core.certs.is_trusted checks membership of this set.
CREATE TABLE IF NOT EXISTS operators (
    id                TEXT PRIMARY KEY,           -- e.g. "alice"
    cert_fingerprint  TEXT UNIQUE NOT NULL,       -- sha256 hex of client leaf cert
    display_name      TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Engagement-scoped RBAC. An operator may push only to engagements it is
-- enrolled in (core.certs.authorize).
CREATE TABLE IF NOT EXISTS engagement_enrollment (
    operator_id    TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    engagement_id  TEXT NOT NULL,
    enrolled_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (operator_id, engagement_id)
);
CREATE INDEX IF NOT EXISTS ix_enrollment_engagement
    ON engagement_enrollment (engagement_id);

-- Append-only event log. GET /v1/pull pages over this by monotonic seq
-- (core.cursor). Never UPDATE/DELETE rows here.
CREATE TABLE IF NOT EXISTS event_log (
    seq            BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    operator_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    kind           TEXT NOT NULL,                 -- e.g. "push", "merge"
    payload        JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS ix_event_log_engagement_seq
    ON event_log (engagement_id, seq);

-- Reconciled cross-operator aggregate. Merge key IS (engagement_id, fingerprint):
-- the same fingerprint from two operators collapses to ONE row; reported_by is
-- the UNION of operator ids; freshest last_seen wins for display fields.
CREATE TABLE IF NOT EXISTS findings_agg (
    engagement_id  TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    source         TEXT NOT NULL,
    severity       TEXT NOT NULL,
    title          TEXT NOT NULL,
    asset          TEXT NOT NULL,
    reported_by    TEXT[] NOT NULL DEFAULT '{}',  -- union of operator ids
    first_seen     TIMESTAMPTZ NOT NULL,
    last_seen      TIMESTAMPTZ NOT NULL,
    data           JSONB NOT NULL DEFAULT '{}'::jsonb,
    promoted       BOOLEAN NOT NULL DEFAULT false, -- sticky operator triage (P1)
    PRIMARY KEY (engagement_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS ix_findings_agg_promoted
    ON findings_agg (engagement_id, promoted);
CREATE INDEX IF NOT EXISTS ix_findings_agg_severity
    ON findings_agg (engagement_id, severity);

-- Hash-chained, tamper-evident audit (core.audit_chain). seq is dense and
-- gapless; entry_hash chains via prev_hash back to GENESIS_PREV.
CREATE TABLE IF NOT EXISTS audit_chain (
    seq            BIGINT PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL,
    operator_id    TEXT NOT NULL,
    action         TEXT NOT NULL,
    payload_hash   TEXT NOT NULL,                 -- sha256 of canonical json(payload)
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL
);

-- Idempotency ledger. POST /v1/push carries Idempotency-Key; a replayed batch
-- returns the stored result without re-applying (core.idempotency).
CREATE TABLE IF NOT EXISTS idempotency (
    key         TEXT PRIMARY KEY,
    result      JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Command log (P2). Operators push their local Hannibal audit_log (commands run)
-- to POST /v1/activity for the ops dashboard's tempo/coverage metrics. Deduped on
-- a per-command fingerprint so two operators syncing the same engagement log
-- collapse to one row (reported_by unions), like findings. The server never runs
-- these commands — it only aggregates the record of them.
CREATE TABLE IF NOT EXISTS command_log (
    engagement_id  TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,   -- sha256(engagement+ts+agent+command+target)
    ts             TIMESTAMPTZ NOT NULL,
    agent_name     TEXT NOT NULL DEFAULT '',
    command        TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    target_host    TEXT NOT NULL DEFAULT '',   -- host the command named (bare, no scheme/port)
    target_ip      TEXT NOT NULL DEFAULT '',   -- IP it resolved to on the operator's box
    target_url     TEXT NOT NULL DEFAULT '',   -- website URL when the target carried a scheme
    exit_code      INTEGER,
    blocked        BOOLEAN NOT NULL DEFAULT false,
    reported_by    TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (engagement_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS ix_command_log_eng_ts ON command_log (engagement_id, ts);

COMMIT;

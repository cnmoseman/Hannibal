-- Assignments (Phase 2): a lead directs an operator to a target (host / ip / cve /
-- asset). The operator pulls their own over mTLS and advances the status
-- (assigned -> in_progress -> done). Applied after 004 by initdb (lexical order).

BEGIN;

CREATE TABLE IF NOT EXISTS assignments (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    operator_id   TEXT NOT NULL,
    target_type   TEXT NOT NULL,                 -- host | ip | cve | asset
    target_value  TEXT NOT NULL,
    note          TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'assigned',  -- assigned | in_progress | done
    assigned_by   TEXT NOT NULL DEFAULT '',       -- lead username (audit)
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_assignments_operator ON assignments (operator_id);
CREATE INDEX IF NOT EXISTS ix_assignments_engagement ON assignments (engagement_id);

COMMIT;

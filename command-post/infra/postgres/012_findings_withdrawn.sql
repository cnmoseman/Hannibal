-- Finding withdrawal + engagement archive (CP gaps #1/#2). Withdraw-never-delete: a retraction
-- is an appended, per-operator fact, and visibility is a derived flag so active lead views hide
-- it while the row + full reported_by/withdrawn_by history persist. Nothing is ever DELETEd.
--
-- withdrawn_by  : operators who retracted this finding (mirrors reported_by; REPLACE-persisted).
-- withdrawn     : materialized visibility = lead_withdrawn OR (reported_by non-empty AND
--                 reported_by <= withdrawn_by). One still-asserting reporter keeps it visible.
-- lead_withdrawn: separate, sticky, lead-owned hide (gap #2); OR-ed into withdrawn; an operator
--                 re-push can never clear it (INSERT-only in _upsert_agg, like promoted).
-- engagements.archived: a lead hides a whole engagement (e.g. one deleted on HC) from active views.
--
-- Applied IN-PROCESS by apply_migrations() at boot (NOT an initdb mount) — matches the 008-010
-- runner-only precedent. Idempotent (a legacy volume replays every file) and self-transactional.

BEGIN;

ALTER TABLE findings_agg
    ADD COLUMN IF NOT EXISTS withdrawn        BOOLEAN     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS withdrawn_by     TEXT[]      NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS lead_withdrawn   BOOLEAN     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS withdrawn_reason TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS withdrawn_at     TIMESTAMPTZ;

ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS archived    BOOLEAN     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS archived_by TEXT        NOT NULL DEFAULT '';

-- Partial index keeps the common "active findings" read fast as withdrawn rows accumulate.
CREATE INDEX IF NOT EXISTS ix_findings_agg_active ON findings_agg (engagement_id) WHERE NOT withdrawn;

COMMIT;

-- Operator presence + assignment depth (ITEM 9). Presence is a per-operator, per-engagement
-- last_seen heartbeat, SERVER-stamped at the mTLS chokepoints (never client-supplied), so the
-- Command Post can show live online/idle/stale dots and fire a REAL "operator joined" instead of
-- inferring it from the findings-contributor count. Assignment depth adds priority + an operator
-- 'declined' path (with a reason) + a reassign audit trail (reassigned_from).
--
-- operator_presence: composite PK (operator_id, engagement_id) gives precise per-engagement
--   presence; a global last_seen is MAX over an operator's rows. engagement_id defaults to '' so a
--   bare beacon (no engagement) still records liveness. last_seen is now()-stamped by the app.
--
-- assignments += priority (low|normal|high|urgent), decline_reason, reassigned_from.
--
-- Applied IN-PROCESS by apply_migrations() at boot (NOT an initdb mount) — matches the 008-012
-- runner-only precedent. Idempotent (a legacy volume replays every file) and self-transactional
-- (no CREATE INDEX CONCURRENTLY — the runner is one-transaction-per-file).

BEGIN;

CREATE TABLE IF NOT EXISTS operator_presence (
    operator_id   TEXT        NOT NULL,
    engagement_id TEXT        NOT NULL DEFAULT '',
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity TEXT        NOT NULL DEFAULT '',
    source_ip     TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (operator_id, engagement_id)
);

CREATE INDEX IF NOT EXISTS ix_operator_presence_eng
    ON operator_presence (engagement_id, last_seen);

ALTER TABLE assignments
    ADD COLUMN IF NOT EXISTS priority        TEXT NOT NULL DEFAULT 'normal',  -- low|normal|high|urgent
    ADD COLUMN IF NOT EXISTS decline_reason  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS reassigned_from TEXT NOT NULL DEFAULT '';

COMMIT;

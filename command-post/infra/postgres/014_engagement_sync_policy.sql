-- Engagement sync policy (LEAD WINS). Per engagement, the lead sets ONE authoritative sync
-- mode ('auto' | 'manual') that applies to every enrolled operator. The operator's local
-- auto_sync flag is only the DEFAULT used when the lead has set no policy for that engagement;
-- an operator keeps a hard local kill-switch (command_post.enabled=false / env kill) regardless.
--
-- engagement_sync_policy: engagement-wide row is operator_id='' (the ONLY row written today).
--   The composite PK (engagement_id, operator_id) keeps room for per-operator overrides later
--   WITHOUT a migration; there is no per-operator UI now. mode defaults to 'auto', set_by names
--   the lead who set it (attribution), updated_at is now()-stamped on every write.
--
-- Applied IN-PROCESS by apply_migrations() at boot (NOT an initdb mount) — matches the 008-013
-- runner-only precedent. Idempotent (a legacy volume replays every file) and self-transactional
-- (no CREATE INDEX CONCURRENTLY — the runner is one-transaction-per-file).

BEGIN;

CREATE TABLE IF NOT EXISTS engagement_sync_policy (
    engagement_id TEXT        NOT NULL,
    operator_id   TEXT        NOT NULL DEFAULT '',
    mode          TEXT        NOT NULL DEFAULT 'auto',
    set_by        TEXT        NOT NULL DEFAULT '',
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, operator_id)
);

COMMIT;

-- Command Post box-wide settings (KV). Lead-set operational config that must survive a
-- container restart WITHOUT a redeploy — today the notifier (server-push alerts), which the
-- lead configures live from the dashboard instead of hand-editing .env + rebuilding the stack.
--
-- cp_settings: one JSONB row per setting key ('notifier' is the only key written today). The
--   generic key/value shape keeps room for future lead-set runtime config with NO new migration.
--   value is a JSON object; set_by names the lead who last wrote it; updated_at is now()-stamped.
--
-- Effective config = a stored row WINS over the COMMAND_POST_* env default (so the installer/env
-- can seed a default and the UI can override it live). A missing row falls back to env.
--
-- SECRETS NOTE: value may carry a credential (SMTP password). It is plaintext-at-rest in the same
--   pgdata volume that already holds the lead password hash — protected by box security and, when
--   enabled, the same at-rest blob encryption. The read API never echoes the password back.
--
-- Applied IN-PROCESS by apply_migrations() at boot (NOT an initdb mount) — matches the 008-014
-- runner-only precedent. Idempotent (a legacy volume replays every file) and self-transactional.

BEGIN;

CREATE TABLE IF NOT EXISTS cp_settings (
    key        TEXT        PRIMARY KEY,
    value      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    set_by     TEXT        NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;

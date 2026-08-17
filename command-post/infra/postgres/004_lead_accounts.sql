-- Named lead accounts (Phase 1). The humans who manage the Command Post: create
-- operators, issue enrollment tokens, assign work. Named (not one shared admin) so
-- the audit chain's created_by identifies who acted. Passwords are stored only as
-- a salted PBKDF2 hash (core.leads). Applied after 003 by initdb (lexical order).

BEGIN;

CREATE TABLE IF NOT EXISTS lead_accounts (
    username       TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL,                 -- pbkdf2_sha256$iters$salt$hash
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;

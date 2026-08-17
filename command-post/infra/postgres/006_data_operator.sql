-- Data ownership for cross-operator merge convergence.
-- Tracks which operator set an aggregate's current `data` (host blob + enrichment). At a
-- last_seen tie only that owner may change the data (core/fingerprint.py merge), so an
-- operator can edit/revert their own host data and a co-reporter can neither seize nor wipe
-- it, while a strictly-newer scan still transfers ownership. Idempotent (see the migration
-- contract in db.py): legacy rows default to '' (ownerless -> first subsequent writer claims).
ALTER TABLE findings_agg ADD COLUMN IF NOT EXISTS data_operator TEXT NOT NULL DEFAULT '';

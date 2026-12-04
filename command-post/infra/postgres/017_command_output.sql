-- Per-command OUTPUT on the command log, so an asset's Scan Output can show what each operator
-- command returned. Pushed capped (8000 chars) by the client and re-capped on ingest; the full
-- output stays in operator_audit under the hash chain.
--
--   output          : the capped output, sealed with the CP data key (crypto.wrap_text), NULL
--                     until a client that sends output has synced the row
--   output_full_len : the untruncated length, so the UI can say the copy was truncated
--
-- Idempotent: ADD COLUMN IF NOT EXISTS. Not part of the command fingerprint, so dedup/resync is
-- unaffected; an existing row is backfilled once by the next sync (see PgStore.add_commands).
ALTER TABLE command_log ADD COLUMN IF NOT EXISTS output          TEXT;
ALTER TABLE command_log ADD COLUMN IF NOT EXISTS output_full_len INTEGER NOT NULL DEFAULT 0;

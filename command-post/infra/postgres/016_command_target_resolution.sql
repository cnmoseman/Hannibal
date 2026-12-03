-- Per-command target resolution, captured on the operator's box at run time and pushed with the
-- command log, so the CP can attribute an operator-run command to the matching asset even across
-- hostname <-> IP (e.g. `curl https://dns.google` lands on the 8.8.8.8 asset).
--
--   target_host : the host the command named (bare, scheme/port/userinfo stripped)
--   target_ip   : the IP that host resolved to on the operator's box (the literal when already an IP)
--   target_url  : the website URL when the target carried a scheme (else '')
--
-- Idempotent: ADD COLUMN IF NOT EXISTS, so re-running (fresh initdb volume + this runner) is safe.
-- These are metadata only — NOT part of the command fingerprint — so dedup/resync is unaffected.
ALTER TABLE command_log ADD COLUMN IF NOT EXISTS target_host TEXT NOT NULL DEFAULT '';
ALTER TABLE command_log ADD COLUMN IF NOT EXISTS target_ip   TEXT NOT NULL DEFAULT '';
ALTER TABLE command_log ADD COLUMN IF NOT EXISTS target_url  TEXT NOT NULL DEFAULT '';

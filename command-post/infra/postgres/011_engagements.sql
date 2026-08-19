-- Engagement metadata (HC -> CP). Each enrolled engagement's friendly name + type +
-- current phase, pushed by the Hannibal Client at POST /v1/meta so the CP picker can
-- render a name + type badge + phase badge instead of a bare engagement id.
--
-- HC OWNS the data: it overwrites the row on every sync (upsert), so the CP never
-- cleans this table on revoke/rename — a stale row simply gets overwritten on the next
-- push, and an id with no row yet degrades gracefully to id-only rendering. There is NO
-- foreign key from other tables to this one: an engagement can carry findings/audit
-- with no metadata row yet (pre-first-sync), and metadata can exist for an engagement
-- that has not pushed a finding yet (enrolled-but-empty, e.g. Cannae).
--
-- KEYED on engagement_id (the same id used across findings_agg / engagement_enrollment /
-- operator_audit). All text columns are NOT NULL DEFAULT '' so an absent/empty field on
-- the wire stores as the empty string (the picker omits any badge whose field is empty).

BEGIN;

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id   TEXT PRIMARY KEY,
    name            TEXT NOT NULL DEFAULT '',
    engagement_type TEXT NOT NULL DEFAULT '',
    phase           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;

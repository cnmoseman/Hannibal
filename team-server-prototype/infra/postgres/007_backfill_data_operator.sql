-- Backfill data ownership for rows that predate 006 (data_operator = '').
-- Without this they would be "ownerless" until their next data-changing push, and merge no longer
-- lets an ownerless row be claimed at a tie (to avoid a co-reporter wipe window). Seed the owner
-- with the GREATEST reporter — the exact operator that would have won the pre-change
-- `max(reported_by)` tie, so this is behavior-preserving for the initial state and closes the
-- window in one shot. Idempotent (see the migration contract in db.py): once seeded the rows no
-- longer match, and new rows already carry an owner from the first writer.
UPDATE findings_agg
   SET data_operator = (SELECT max(o) FROM unnest(reported_by) AS o)
 WHERE (data_operator = '' OR data_operator IS NULL)
   AND array_length(reported_by, 1) >= 1;

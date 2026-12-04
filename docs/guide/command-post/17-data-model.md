# Data model & schema

> [Documentation](README.md) / Data model & schema

**What it is.** The Postgres schema behind the Command Post: every table, what it holds, and how the numbered migrations built it up. The app runs against Postgres when `DATABASE_URL` is set; without it, an in-memory store with the identical method surface backs the tests. This page is the reference for what actually persists.

## The tables

| Table | Holds | Key |
|---|---|---|
| `operators` | The roster: `id`, `cert_fingerprint`, `display_name`, `status` (`active`/`revoked`), `created_at`. | `id` |
| `operator_certs` | The runtime trust store: one row per (operator, cert) with `enrolled_at` and `revoked_at` (NULL = live). | `(operator_id, fingerprint)` |
| `engagement_enrollment` | Engagement-scoped RBAC: which operator is enrolled in which engagement. | `(operator_id, engagement_id)` |
| `engagements` | HC-pushed engagement metadata (`name`, `engagement_type`, `phase`) so the picker shows a name + badges instead of a bare id. Upserted every sync. | `engagement_id` |
| `enrollment_tokens` | One-time join tokens: `token_hash`, `operator_id`, `engagements[]`, `created_by`, `expires_at`, `used_at`. | `token_hash` |
| `lead_accounts` | Named lead logins: `username`, `password_hash` (`pbkdf2_sha256$…`). | `username` |
| `findings_agg` | The reconciled cross-operator aggregate: identity + `reported_by[]`, `first_seen`, `last_seen`, `data`, `data_operator`, `promoted`. | `(engagement_id, fingerprint)` |
| `event_log` | The append-only feed `/v1/pull` pages: `seq`, `ts`, `operator_id`, `engagement_id`, `kind`, `payload`. | `seq` |
| `command_log` | Deduplicated operator command activity: `agent_name`, `command`, `target`, `exit_code`, `blocked`, `reported_by[]`, the target as resolved on the operator's box (`target_host`, `target_ip`, `target_url`), and the capped `output` (encrypted when at-rest encryption is on) with its `output_full_len`. | `(engagement_id, fingerprint)` |
| `audit_chain` | The hash-chained audit log: `seq`, `ts`, `operator_id`, `action`, `payload_hash`, `prev_hash`, `entry_hash`. | `seq` |
| `operator_audit` | Each operator's local Hannibal audit log, synced up: `seq`, `event_type`, `command`, `target`, `output`, `source_ip`, `exit_code`, plus the chain hashes. One hash chain per engagement and operator. | `(engagement_id, operator_id, seq)` |
| `operator_tip_sig` | Phase-2 per-batch tip signatures: `seq`, `entry_hash`, `sig_b64`, `signer_spki_b64` — an operator's signature over its audit-chain tip, re-verified for the Audit-tab origin badge. | `(engagement_id, operator_id, seq)` |
| `operator_cert_keys` | Phase-2 key-anchor cache: an enrolled operator leaf's SPKI keyed by cert fingerprint, used to re-verify a stored tip signature against an enrolled key. Fast-path cache; the off-box mirror is authoritative. | `(operator_id, fingerprint)` |
| `assignments` | Lead → operator target directives: `target_type`, `target_value`, `note`, `status`, `assigned_by`, timestamps. | `id` |
| `idempotency` | The push replay ledger: `key`, `result`, `created_at`. | `key` |
| `schema_migrations` | Migration bookkeeping: which SQL files have been applied. | `filename` |

## The migrations, 001 to 017

Each migration is idempotent (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`) and self-contained in one transaction:

- **001: base schema.** `operators`, `engagement_enrollment`, `event_log`, `findings_agg`, `audit_chain`, `idempotency`, `command_log`. The whole P0 surface: aggregate findings, the pull feed, the audit chain, the idempotency ledger, and the P2 command log.
- **002: operator certs.** Adds `operators.status` (the revoke anchor) and the `operator_certs` runtime trust store, with a **partial unique index** enforcing that a *live* fingerprint is globally unique. Backfills from the legacy single `cert_fingerprint`. This is what moved trust from a static `trust.json` to a live, revocable store.
- **003: enrollment tokens.** The `enrollment_tokens` table: hashed, single-use, short-TTL join tokens.
- **004: lead accounts.** The `lead_accounts` table: named, PBKDF2-hashed lead logins, so the audit's `created_by`/`assigned_by` names a real human.
- **005: assignments.** The `assignments` table: Phase 2 lead-to-operator target directives.
- **006: data ownership.** Adds `findings_agg.data_operator` (default `''`), the column that makes the merge converge: at a `last_seen` tie only the owner may change `data`; a strictly-newer scan transfers ownership. Legacy rows start ownerless.
- **007: backfill data ownership.** Seeds `data_operator` on pre-006 rows to the operator the old `max(reported_by)` tie-break would have picked, behavior-preserving, closing the ownerless window in one idempotent pass.
- **008: per-operator audit log.** The `operator_audit` table: each operator's full local Hannibal audit log, synced up and hash-chained per engagement and operator. Append-only, deduped on `(engagement_id, operator_id, fingerprint)`, with `ts` stored as text so the hashed value round-trips and verification holds. Backs the Audit tab and `GET /v1/audit`.
- **009: operator tip signatures.** The `operator_tip_sig` table (Phase 2): an operator's signature over its audit-chain batch **tip**, keyed `(engagement_id, operator_id, seq)` with `entry_hash`, `sig_b64`, and the signer leaf `signer_spki_b64` for post-request re-verify. Proves **origin** on the Audit tab: only the operator key can produce a tip signature that verifies against the enrolled leaf.
- **010: operator key anchors.** The `operator_cert_keys` table (Phase 2): the enrolled leaf's SPKI keyed by cert fingerprint, so the badge re-verifies a stored tip signature against an *enrolled* key rather than the (tamperable) SPKI carried in the signature row. A fast-path cache; the off-box mirror stays authoritative.
- **011: engagement metadata.** The `engagements` table: each engagement's friendly `name`, `engagement_type`, and `phase`, pushed by the Hannibal client at `POST /v1/meta` so the picker renders a name with type and phase badges. HC-owned and upserted every sync; no other table has a foreign key to it.
- **012: finding withdrawal.** Adds `findings_agg.withdrawn_by`, the derived `withdrawn` flag and the sticky lead-owned `lead_withdrawn`, plus `engagements.archived`. Withdraw-never-delete: a retraction is an appended fact, and active views hide the row while its history persists.
- **013: presence and assignment depth.** The `operator_presence` table (a per-operator, per-engagement `last_seen` stamped by the server at the mTLS chokepoints, behind the online/idle/stale dots), and `assignments.priority`, `decline_reason` and `reassigned_from`.
- **014: engagement sync policy.** The `engagement_sync_policy` table: the lead's one authoritative `auto`/`manual` sync mode per engagement. An operator's local auto-sync flag is only the default when no policy is set.
- **015: Command Post settings.** The `cp_settings` key/value table for lead-set runtime config that survives a restart without a redeploy (today, the notifier).
- **016: command target resolution.** Adds `command_log.target_host`, `target_ip` and `target_url`: the command's target as resolved on the operator's box at run time, which the Assets tab uses to attribute the command to the right asset. Metadata only, not part of the fingerprint.
- **017: command output.** Adds `command_log.output` (capped at 8,000 characters, sealed with the data key when at-rest encryption is on) and `output_full_len`, shown collapsed under the command in an asset's Scan Output. Not part of the fingerprint; a row first synced without output is backfilled once by the next sync and never overwritten.

## The migration runner

`docker-entrypoint-initdb.d` runs the SQL files **only on a fresh volume**. For an *existing* volume, the app applies pending migrations at boot: it creates `schema_migrations`, reads the applied set, and runs each unapplied file in order.

> [!IMPORTANT]
> Every migration must be idempotent, because a legacy volume that predates the `schema_migrations` table has an empty applied-set, so the runner re-executes **every** file to guarantee the newest lands. Each file runs in a single transaction, which is why statements that can't run transactionally (e.g. `CREATE INDEX CONCURRENTLY`) aren't used here. A non-idempotent statement would fail and, since the app leaves the call uncaught, refuse to boot. A loud failure by design.

## In-memory parity

When `DATABASE_URL` is unset the app uses a `MemoryStore` that exposes the exact same method surface as the Postgres `PgStore`. This is what lets the entire test suite run stdlib-only, with no database: the store is swapped, the logic is identical.

## Tips & gotchas

- **`(engagement_id, fingerprint)` is the aggregate PK.** The same fingerprint under two engagements is two rows, which is why single-finding reads require the engagement id.
- **Revoke is a tombstone.** `operator_certs.revoked_at` is set, the row is never deleted; history stays intact and the partial unique index frees the fingerprint.
- **`reported_by` is a set/array.** Two operators reporting one finding produce one row with both ids. The union is the point.
- **Migrations are re-runnable.** Never write a non-idempotent migration; the runner may execute it more than once on a legacy volume.

---
**Related:** [04. Core concepts](04-core-concepts.md), [16. Deployment](16-deployment.md), [15. Audit chain](15-audit-chain.md)

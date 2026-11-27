# The sync protocol

> [Documentation](README.md) / The sync protocol

**What it is.** How findings actually get from an operator's local Hannibal Client into the Command Post's aggregate. A deliberately thin **operator agent** reads the local findings database read-only, marshals each row into a wire finding, and pushes batches over mTLS. All the identity and dedup intelligence lives server-side in `core/`; the agent "only moves bytes."

## Reading the local store (read-only)

The agent opens the HC's local SQLite findings database in **read-only** mode (`?mode=ro`). It can never write local Hannibal state. It selects only **active, non-false-positive, in-scope** findings for one engagement:

```sql
SELECT fingerprint, source, severity, title, asset, endpoint, category,
       cve_ids, attack_technique_id, cvss, exploitable, created_at, last_seen, data_json
FROM findings
WHERE engagement_id = ? AND active = 1 AND false_positive = 0 AND out_of_scope = 0
ORDER BY last_seen ASC, id ASC
```

It is tolerant of an older HC schema: if the `exploitable` column doesn't exist yet, it drops it from the query so an un-migrated database still syncs.

## Marshaling a finding

Each row becomes a wire **finding** with nine top-level fields (`engagement_id`, `fingerprint`, `source`, `severity`, `title`, `asset`, `operator_id`, `last_seen`, and `data`), everything else folded under `data`:

- **The operator id is stamped by the agent**, from its own identity. The local database has no operator column. Identity comes from the cert/config, not the data.
- **A missing fingerprint is synthesized** with the same field-separated SHA-256 formula the HC uses, over `(engagement_id, source, asset, title)`, so a fingerprint-less manual row still reconciles server-side instead of being dropped.
- **`data` folds** the parsed `data_json` blob plus `endpoint`, `category`, `cve_ids`, `cvss`, `exploitable`, `created_at`, and the `attack_technique_id` (renamed to `data.technique`). Anything already inside `data_json` (the per-asset **host blob**, `tech` tags, the `kev` flag) passes through untouched. A malformed `data_json` is swallowed so one bad row never aborts a sync.

## Pushing batches

The agent chunks findings into batches (500 by default) and POSTs each to `/v1/push`. The push body is `{operator_id, engagement_id, findings: [...]}`. Two things make it safe to retry:

### Idempotency

Every batch carries an **`Idempotency-Key`** header: a SHA-256 over a canonical, **sorted** JSON of the batch's `{operator, engagement, items}`, where each item includes the mutable fields (severity, title, `last_seen`, the serialized `data`), not just the fingerprint. Two consequences:

- **Order-invariant**: a shuffled but otherwise identical batch produces the *same* key, so a blind retry is recognized as a replay and applied as a no-op.
- **Update-sensitive**: a genuine change produces a *new* key, so it flows through the merge instead of being swallowed as a replay.

> [!IMPORTANT]
> The replay short-circuit only fires when the key was seen **and** the merge yields no change. An exact revert whose content collides with a seen key still applies, because the server computes the merge first and only skips a replay that would truly be a no-op. Retry-safety means the caller can re-invoke `run_once` without double-counting. There is no hidden retry loop or backoff inside the push path itself.

### The delta

The push returns a delta: new / updated / operators-added counts, the changed fingerprints, and a cursor. A replay is flagged `idempotent_replay: true` and its count is deliberately **not** added to the pushed total, so retries don't inflate the numbers.

## Auto-advancing assignments

When a push touches a target an operator is assigned to (a matching asset/host/ip name, or a CVE in the finding's `cve_ids`), the CP auto-advances that operator's `assigned` assignment to `in_progress`. This is best-effort and operator-scoped: it only ever advances the pushing operator's own work, and never reopens something already in-progress or done.

## The audit-log feed

**Every command an operator ran, kept whole and tamper-evident.** Alongside the findings push, the agent syncs the operator's local Hannibal `audit_log` to `POST /v1/audit`. This is the *full* record: the semantic `event_type` (proposed, approved, rejected, executed, blocked), the command, target, output, exit code, and source IP. It is the richer companion to the command-tempo activity feed, which keeps only the handful of columns the tempo chart needs.

`read_audit` reads the local `audit_log` read-only, ordered by row id, so the Command Post links each operator's entries in the order they were run. The push is **best-effort**: like the activity push it is wrapped so a failure only warns and never fails the findings sync, and an older Hannibal with no `audit_log` table syncs nothing rather than erroring.

### The per-operator hash chain

The Command Post gives each engagement-and-operator pair its own hash chain, built with the same primitives as the management audit chain (see [Audit chain](15-audit-chain.md)). Each entry commits to its semantic fields and links to the one before it, so an edit, reorder, or splice of a stored row after ingest trips verification and that operator's badge flips from verified to tampered. The store is append-only and deduped per operator, so a retry, or the same entry pushed twice, collapses instead of duplicating. The dedup identity includes `event_type`, so the same command recorded first as proposed and later as executed stays two distinct entries.

> [!NOTE]
> Identity is the cert, never the body. The chain's operator is the authenticated client, so an entry can never claim it was run by someone else. `output` and `source_ip` ride along because seeing them is the point of the richer feed; review whether your engagement wants command output leaving operator boxes before you enable the local-DB push.

## The advisory pull

The agent also keeps a **cursor** warm by paging `/v1/pull`, an append-only, engagement-scoped event feed. In this prototype the pull is **advisory only**. It does not mutate local HC state; it exists so the offline-first, two-way future (server → operator) has its plumbing in place. The cursor is an opaque base64 token over a monotonic sequence number, persisted atomically to a small JSON file so paging resumes across runs.

## The mTLS client

The agent presents its client leaf via an explicit TLS context (`load_cert_chain`), verifies the CP against the team CA, and speaks to `https://nginx:8443`, the nginx mTLS terminator, not the app directly. There is no auth header; the client cert *is* the identity. It waits for the CP to be ready (`/healthz`) before pushing.

## Tips & gotchas

- **The agent never writes local state.** Read-only DB, one-way push. The pull is a warm cursor, nothing more.
- **Identity is the cert, not the payload.** A body `operator_id` that disagrees with the cert is rejected. The agent stamps the cert's operator, and the server binds to the cert regardless.
- **Sample mode is deterministic.** With no local DB the agent pushes two fixed sample findings with a frozen `last_seen`, so container restarts replay instead of double-counting. Useful for the e2e test and demos.
- **`data.cve_ids` is the canonical CVE key** on the wire and everywhere downstream.

---
**Related:** [04. Core concepts](04-core-concepts.md), [09. Assets tab](09-assets-tab.md), [18. API reference](18-api-reference.md)

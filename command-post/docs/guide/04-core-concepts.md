# Core concepts

> [Documentation](README.md) / Core concepts

**What it is.** The vocabulary the rest of the guide assumes: what a finding is, how the same finding from two operators becomes one row, what an engagement and an assignment mean, and who the two kinds of user are. Every term here maps to a module in the pure `core/` package, so this page doubles as a map of the reconciliation logic. [Architecture](19-architecture.md) shows how they wire together.

## Finding and aggregate

A **finding** is one operator's immutable report of one thing they found: its `engagement_id`, `fingerprint`, `source` (the tool), `severity`, `title`, `asset`, the reporting `operator_id`, a `last_seen` timestamp, and a free-form `data` blob (enrichment: tech tags, CVE ids, KEV flag, the per-asset host blob, and more).

An **aggregate** (`AggFinding`) is the reconciled row the CP actually stores: the same identity fields, plus a `reported_by` **set** of every operator who has reported it, a `first_seen`/`last_seen` span, the current `data`, a `data_operator` (who owns the `data` right now), and a sticky `promoted` triage flag.

## Fingerprint: the identity of a finding

A finding's identity is its **fingerprint**: a field-separated SHA-256.

```
fingerprint = sha256( engagement_id ␟ source ␟ <identity parts...> )     # ␟ = ASCII unit separator 0x1f
```

The same finding across rescans and across operators produces the same fingerprint. Production findings arrive already fingerprinted by the HC; the CP only recomputes one when a manual/fingerprint-less row comes through, using the same formula so it still reconciles instead of being dropped.

The CP's cross-operator merge key is **`(engagement_id, fingerprint)`**: that pair, and only that pair, decides whether two reports are "the same finding."

## The merge: freshest-wins, union of reporters

When a push arrives, `core.fingerprint.merge` folds the incoming findings into a **copy** of the existing aggregates (copy-on-write: the live map is never mutated mid-merge) and returns the new map plus a delta. The rules:

- **New fingerprint** → a fresh aggregate; `reported_by = {operator}`; `first_seen = last_seen`; the first writer owns the `data`.
- **Known fingerprint** →
  - **Union the reporter**: add the operator to `reported_by` if new.
  - **Freshest-wins display**: if the incoming `last_seen` is *strictly chronologically newer*, overwrite `last_seen, source, severity, title, asset`.
  - **Oldest-wins `first_seen`**: keep the earliest sighting.
  - **Data-ownership rule**: a strictly-newer scan may replace `data` (and takes ownership). At a `last_seen` **tie**, only the current `data_operator` may change it: a co-reporter can neither seize nor wipe another operator's enrichment. A strictly-older push never overwrites.

> [!NOTE]
> Freshness is always compared as an **instant**, never as a raw string. The merge parses timestamps to aware-UTC first, so mixed timezone offsets can never make lexical order disagree with chronological order. An unparseable timestamp is treated as "oldest" and never wins.

The delta carries a `changed` list: the authoritative set of fingerprints that actually moved. A byte-identical re-push leaves every aggregate untouched and `changed` empty; the push handler appends event-log rows only for changed fingerprints.

## Engagement and enrollment (RBAC)

An **engagement** is one authorized testing effort. Findings, assignments, and the audit trail are all engagement-scoped, and the dashboard's picker switches the whole board between them.

**Enrollment** is the grant that lets an operator push to an engagement. RBAC is a simple, engagement-scoped check: `authorize(operator_id, engagement_id)` is true only if the operator is enrolled in that engagement. A lead grants enrollment (`/admin/operators/{id}/grant`) and revokes it; the check runs server-side on every push and pull. See [Enrolling operators](12-enrolling-operators.md).

## Operator and lead: the two users

- An **operator** is a Hannibal Client, identified by its mTLS client cert. The cert subject maps to an operator id: a `CN=operator:<id>` (or a `SAN=<id>@team`), re-validated against a strict charset (`[A-Za-z0-9._-]{1,64}`). A malformed subject maps to the empty string: the not-an-operator sentinel the server rejects on. Default-deny throughout.
- A **lead** is a named dashboard account with a PBKDF2-hashed password. Leads manage; operators act. See [Security model](14-security-model.md).

## Assignment: directing an operator to a target

An **assignment** is a lead saying "this operator, this target." It carries an `operator_id`, an `engagement_id`, a `target_type` (`host` / `ip` / `cve` / `asset`), a `target_value`, an optional `note`, and a `status` (`assigned` → `in_progress` → `done`). Assignments are **annotation, never a gate**: they badge who is on what across the dashboard, but they never block a push. When an operator pushes a finding that touches an assigned target, the matching `assigned` assignment auto-advances to `in_progress`. See [Coverage tab](08-coverage-tab.md) and [Deconfliction](10-deconfliction.md).

## The audit chain

Every push, enrollment, grant, revoke, and assignment is recorded in a **hash-chained audit log**: each entry commits to the previous entry's hash, so any in-place edit, reorder, or splice breaks the chain and `verify_chain` returns False. The dashboard surfaces the verification result as an "Audit Integrity" badge. See [Audit chain](15-audit-chain.md).

## Tips & gotchas

- **`(engagement_id, fingerprint)` is the whole identity.** The same fingerprint under two engagements is two different findings; that is why single-finding reads require the engagement id.
- **`data.cve_ids` is the canonical CVE key** everywhere: coverage annotation, asset badging, and auto-advance all read it, kept in lockstep by design.
- **Assignments annotate; scope gates.** Nothing on the CP blocks a push for being "unassigned." Authorization was enforced on the HC before the finding existed.

---
**Related:** [13. The sync protocol](13-sync-protocol.md), [15. Audit chain](15-audit-chain.md), [19. Architecture](19-architecture.md)

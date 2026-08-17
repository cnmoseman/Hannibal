# Audit chain

> [Documentation](README.md) / Audit chain

**What it is.** The Command Post's tamper-evident activity log. Every consequential action (a push, an enrollment, a grant, a revoke, an assignment) is appended to a **hash-chained** log where each entry commits to the previous entry's hash. Any in-place edit, reorder, splice, or drop breaks the chain, and a verification pass returns False. The dashboard surfaces that result as the **Audit Integrity** badge on the [Overview tab](06-overview-tab.md).

## How the chain works

Each entry carries a `seq`, a timestamp, the `operator_id` (or lead) who acted, the `action`, a `payload_hash` (the SHA-256 of the action's canonical JSON; the log stores the *hash*, not the payload), a `prev_hash`, and an `entry_hash`.

Appending an entry:

1. `seq` = the current chain length.
2. `prev_hash` = the previous entry's `entry_hash` (or a fixed genesis value for the first entry).
3. `entry_hash` = SHA-256 over a pipe-delimited commitment of **all** the linkage fields: `prev_hash | seq | ts | operator_id | action | payload_hash`.

Because each entry's hash folds in the previous one, the entries form a chain: change any field of any entry and its `entry_hash` no longer matches, and every entry after it is now linked to a stale hash.

## Verification

`verify_chain` walks the log from a known genesis and returns False on the first of:

- a `seq` that doesn't match its position (a drop or reorder leaves a gap),
- a `prev_hash` that doesn't match the running previous hash (a linkage break),
- a recomputed `entry_hash` that doesn't match the stored one (an edited field).

All entries passing → True. The dashboard runs this over the engagement's audit log on every metrics computation and shows ok / bad / not-verified.

> [!WARNING]
> A **bad** audit-integrity badge is not cosmetic. It means the audit log failed cryptographic verification: entries were edited, reordered, or removed. Treat it as an incident: preserve the store and investigate before trusting any other number on the board.

## What it does and does not defend

The chain is **keyless and self-anchored**: it detects tampering, but it does not by itself resist a wholesale rewrite. An attacker with full write access to the store could recompute a self-consistent chain from scratch. Two mitigations close that gap:

- **Keep the log off-box**: replicate it to append-only storage (e.g. S3 Object Lock), so the authoritative copy can't be silently rewritten in place.
- **Sign the tip**: a later phase signs each chain tip, so a rewrite can't reproduce a valid signature.

> [!NOTE]
> The payload itself is never stored in the chain, only its hash. The chain proves *that* an action happened and that the record is unaltered; the full payload lives in the operational tables (findings, assignments, the event log). This keeps the audit log compact and free of duplicated sensitive data.

## Two chains: management vs. per-operator

There are two distinct hash chains, and it helps to keep them apart.

- **The management chain** (this page so far) is one global, dense chain of Command Post actions: pushes, enrollments, grants, revokes, assignments. It backs the **Audit Integrity** badge on the Overview tab.
- **The per-operator audit log** is what operators *sync up* from their local Hannibal `audit_log` via `POST /v1/audit` (see [The sync protocol](13-sync-protocol.md)). Each engagement-and-operator pair gets its own chain, built with the same primitives, and the **Audit** tab shows every operator's commands with a per-operator verified / tampered badge. This is the consolidated view of what the whole fleet actually ran, kept whole rather than collapsed into the tempo chart.

The two never mix. Ingested operator entries are stored as their own chains; they are not folded into the global management chain, which would break its dense, gapless sequence.

> [!WARNING]
> The chain is **keyless and self-anchored** in this phase. It catches an in-place edit, a reorder, or a splice of a log you already hold. It does **not** by itself catch dropping the newest entries (the remaining prefix still verifies) or a wholesale rewrite by someone with full write access. The real defenses are the same two the management chain relies on: keep the store **off-box and append-only** (S3 Object Lock in the AWS design) so operators cannot rewrite it, and, in a later phase, **sign each chain's tip** so a rewrite cannot reproduce a valid head. Until then, off-box is the guarantee; the badge catches in-place tamper of a store you trust.

> [!NOTE]
> Ingest is single-writer, like the rest of the store (the app runs `--workers 1`). Each entry's sequence number is assigned from the chain tip read moments earlier, so raising the worker count needs a per-operator lock around the read-and-append before it is safe.

## Where audited actions come from

The push handler appends an audit entry per batch; enrollment, grant, revoke, and assignment mutations each append their own. Because the operator or lead identity is bound from the authenticated request (the cert or the named lead account), the `operator_id`/actor on each entry is trustworthy, which is exactly why lead accounts are **named** rather than a shared login (see [Configuration](03-configuration.md)).

## Tips & gotchas

- **Off-box is the real protection.** In-place tamper-evidence is necessary but not sufficient; the off-box copy is what makes a rewrite detectable.
- **Verification is cheap and automatic.** The dashboard verifies on every poll. You don't run it by hand.
- **Named leads make the log meaningful.** A shared `admin` account would make every management action anonymous; named accounts put a real actor on each entry.

---
**Related:** [06. Overview tab](06-overview-tab.md), [14. Security model](14-security-model.md), [17. Data model & schema](17-data-model.md)

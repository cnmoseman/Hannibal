# Audit chain

> [Documentation](README.md) / Audit chain

**What it is.** The Command Post's tamper-evident activity log. Every consequential action (a push, an enrollment, a grant, a revoke, an assignment) is appended to a **hash-chained** log where each entry commits to the previous entry's hash. Any in-place edit, reorder, splice, or drop breaks the chain, and a verification pass returns False. The dashboard surfaces that result as the **Audit Integrity** badge on the [Overview tab](06-overview-tab.md).

[![The Audit tab for the Cannae demo engagement: one operator log verified, with each synced command, its time, agent, egress address and result](../../../docs/guide/assets/cp-audit-crop.webp)](../../../docs/guide/assets/cp-audit.webp)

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

All entries passing → True. The dashboard runs this on every metrics computation and, combined with the off-box reconciliation below, drives a **three-state** badge: **VERIFIED** (self-consistent *and* reconciled with the mirror), **TAMPERED** (self-inconsistent, or the mirror diverged / lost its tail), and **LOCAL_ONLY** (self-consistent, but the mirror is still pending or unreachable — not yet proven against a rewrite).

> [!WARNING]
> A **TAMPERED** audit-integrity badge is not cosmetic. It means the audit log failed cryptographic verification (entries were edited, reordered, or removed) **or** it diverged from the off-box mirror (a wholesale rewrite or a truncated tail). Treat it as an incident: preserve the store and investigate before trusting any other number on the board.

## The off-box mirror and reconciliation (built)

The chain is **keyless and self-anchored**: it detects an in-place edit, reorder, or drop of a store you already hold, but it does not by itself resist an attacker with full write access who either **recomputes a fresh self-consistent chain** (a wholesale rewrite — G1) or **deletes the newest rows** so the surviving prefix still verifies (tail truncation — G2). Neither is caught by re-hashing the one store that was tampered.

Phase 1 closes that gap with an **append-only off-box mirror plus reconciliation**:

- Every entry of **both** chains is replicated to an append-only sink the box cannot rewrite. In production that is an **S3 bucket with Object Lock in GOVERNANCE mode**, written through an instance role split into a `s3:PutObject`-only *writer* and a version-aware *reconcile-read* (`s3:GetObjectVersion` / `s3:ListBucketVersions`) — no delete, no `BypassGovernanceRetention`. In tests and local dev the same interface is served by a filesystem **write-once** backend (dev/test only — it is on-box and the app refuses `backend=local` in production).
- The write path is **best-effort and non-blocking**: an entry is first appended (and fsync'd) to a durable local **spool**, then flushed to the mirror asynchronously — the flush never holds a lock across the network PUT, so a concurrent push is never blocked. If the mirror is unreachable the push still succeeds and the badge reads **LOCAL_ONLY** — it never fails an operator's push.
- **Reconciliation reads the earliest, immutable version** of each mirror object, **not the current one.** GOVERNANCE Object Lock protects existing *versions* from deletion but does not stop a `PutObject`-capable on-box attacker from writing a **new version** that shadows a key; a current-version read would swallow that shadow and show VERIFIED. So the reconcile reads the first-written version and treats **any key with more than one version** as tamper evidence (the app never re-PUTs a key), catching the shadow even when the earliest version still matches.
- **Reconciliation** then compares the DB against the mirror per scope: a `seq` present in both but with a different `entry_hash` is **G1** (rewrite); a `seq` the mirror holds but the DB lacks is **G2** (truncation) — including an operator whose per-operator rows were deleted *wholesale* (down to zero), which the read path surfaces from the mirror rather than losing with the DB rows. Either verdict is **TAMPERED**. A `seq` the DB has but the mirror does not yet hold is a pending flush — **LOCAL_ONLY**, not tampered.

Only the hash-linkage fields are mirrored (the same seven `entry_hash` commits to, plus the per-operator partition key and dedup fingerprint) — **never** the command/output/target payload, matching the chain's off-box-hashes-only design.

> [!NOTE]
> **What GOVERNANCE + reconciliation does and does not stop.** It defeats an on-box attacker (even root) who rewrites or truncates the database — **including** one who tries to shadow the mirror with new object versions — because the writer is PutObject-only and the reconcile reads the immutable earliest version + flags any key with more than one version. It does **not** stop an attacker who also holds an AWS credential that can `BypassGovernanceRetention` or delete versions (keep that credential off the box — that is why GOVERNANCE, not COMPLIANCE, is paired with a PutObject-only role), and it does not prove the operator's *local* log was honest before it was pushed. It also **cannot detect truncation of an entry it never received** — if the DB drops an entry that is still sitting unflushed in the spool, the badge downgrades that scope to **LOCAL_ONLY** (never a false VERIFIED) rather than proving TAMPERED. A persistently non-empty spool / prolonged LOCAL_ONLY is a reliability alarm to investigate, not to wave through. Signing each chain tip (a later phase) is the remaining hardening.

> [!NOTE]
> The payload itself is never stored in the chain, only its hash. The chain proves *that* an action happened and that the record is unaltered; the full payload lives in the operational tables (findings, assignments, the event log). This keeps the audit log compact and free of duplicated sensitive data.

## Two chains: management vs. per-operator

There are two distinct hash chains, and it helps to keep them apart.

- **The management chain** (this page so far) is one global, dense chain of Command Post actions: pushes, enrollments, grants, revokes, assignments. It backs the **Audit Integrity** badge on the Overview tab.
- **The per-operator audit log** is what operators *sync up* from their local Hannibal `audit_log` via `POST /v1/audit` (see [The sync protocol](13-sync-protocol.md)). Each engagement-and-operator pair gets its own chain, built with the same primitives, and the **Audit** tab shows every operator's commands with a per-operator **VERIFIED / TAMPERED / LOCAL_ONLY** badge (plus *empty* for an operator with no synced entries). This is the consolidated view of what the whole fleet actually ran, kept whole rather than collapsed into the tempo chart. The same commands also appear per target, under **Operator Commands** in the matching asset's Scan Output on the [Assets tab](09-assets-tab.md), with output capped at 8,000 characters; the full output stays in this audit log.

The two never mix. Ingested operator entries are stored as their own chains; they are not folded into the global management chain, which would break its dense, gapless sequence. Both chains are mirrored off-box and reconciled the same way (each per-operator chain reconciles independently against its own mirror scope, so one tampered operator does not taint the rest).

> [!NOTE]
> The chain is still **keyless and self-anchored** — the crypto alone only catches an in-place edit, reorder, or splice of a log you already hold. What closes the wholesale-rewrite (G1) and tail-truncation (G2) gaps for **both** chains is the built **off-box mirror + reconciliation** described above: a divergent or missing-tail mirror flips the badge to **TAMPERED**, and a self-consistent chain whose mirror is merely pending reads **LOCAL_ONLY** rather than a falsely reassuring green. **Phase 2** (below) adds a per-operator **signed tip** on top, so origin — not just integrity — can be proven.

## Phase 2: signed batch tips (per-operator chain)

The off-box mirror defeats an on-box attacker who **rewrites** or **truncates** the received log. It does not stop a **root-CP attacker** from *forging* new operator entries: the chain is keyless, so such an attacker can recompute a whole fresh, self-consistent chain (and, with a matching mirror shadow, even pass reconciliation). Phase 2 closes that with a key the Command Post does not hold.

When the Hannibal Client builds an audit batch it **signs the batch's chain tip** with the operator's **mTLS private key** — the same leaf step-ca issued for the handshake — and sends the signature in the optional `tip_sig: {alg, sig_b64}` field of `POST /v1/audit`. The signed message is domain-separated and bound to identity + content:

```
canonical_tip_message(engagement_id, operator_id, tip.seq, tip.entry_hash)
```

The tip's `entry_hash` transitively commits to every entry in the batch (via the `prev_hash` chain), so signing the tip covers the whole batch. Binding `engagement_id` **and** `operator_id` **and** `(seq, entry_hash)` means a signature cannot be lifted onto another operator, another engagement, or a different point in the chain.

**How the CP verifies it (verify-after-trust).** Only *after* the existing trust + RBAC gate passes does the CP look at `tip_sig`. It **recomputes the tip server-side** from the body entries (it never trusts a `seq`/`entry_hash` from the body), and verifies the signature against the **presenting, already-trust-checked leaf public key** — never a key from the request body. As defense-in-depth it also asserts that the leaf it verifies with is byte-for-byte the cert whose SHA-256 passed the trust gate. A **present-but-invalid** signature is a hard `400` and **nothing is ingested** — a silent signature strip is the attack, so the CP never falls back to storing the batch as unsigned. An **absent** signature ingests normally but is marked unsigned (rollout compatibility). The verified signature is persisted and **mirrored off-box** best-effort, so the badge can **re-verify** it after the request.

**The trust anchor is off-box, not the database.** The ingest verify above is sound because it uses the live mTLS-presented, fingerprint-trusted leaf. The **retrospective badge**, however, runs long after the request against a store an attacker with DB/box write access could have rewritten — so it must not trust either the signature row *or* the signer key stored beside it (an attacker could insert a self-consistent row signed with their **own** key at the real tip and it would "verify" against itself). Two off-box, immutable records close that:

- **The enrolled operator→key identity, chained to step-ca.** At enroll (and, defense-in-depth, on the first trust-checked signed push) the CP writes an **immutable identity record** to the mirror — `identity/<operator>/<fingerprint>.json`, carrying the **leaf PEM** (+ its CA chain) — under the same S3 Object Lock GOVERNANCE, PutObject-only role as the chains. The badge re-verifies a tip signature against a key only when that record is a single version, its leaf's fingerprint binds, **and its leaf chains to the pinned step-ca root** (`COMMAND_POST_STEPCA_ROOTS`, default `/certs/root_ca.crt`). A **`PutObject`-only** attacker who plants a *new* single-version identity object is therefore rejected — the object is well-formed but its self-generated leaf is **not step-ca-issued**, and they cannot mint one. (A DB cache of the SPKI exists purely as a fast path for when the mirror is unreachable or no CA is pinned; a DB-only match is never treated as fully proven — it reads the cautioned **`signed_local`**, and the LOCAL_ONLY reconcile axis carries the same caution.)
- **The off-box signed records.** The anti-downgrade high-water mark and the signature bytes are read from the **mirror** as well as the DB, so an attacker who **deletes** the `operator_tip_sig` rows cannot silently downgrade a real signer to a benign *unsigned* — the surviving mirror copy still re-verifies to *signed* (or *degraded* if the chain advanced past it).

**The Audit-tab badge gains a `signed` dimension**, independent of the VERIFIED/TAMPERED/LOCAL_ONLY axis:

- **signed** — a signature covers the current chain tip and re-verifies **against the operator's enrolled, off-box-anchored, step-ca-chained key**: **origin proven end-to-end**.
- **signed·local** — the signature verifies, but only against the DB cache, because no off-box anchor was available (no mirror configured, the mirror was unreachable, or no step-ca root is pinned). Verified against the presented key, **not** proven against a store-write attacker — cautioned amber, never a green *signed*.
- **unsigned** — no signature yet (rollout): the chain and mirror still hold, but origin is not cryptographically proven.
- **degraded** — the operator **has** signed before (per the DB **or** the immutable mirror), but the current tip carries no valid signature (a silent strip, or an advance-without-signing). Anti-downgrade: this **never** renders as plain "Verified".
- **invalid** — a signature is on record for the current tip but does not verify against a **trusted enrolled key**, or no longer matches the tip (the signed content was altered, or an attacker substituted their own key).

**What a signed tip proves — and what it does not.** A signed tip proves **ORIGIN**: only the holder of the operator private key could produce a signature that verifies against the operator's leaf, so a root-CP attacker who recomputes a fresh chain **cannot** forge one (it lacks the key). Because the badge anchors the verdict to the **off-box** enrolled key + signed records, an attacker with **DB/box write access** can neither forge a *signed* verdict (they cannot mint an enrolled identity in the immutable mirror) nor silently **downgrade** a real signer to *unsigned* (the mirror copy of the signature survives a DB delete). The **residual** matches Phase 1's: an attacker who *also* holds the `BypassGovernanceRetention` credential could rewrite the off-box identity record — so that credential is kept **off the box** (this is why GOVERNANCE, not COMPLIANCE, is paired with a PutObject-only role). One further residual is **explicitly out of scope**: the step-ca root the badge chains against is pinned from a file on the box (`/certs/root_ca.crt`), so an attacker who has gained **root on the box** could swap that root (or, equally, rewrite the CP's own verification code) and defeat the anchor. The badge is an **in-process** check — it defends against a *data*-tampering attacker (DB rows, mirror objects via `PutObject`), not against one who owns the host; authoritative verification of an exported log is done off-box by an independent verifier holding its own pinned root. It does **not** prove the operator's *local* log was honest **before** it was signed — the client does not sign entries at write time — and a **compromised operator key** can sign a doctored log of its own chain. Phase 2 is per-operator-chain only; the CP's own keyless management log has no operator key and is out of scope.

> [!NOTE]
> Ingest is single-writer, like the rest of the store (the app runs `--workers 1`). Each entry's sequence number is assigned from the chain tip read moments earlier, so raising the worker count needs a per-operator lock around the read-and-append before it is safe.

## Where audited actions come from

The push handler appends an audit entry per batch; enrollment, grant, revoke, and assignment mutations each append their own. Because the operator or lead identity is bound from the authenticated request (the cert or the named lead account), the `operator_id`/actor on each entry is trustworthy, which is exactly why lead accounts are **named** rather than a shared login (see [Configuration](03-configuration.md)).

## Tips & gotchas

- **Off-box is the real protection, and it is now wired.** In-place tamper-evidence is necessary but not sufficient; the mirror + reconciliation is what makes a rewrite (G1) or a truncated tail (G2) detectable. Configure it in production (see [Deploy on AWS](../deploy-aws.md)) — an unconfigured mirror leaves the badge at its legacy 2-state, self-consistency-only meaning.
- **LOCAL_ONLY is not a pass.** A LOCAL_ONLY badge means the chain is self-consistent but its off-box copy is still pending or unreachable, so a wholesale rewrite cannot yet be ruled out. Investigate a mirror that stays LOCAL_ONLY (spool backing up, sink credentials, network).
- **Verification is cheap and automatic.** The dashboard verifies and reconciles on every poll. You don't run it by hand.
- **Named leads make the log meaningful.** A shared `admin` account would make every management action anonymous; named accounts put a real actor on each entry.

---
**Related:** [06. Overview tab](06-overview-tab.md), [14. Security model](14-security-model.md), [17. Data model & schema](17-data-model.md)

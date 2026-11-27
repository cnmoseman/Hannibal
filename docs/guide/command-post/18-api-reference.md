# API reference

> [Documentation](README.md) / API reference

**What it is.** Every HTTP endpoint the Command Post serves, grouped by door, with its auth requirement and shape. There are 26 handlers and no `PUT`/`DELETE` routes: the surface is intentionally small. For *how* auth is established, see [Security model](14-security-model.md); this page is the endpoint catalogue.

## The five auth mechanisms

| Mechanism | Used by | How |
|---|---|---|
| **mTLS + proxy-secret + RBAC** | operator writes/reads on a named engagement | client cert → trusted fingerprint → operator id → enrolled in the engagement |
| **mTLS + proxy-secret (self-scoped)** | operator's own assignments | client cert → trusted fingerprint → operator id (no engagement gate; identity *is* the scope) |
| **Enrollment token** | `/v1/enroll` only | the one-time join token is the entire credential (no cert) |
| **Lead Basic** (`require_lead`) | all `/admin/*` | HTTP Basic against a named lead account |
| **Viewer/lead Basic** (`require_viewer`) | dashboard + read APIs | the viewer credential, or any valid lead credential |

`/healthz` is the one open endpoint.

## Sync endpoints (operator door)

### `POST /v1/push`
Push a data-only batch of findings. Merges/dedupes, appends an event per changed fingerprint, audits, and auto-advances the operator's touched assignments.
- **Auth:** mTLS trust + cert operator id + engagement RBAC.
- **Body:** `{engagement_id, operator_id?, findings: [{fingerprint(req), source, severity, title, asset, last_seen, data}]}`; optional `Idempotency-Key` header.
- **200:** `{delta, engagement_id, advanced_assignments: [id], cursor}`; a replay adds `idempotent_replay: true`.
- **Errors:** 403 (untrusted cert / no cert identity / body `operator_id` ≠ cert / not enrolled), 400 (not JSON, missing `engagement_id`, a finding missing `fingerprint`).

### `GET /v1/pull`
Cursor-paged, append-only event feed for offline-first sync, engagement-scoped.
- **Auth:** mTLS + RBAC.
- **Params:** `cursor?`, `engagement_id`, `limit=100` (clamped 1 to 1000).
- **200:** `{events: [{seq, ts, operator_id, engagement_id, kind, payload}], next_cursor, count}`.
- **Errors:** 403/400 (untrusted, no identity, not enrolled, missing engagement), 400 (`malformed cursor`).

### `POST /v1/audit`
Ingest the operator's full local Hannibal `audit_log` into a per-operator, hash-chained, append-only store. The richer companion to `POST /v1/activity`: it keeps the semantic `event_type`, output, and source IP the tempo feed drops.
- **Auth:** mTLS trust + cert operator id + engagement RBAC.
- **Body:** `{engagement_id, operator_id?, entries: [{ts, event_type, agent_name, command, target, output, exit_code, source_ip}], tip_sig?}`. Identity is the cert; a body `operator_id` is not trusted for attribution.
- **`tip_sig` (optional, Phase 2):** `{alg, sig_b64}` — a signature over the batch's chain **tip** with the operator's mTLS private key. The signed message is `canonical_tip_message(engagement_id, operator_id, tip.seq, tip.entry_hash)` where `tip = compute_tip(engagement_id, operator_id, entries)` (the client pushes its full ordered log, so this equals the CP's tip after ingest). The CP **recomputes the tip server-side** from the body entries — it never trusts a `seq`/`entry_hash` from the body — and verifies the signature against the **presenting, already-trust-checked leaf** public key (never a key from the body). `alg` is advisory: the verifier auto-detects ECDSA-P256 or RSA from the trusted key. What it proves: **origin** — a root-CP attacker who recomputes a fresh (keyless) chain cannot forge a valid tip signature, because it lacks the operator key. What it does **not** prove: that the operator's *local* log was honest before it was signed, and a compromised operator **key** can sign its own doctored chain. Absent `tip_sig` ingests unsigned (rollout compatibility); a **present-but-invalid** one is rejected and nothing is stored.
- **200:** `{engagement_id, accepted, signed}`, where `accepted` counts only newly-chained entries (a replayed or duplicate entry is deduped, so a retry returns fewer or 0) and `signed` is `true` when a valid `tip_sig` was verified and stored.
- **Errors:** 403 (untrusted cert / no cert identity / not enrolled), 400 (not JSON, not an object, missing `engagement_id`; or a present `tip_sig` that is malformed / empty / over-long / signed over an empty batch / not verifiable against the presented leaf — the batch is **not** ingested).

### `POST /v1/meta`
Upsert one engagement's friendly metadata (name / type / phase) so the CP engagement picker renders a name with type and phase badges instead of a bare id. The Hannibal client owns this data and re-pushes it on every sync, so it is an idempotent overwrite.
- **Auth:** mTLS trust + cert operator id + engagement RBAC (the same gate as `/v1/push`).
- **Body:** `{engagement_id, operator_id?, name?, type?, phase?}`; identity is the cert, and a body `operator_id` that disagrees with it is rejected.
- **Errors:** 403 (untrusted cert / no cert identity / body `operator_id` ≠ cert), 400 (not JSON, not an object, or missing `engagement_id`).

### `GET /v1/audit`
The consolidated per-operator audit view for the lead (drives the Audit tab).
- **Auth:** viewer/lead Basic.
- **Params:** `engagement_id` **required**.
- **200:** `{engagement_id, operators: [{operator, count, verified, state, signed, signed_seq, entries: [{seq, ts, event_type, agent_name, command, target, source_ip, exit_code, entry_hash}]}]}`. `verified` is `true` (chain intact), `false` (tampered), or `null` (no entries), recomputed per operator. `state` layers the off-box reconciliation (`VERIFIED` / `TAMPERED` / `LOCAL_ONLY`, or `null` when no mirror is configured). `signed` is the Phase-2 tip-signature dimension: `"signed"` (a stored signature covers the current tip and re-verifies against the persisted signer key — origin proven end-to-end), `"unsigned"` (no signature yet — rollout), `"degraded"` (the operator has signed before but the current tip carries no valid signature — a silent strip / advance-without-signing; **never** rendered as plain verified), or `"invalid"` (a stored signature no longer matches the current tip). `signed_seq` is the tip seq a `"signed"`/`"invalid"` verdict refers to. `output` is stored but omitted from this list view (it can be large); a detail view fetches it.
- **Errors:** 401 (no viewer/lead auth), 400 (missing `engagement_id`).

## Enrollment (token-gated, no cert)

### `POST /v1/enroll`
Redeem a one-time token for a signed operator cert. Validates and atomically claims the token, forwards the CSR to the signer, records the cert fingerprint into live trust, and returns the cert. The operator id and engagements come from the **token**, never the body.
- **Body:** `{token, csr}`. **200:** `{cert, ca, operator_id}`.
- **Errors:** 400 (`token and csr required`), 403 (`invalid or expired token`, opaque for unknown/expired/used), 502 (signer failure, token released), 500 (durable trust write failed, token released).

## Admin / lead endpoints (lead door)

| Endpoint | Does | Notable codes |
|---|---|---|
| `POST /admin/operators` | Mint a one-time enrollment token for `{operator_id, engagements, ttl_seconds?}`. Plaintext returned **once**. | 201; 400 on bad input |
| `GET /admin/operators` | The roster: `{operators: [{id, status, engagements}]}`. | 200 |
| `POST /admin/operators/{id}/grant` | Grant an existing operator another engagement (no re-enroll). | 200; **404** unknown operator |
| `POST /admin/operators/{id}/revoke` | Revoke fully: untrust all certs + drop engagements, live. | 200; **404** unknown operator |
| `POST /admin/assignments` | Direct an operator to a target `{operator_id, engagement_id, target_type, target_value, note?}`. | 201; **409** operator not enrolled |
| `GET /admin/assignments` | Assignments + the deconfliction map (map spans all operators). | 200 |
| `GET /admin/assignments/export` | CSV of the deconfliction map (`format=csv`). | 200; 400 unsupported format |
| `GET /admin/assets` | The per-asset triage grid. | 200 |
| `GET /admin/assets/detail` | All findings + enrichment for one `asset`. | 200; **404** no findings |
| `POST /admin/maintenance/prune` | Run the idempotency-ledger prune on demand: deletes `idempotency` dedup rows older than `retention_days` (default 30). Never touches the hash-chained audit tables or the pull-cursor `event_log`. | 200 |

## Operator self-scoped endpoints (operator door)

| Endpoint | Auth | Does |
|---|---|---|
| `GET /v1/assignments` | mTLS (self-scoped) | The calling operator's own assignments only. |
| `GET /v1/assignments/team` | mTLS + RBAC | The read-only deconfliction map for the engagement (all operators). |
| `PATCH /v1/assignments/{id}` | mTLS (self-scoped) | Update **status only** (`in_progress`/`done`) on the operator's own assignment. 404 if not theirs. |

> [!NOTE]
> Operators can advance or reopen their **own** work (`in_progress`/`done`) but can never set `assigned`, edit a target, or touch another operator's assignment. Setting `assigned` is a lead-only act.

## Dashboard / read endpoints (viewer/lead)

| Endpoint | Does |
|---|---|
| `GET /` | The HTML dashboard. |
| `GET /v1/findings` | List aggregates (`engagement_id?`, `severity?`, `promoted?`). |
| `GET /v1/findings/{fingerprint}` | One aggregate (`engagement_id` **required**, it's half the identity). 404 if absent. |
| `GET /v1/metrics` | Without `engagement_id`: the engagement picker list. With it: the full metrics dict the dashboard renders. |

Two write endpoints live near the read API but require the **operator** door: `POST /v1/findings/{fingerprint}/promote` (mTLS + RBAC, toggles the report-ready flag) and `POST /v1/activity` (mTLS + RBAC, ingests the deduplicated command log).

## Health

### `GET /healthz`
Open, no auth. `{status: "ok", findings, events, audit_len}`. Reveals only counts.

## Tips & gotchas

- **Single-finding reads need the engagement id.** `(engagement_id, fingerprint)` is the identity; the fingerprint alone is ambiguous across engagements.
- **404 vs 409 are deliberate.** Grant/revoke/asset-detail/assignment-patch use 404; assigning to an un-enrolled operator is 409 ("grant first").
- **A replay is a 200, not a 409.** An idempotent re-push returns 200 with `idempotent_replay: true`. Success, not conflict.
- **`/admin/*` is 404 on the operator door.** nginx blocks it there; it's only reachable on the lead door.

---
**Related:** [14. Security model](14-security-model.md), [13. The sync protocol](13-sync-protocol.md), [19. Architecture](19-architecture.md)

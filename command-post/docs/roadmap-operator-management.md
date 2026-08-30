# Command Post — Operator Management & Task Assignment (roadmap)

> Status: **superseded design history** (written 2026-08-11). Operator management and task
> assignment shipped; the current behavior lives in the guide — see
> [Enrolling operators](guide/12-enrolling-operators.md), the [Operators tab](guide/07-operators-tab.md),
> and the [API reference](guide/18-api-reference.md). This page is kept for the reasoning behind
> those choices; some endpoint shapes and open questions below were resolved differently in the
> shipped version (named `LEAD_USER`/`LEAD_PASS` lead accounts, not `admin/changeme`).
> Grounded in the architecture from the pivot: the CP is this Docker service; the
> Hannibal app is a **client (HC)** that pushes findings up.

## Goal

1. The **team lead** (whoever is logged into the CP dashboard) can **add operators** to the CP.
2. A **management dashboard** on the CP to see and manage all operators.
3. The lead can **assign targets** (hosts / IPs / CVEs) to operators.
4. Those assignments are **annotated on the CP data** ("bob → 1.1.1.1", "mary → 8.8.8.8").
5. Each operator sees **their own assignments** in their HC's Team Server tab.

## Two roles, two doors (already true today)

- **Lead** = the dashboard user. Reaches the CP app directly on `:8000` with HTTP Basic
  (today `admin/changeme`). All *management* (add operator, assign, revoke) lives here —
  **lead-auth only**.
- **Operator** = an HC. Reaches the CP through nginx on `:8443` with **mTLS**; identity
  comes from the client cert (`CN operator:<id>`). All *operator* actions (push, pull my
  assignments, update my status) live here — **cert-auth + RBAC scoped to self**.

This split is the security backbone: an operator can never add users or assign work; a
lead never needs a client cert to manage.

## The one real decision: how does "Add operator" actually enroll them?

Today operators are enrolled statically — `cert-init` mints alice/bob certs and bakes a
`trust.json`. "Add a user from the dashboard" means enrolling **at runtime**.

| Option | How | Verdict |
|---|---|---|
| **A. Enrollment token + CSR** (recommended) | Lead clicks *Add operator* → CP creates the record + a one-time, 24h, single-use **join token**, shows it to the lead. Operator pastes the token into their HC → HC generates a keypair + CSR locally, POSTs `{token, csr}` to a token-gated `/v1/enroll` → CP has step-ca sign it, stores the cert fingerprint in a DB trust store, returns `{cert, ca}` → HC saves them and is live on mTLS. | **Best.** Self-service, keeps mTLS, the operator's private key never leaves their box, and it also removes the cert-file-juggling friction from the pivot. |
| B. Register-only + manual certs | Lead registers the operator id + engagements; an admin mints their cert out-of-band. | Simpler CP, but not really "add from the dashboard." |
| C. Switch operators to API keys | Lead generates a key; operator pastes it; no certs. | Simplest onboarding, but reverses the locked mTLS decision. |

**Prerequisite either way:** move trust from the static `trust.json` to a **DB-backed
trust store** (`operator_certs` table) so add/revoke work at runtime. Small, self-contained
first task; `core/certs.is_trusted` reads the table instead of the file.

## Data model (new / extended — CP Postgres, `infra/001_schema.sql`)

- **`operators`** (extend): `display_name`, `status` (pending/active/revoked), `created_by`,
  `created_at`, `last_seen_at`, `enrollment_token_hash`, `token_expires_at`.
- **`operator_certs`** (new): `operator_id`, `fingerprint`, `enrolled_at`, `revoked_at` — the
  runtime trust store.
- **`assignments`** (new): `id`, `engagement_id`, `operator_id`, `target_type`
  (host/ip/cve/asset), `target_value`, `status` (assigned/in_progress/done), `note`,
  `assigned_by`, `assigned_at`, `updated_at`.
- Assignment mutations are **hash-chained into the existing audit chain** (same as pushes).

## API surface

**Lead endpoints** (basic-auth, `:8000`, never mTLS):

- `POST /admin/operators` (create + issue token), `GET /admin/operators` (roster + stats),
  `POST /admin/operators/{id}/revoke`, `POST /admin/operators/{id}/reissue-token`.
- `POST /admin/assignments`, `GET /admin/assignments`, `PATCH /admin/assignments/{id}`,
  `DELETE /admin/assignments/{id}`. Bulk-assign accepts a pasted list of IPs/hosts.

**Operator endpoints** (mTLS, `:8443`, scoped to self):

- `POST /v1/enroll` — the *only* pre-cert endpoint; token-gated, rate-limited, single-use.
- `GET /v1/assignments?mine` — my assignments.
- `PATCH /v1/assignments/{id}` — update **status only** (assigned→in_progress→done); cannot
  reassign or edit targets.

## Phased roadmap

### Phase 1 — Operator management (lead adds & manages operators)
- DB-backed trust store; extend `operators`; token table.
- Lead API + the enrollment flow (Option A).
- Dashboard **Operators panel**: roster table (name, status, enrolled, last push, #findings,
  #open assignments) with *Add operator* (→ token modal with copy + instructions), *Revoke*,
  *Reissue token*.
- HC side: a **"Join a Command Post"** flow in the Team Server tab (URL + token → CSR →
  auto-configures certs). *Also finishes the pivot's onboarding UX.*
- **Ships:** the lead adds/removes operators from the browser; operators self-enroll with one token.

### Phase 2 — Assignments (lead assigns targets)
- `assignments` table + lead assignment API + audit.
- Dashboard **Assignments board**: per engagement, assign `operator + target(s) + note`; a
  kanban or table by status; bulk-assign; reassign/close.
- **Ships:** lead can say "bob → 1.1.1.1, CVE-2021-26855".

### Phase 3 — Annotation on CP data (the "who's on what")
- Match assignments to `findings_agg` (asset/target = the IP/host; `cve_ids` ⊇ the CVE).
- Dashboard: operator **initials/avatar badge** on assigned assets in Top Assets; a new
  **"Coverage" panel** — who's on what, plus **unassigned high-priority assets** (the gaps a
  lead cares about).
- Optional: an operator pushing a finding on an assigned target auto-advances it to *in_progress*.
- **Ships:** the dashboard visibly annotates "bob is on 1.1.1.1".

### Phase 4 — Operator's HC panel (they see their work)
- Teach the in-app client to **pull** (today it only pushes): add `pull_assignments()` to
  `src/team_server/client.py`, a loopback-gated `GET /api/team-server/assignments` +
  `PATCH …/status` in `src/api/routes/team_server.py`, wired to the CP over mTLS.
- Team Server tab gains **"My Assignments"**: list of `{target, type, status, note}` with
  *mark in-progress / done*; ideally a "focus" that scopes the operator's local Hannibal recon
  to the assigned targets.
- Optional **deconfliction map**: a read-only view of *all* operators' assignments so nobody
  double-works 8.8.8.8.
- **Ships:** assignments show up on each operator's panel — the core ask.

## Security invariants (keep these true)

- Management endpoints are lead-auth only and unreachable via the operator (mTLS) door.
- Operators are RBAC-scoped: read/patch **only their own** assignments; status-only edits;
  never assign.
- Enrollment tokens: one-time, short-TTL, single-use, rate-limited; `/v1/enroll` is the sole
  pre-cert route.
- Every add/revoke/assign is hash-chain audited.

## Open decisions to settle before building

1. **Enrollment mechanism** — A (token+CSR, recommended) vs B vs C. Everything in Phase 1
   hinges on this.
2. **One shared lead login, or named lead accounts?** Named accounts make the audit's
   `assigned_by`/`created_by` meaningful and allow multiple leads — worth it early.
3. **Do operators see only their own assignments, or a shared team map** (deconfliction)?
   The example implies "own," but the shared map is where the anti-collision value is.
4. **Interactive `dashboard.py`, or a separate `/admin` console?** Today it's a read-only
   auto-refresh view; adding forms/mutations is a real step up — a dedicated admin area keeps
   the live board clean.

## Touch-points (files this will land in, when built)

- **CP:** `command_post/app.py` (routes), `dashboard.py` (UI), `core/certs.py` (trust/RBAC),
  `command_post/db.py` (PgStore), `infra/001_schema.sql` (schema), `nginx/nginx.conf`, step-ca.
- **HC:** `src/team_server/{client,sync}.py`, `src/api/routes/team_server.py`,
  `frontend/src/components/TeamServerPanel.tsx`, `src/config.py`.

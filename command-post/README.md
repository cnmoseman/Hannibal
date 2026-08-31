# Command Post — Hannibal Team Server

Hannibal is a single-operator offensive-security desktop app. The Command Post extends it into a
client/server team model without changing any Hannibal app code. It runs as a Docker Compose stack
behind a mutual-TLS door and is deployed in production.

- **Each operator** runs local Hannibal — executes tools locally, offline-first.
- **A sync agent** pushes **data only** (findings) up to a central **Command Post** server.
- **The Command Post** aggregates and dedupes findings across operators and shows a live dashboard.

## Security stance

- **Server runs no tools.** The Command Post never executes offensive tooling. A server compromise
  leaks aggregated *data*, not fleet RCE.
- **Aggregate-first, one-way.** Operators push append-only facts up. Two-way sync and coordination
  are out of scope by design.
- **mTLS everywhere.** Operators authenticate with client certs minted by step-ca. Unknown certs are
  rejected at the door.
- **Engagement-scoped RBAC.** An operator may push only to engagements it is enrolled in.
- **Tamper-evident audit.** Every push is recorded in a hash-chained, off-box audit log.

## Data model (mirrors Hannibal `src/findings_store.py`)

Findings are deduped by a deterministic **fingerprint**:

```
fingerprint = sha256("engagement_id \x1f source \x1f <identity parts...>")
```

The same finding across rescans and across operators produces the same fingerprint. Mutable display
fields (title, severity, description, last_seen, …) refresh **freshest-wins**; identity
(engagement_id, source, fingerprint) and human triage are immutable.

The Command Post's cross-operator merge key is **(engagement_id, fingerprint)**. The same fingerprint
reported by two operators collapses to **one** aggregate row whose `reported_by` is the **union** of
operator ids, with `first_seen = min` and `last_seen = freshest`.

## Per-operator audit log

Findings are not the only thing operators sync. Each operator also pushes its full local Hannibal
`audit_log` up to the Command Post over mTLS (`POST /v1/audit`): every command it ran, with the event
type (proposed, approved, rejected, executed, blocked), output, and exit code. The Command Post keeps a
separate hash chain per engagement and operator, so editing, reordering, or dropping a stored entry
after it arrives breaks verification.

The lead reads the consolidated record on the dashboard **Audit** tab (`GET /v1/audit`), where each
operator carries a verified or tampered badge. The store is append-only and deduped per operator, so a
retry or a second push collapses instead of doubling up. Identity comes from the client cert, never the
request body, so an entry can never claim it was run by someone else.

## Directory map

```
core/            PURE, stdlib-only, fully unit-tested logic (the P0 keystone)
  fingerprint.py   Finding / AggFinding dataclasses; agg_key; merge (dedupe + freshest-wins)
  idempotency.py   deterministic batch key + replay ledger (no-op on retry)
  audit_chain.py   hash-chained tamper-evident audit; append + verify_chain
  operator_audit.py per-operator audit-log chain: entry fingerprint (incl. event_type), verify_operator_chain
  cursor.py        opaque monotonic cursor over the append-only event log; page()
  certs.py         app-layer identity/authz: operator_id_from_subject, is_trusted, authorize
tests/           zero-infra pytest suite (stdlib only) + conftest.py (puts root on sys.path)
command_post/    FastAPI server (push / pull / audit / dashboard) — thin wiring over core/
  app.py  config.py  db.py  migrations.py  mtls.py  dashboard.py  signer_client.py  s3_sink.py  Dockerfile
operator_agent/  local sync agent — reads local SQLite findings and audit_log, pushes data-only
  sync.py  client.py
nginx/           mTLS terminator config (nginx.conf.template) — verifies client certs, proxies data-only pushes
signer/          cert-signing service (app.py entrypoint.sh) — mints operator leaves via step-ca on enrollment
infra/
  postgres/001..011_*.sql    step-ca/bootstrap.sh
  systemd/                   cp-cert-refresh.{service,timer} (self-healing server cert on a timer)
scripts/           mint-operator.sh  revoke-operator.sh  cp-cert-refresh.sh  smoke-tls13-door.sh  e2e.sh  install.sh
docker-compose.yml  docker-compose.livedata.yml  Makefile  .env.example  pyproject.toml  requirements.txt  uv.lock  README.md
```
## Documentation

The full **[Command Post User Guide](docs/guide/README.md)** — 20 chapters covering the dashboard, settings, sync
protocol, security model, enrollment, data model, API reference, and architecture — lives in `docs/guide/`.
Start with the [Overview](docs/guide/01-overview.md). The tested **[AWS deployment runbook](docs/deploy-aws.md)**
and the **[operator-management design history](docs/roadmap-operator-management.md)** sit alongside it.

`core/` and `tests/` import **only the Python stdlib** — no external deps — so the suite runs in the
existing venv with nothing installed.

## Pure-logic test suite (`core/`)

```
cd command-post
python -m pytest -q
```

This exercises every `core/` module: fingerprint merge dedupes across two operators into one row with
unioned `reported_by` and freshest `last_seen`; the idempotency key is stable under batch reordering
and a replayed batch is a no-op; `verify_chain` returns True for a clean chain and False on any
tamper; `cursor.page` pages correctly at boundaries; `is_trusted` rejects unknown fingerprints and
`operator_id_from_subject` handles CN / SAN / malformed subjects.

## Docker / compose stack

`docker-compose.yml` runs the full stack on a private network: `postgres`; `step-ca` + `cert-init`
(CA bootstrap and server/operator cert issuance); `nginx` (the mTLS terminator door); `command-post`
(the FastAPI aggregator); `signer` (mints operator leaves on enrollment); an optional `nginx-lead`
(a second terminator that fronts the lead dashboard in a browser over mTLS, see the runbook §12);
and two demo operator agents (`operator-alice`, `operator-bob`). The `Makefile` exposes `test`,
`up`, `down`, and `ca-bootstrap`.

The stack runs in production via `docker compose up -d`. On the box the deploy is git-based: fetch
the deployed branch, `git reset --hard`, then `docker compose up -d` rebuilds only what changed.
nginx is stock `nginx:alpine` with the config volume-mounted and rendered at container start, so an
nginx-config change is a container recreate, not an image build. The full procedure — SSH access,
security groups, first-boot, and cert bootstrap — is in the [AWS deployment runbook](docs/deploy-aws.md).

## Acceptance invariants

1. **step-ca bootstraps** a CA and issues an operator client cert (`make ca-bootstrap`).
2. **One mTLS push** from an enrolled operator lands as a **row in Postgres** (`findings_agg` +
   `event_log` + `audit_chain`).
3. **Unknown-cert push is rejected** (403) — the cert fingerprint is not trusted.

## Roadmap mapping

| Phase | Scope | Status |
|-------|-------|--------|
| P0    | Walking skeleton: mTLS push, aggregate/dedupe, audit chain, dashboard | shipped |
| P1–P2 | Aggregate-first hardening: cursor pull, RBAC, idempotency, rollups | shipped |
| P3    | Two-way sync (server → operator) | deferred |
| P5    | Cross-operator coordination / tasking | deferred |

Aggregate-first (P0→P2) is shipped and deployed. Two-way sync (P3) and coordination (P5) are
explicitly out of scope.

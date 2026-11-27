# Architecture

> [Documentation](README.md) / Architecture

**What it is.** How the pieces fit together: the processes, the pure core that does the real work, and the lifecycle of a request from an operator's cert to a row in Postgres. If [Core concepts](04-core-concepts.md) is the vocabulary and [Security model](14-security-model.md) is the enforcement, this page is the wiring diagram.

## The processes

```
        operator (HC + agent)                      lead (browser)
                 │ mTLS                                   │ Basic
                 ▼                                         ▼
        ┌──────────────┐   plain HTTP + X-CP-Proxy-Auth   ┌──────────────┐
        │    nginx     │ ───────────────────────────────▶ │ command-post │
        │  :8443 mTLS  │                                   │  FastAPI     │
        └──────────────┘                                   └──────┬───────┘
                                                     ┌────────────┼────────────┐
                                                     ▼            ▼            ▼
                                                ┌─────────┐ ┌──────────┐ ┌──────────┐
                                                │ Postgres│ │  signer  │ │ step-ca  │
                                                │  store  │ │ CSR sign │ │   CA     │
                                                └─────────┘ └──────────┘ └──────────┘
```

- **nginx** terminates operator mTLS, strips forged identity headers, injects the proxy-auth secret, and reverse-proxies to the app. It also 404s `/admin` on the operator door.
- **nginx-lead** (optional) is a second, separate nginx that fronts the lead dashboard with mTLS on `CP_LEAD_PORT` (default `8219`), so a lead reaches the board in a browser without an SSH tunnel. It verifies a **dedicated lead CA** (not the operator root), strips every operator identity header, and sends no proxy secret, so it reaches only the human Basic-auth surface. It runs apart from the operator `nginx`, so a change to it cannot take the operator push door down. In the diagram above the lead reaches command-post either directly over an SSH tunnel or through this door.
- **command-post** is one FastAPI process serving the API and the server-rendered dashboard. It holds no CA credential.
- **signer** is the only holder of a signing credential, internal-only, with its own CN/SAN policy and bearer secret.
- **step-ca** is the team CA. **Postgres** is the durable store. Everything but nginx (and the optional nginx-lead door) stays on the private network.

## The pure-core keystone

The reconciliation logic lives in `core/`, a package that imports **only the Python standard library**: no FastAPI, no database driver, no HTTP. Each module is one responsibility:

| Module | Responsibility |
|---|---|
| `fingerprint` | `Finding`/`AggFinding`, the fingerprint formula, and the freshest-wins + data-ownership `merge`. |
| `idempotency` | The order-invariant batch key and the replay ledger. |
| `cursor` | Opaque base64 cursors over a monotonic `seq`, with stable forward paging. |
| `audit_chain` | The hash-chained append + `verify_chain`. |
| `metrics` | The whole dashboard rollup: KPIs, severity, ATT&CK, assets, coverage, tempo, timeline. |
| `assets` | The per-asset triage grid and detail, with the explainable priority score. |
| `assignments` | Auto-advance matching, deconfliction grouping, CSV export. |
| `certs` | Subject → operator id, trust, and engagement-scoped RBAC. |
| `leads` | PBKDF2 lead password hashing/verification. |
| `enrollment` | One-time token generation, hashing, and the redeem decision. |

Because the core is pure, the entire test suite runs with no database and no server. The app and the in-memory store are thin wiring over it. This is the single most important architectural choice: **every merge, dedup, trust, and audit rule is unit-testable in isolation**, so correctness doesn't depend on standing up infrastructure.

### One rule, many consumers

A few invariants are kept in lockstep across modules by design:

- **The target-matching rule**, host/ip/asset by case-insensitive name, CVE by `data.cve_ids` (upper), is identical in metrics coverage annotation, asset badging, and assignment auto-advance.
- **`data.cve_ids`** is the canonical CVE key everywhere.
- **Freshness is always instant-based**, via one shared timestamp parser (also reused by the enrollment expiry check).
- **Default-deny** is the consistent posture across `certs`, `leads`, and `enrollment`: empty/malformed input yields False/empty/expired, never an exception, never fail-open, with constant-time comparison on every secret.

## The store abstraction

The app talks to a store interface with two implementations: `PgStore` (Postgres, production) and `MemoryStore` (in-process, tests/dev). They expose the identical method surface, selected by whether `DATABASE_URL` is set. Trust and enrollment are read **live per request** from the store, never snapshotted, which is why a lead's grant/revoke takes effect immediately.

## The request lifecycle (a push)

The canonical path, `POST /v1/push`:

1. **Establish identity.** Derive the cert fingerprint from the proxied PEM; require the proxy-auth secret; decide trust. Untrusted → 403.
2. **Bind the operator from the cert**, never the body. A body `operator_id` that disagrees → 403. Require `engagement_id`.
3. **Check RBAC.** The operator must be enrolled in the engagement. Not enrolled → 403.
4. **Marshal the findings**, stamping the cert-authenticated engagement/operator and clamping any future `last_seen`.
5. **Compute the idempotency key** (header or derived) and the **merge first** (pure, copy-on-write).
6. **Short-circuit a true replay.** A seen key whose merge yields no change returns the stored result with `idempotent_replay: true`.
7. **Commit** the new aggregate map; append one event per *changed* fingerprint.
8. **Audit.** Append a hash-chained entry.
9. **Auto-advance** the operator's own touched assignments (best-effort).
10. **Record** the idempotency result; return the delta + cursor.

Every step is default-deny and server-side; there is exactly one place identity is decided and one audit trail where it's recorded.

## Tips & gotchas

- **The core has no I/O.** If you're adding logic, put the pure rule in `core/` (unit-tested) and keep the wiring thin. That's the pattern the whole codebase follows.
- **Merge before replay.** The push computes the merge first, so an idempotency collision never swallows a real change (e.g. an exact revert). Order matters.
- **Trust is live.** No `app.state` snapshot of trust: it's a per-request store read, on purpose.
- **One process, one gate.** The app is a single FastAPI process so there's one enforcement point and one audit trail, not a fan-out of services each re-deciding auth.

---
**Related:** [04. Core concepts](04-core-concepts.md), [14. Security model](14-security-model.md), [18. API reference](18-api-reference.md)

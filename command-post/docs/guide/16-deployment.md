# Deployment

> [Documentation](README.md) / Deployment

**What it is.** How the Command Post is packaged and run in production: the compose services, the Makefile targets that drive them, the self-healing server certificate, and a pointer to the tested end-to-end AWS runbook. For step-by-step cloud instructions, this page defers to [`deploy-aws.md`](../deploy-aws.md); here is the shape of the whole thing.

## The stack

The CP is a small set of containers on one private network, in a deliberate dependency order:

| Service | Role |
|---|---|
| **postgres** | The durable store (roster, findings, event log, audit chain, assignments). Runs migrations on a fresh volume. |
| **step-ca** | The team certificate authority; self-initializes on first boot. |
| **cert-init** | A one-shot (runs as root) that mints the CA root, the server cert, and the operator leaf certs, writes `trust.json`, and **exits 0**. |
| **nginx** | Terminates mTLS on `:8443`, strips forged identity headers, injects the proxy-auth secret, and reverse-proxies to the app. |
| **nginx-lead** | Optional. A separate terminator that fronts the lead dashboard with mTLS on `CP_LEAD_PORT` (default `8219`) so a lead reaches it in a browser without an SSH tunnel. Verifies a dedicated lead CA, runs apart from the operator `nginx`. Start it only when you want the browser door (see the [runbook](../deploy-aws.md) §12). |
| **command-post** | The FastAPI app: the API + the dashboard, on plain HTTP behind nginx. Applies any pending migrations at boot. |
| **signer** | The internal-only CSR-signing sidecar, the sole holder of a signing credential. |
| **operator-alice / -bob** | One-shot **dev** client agents that push a sample batch and exit. Not for production. |

This is a **stateful, single-instance** design: the team CA and the Postgres data must persist, so one durable box beats an orchestrated cluster here.

## The Makefile

| Target | Does |
|---|---|
| `make test` | The P0 gate: `pytest -q` over the stdlib-only core. No Docker. |
| `make up` | `docker compose up -d --build` (all services, including the dev operators). |
| `make down` | `docker compose down -v`: **destroys the volumes** (CA, certs, data). |
| `make ca-bootstrap` | Bootstraps the CA. |
| `make e2e` | The full end-to-end acceptance script. |

> [!IMPORTANT]
> On a real server bring up only the server services (`docker compose up -d --build postgres step-ca cert-init nginx command-post signer`), never a bare `make up`, which also starts the dev operator agents. Add `nginx-lead` to that list if you want the optional lead browser door. And remember `make down` deletes data; losing the `stepca`/`certs` volumes means re-issuing the CA and every operator cert.

## The compose overlays

- The **base `docker-compose.yml`** publishes the lead/dashboard door on `127.0.0.1:8009` (loopback-only, never web-exposed) so `mint-operator.sh` / `revoke-operator.sh` and the dashboard are reachable on the box out of the box. A `docker-compose.override.yml` (git-ignored, local dev) can still remap it to avoid colliding with a local Hannibal app on `:8000`; the e2e script pins the base file.
- **`docker-compose.livedata.yml`** points the operator agents at a real Hannibal SQLite database (mounted read-only) for a given engagement, for demoing against real data.

## The self-healing server certificate

step-ca issues long-lived (10y) server certs, and the cert's SAN must match the public IP operators connect to. On a fixed IP the cert needs no attention; but on a cloud box whose public IP can change on stop/start, `scripts/cp-cert-refresh.sh` keeps the SAN current:

- It reads the box's current public IP from cloud instance metadata (IMDSv2).
- It re-mints the server cert **when** the SAN is stale (the IP changed), or as a safety net if the cert is within 8h of expiry (rare on a 10y cert), then reloads nginx (and `nginx-lead`, the optional lead door, when it is running, since it terminates TLS with the same cert).
- A systemd timer runs it at boot and every 6 hours.

So the **server half** of an IP change is automatic. Trust is by fingerprint, not hostname, so operators never re-enroll. At most a lead tells them the new IP, a one-field change on their side. An Elastic/static IP avoids even that.

> [!NOTE]
> The migration runner is designed for this stateful model. `docker-entrypoint-initdb.d` only runs on a *fresh* Postgres volume, so the app also carries an in-process runner (`apply_migrations`) that applies any pending migration on an *existing* volume at boot. Every migration is written idempotently, because a legacy volume predating the `schema_migrations` bookkeeping table is treated as "nothing applied" and re-run in full. See [Data model & schema](17-data-model.md).

## The AWS runbook

[`deploy-aws.md`](../deploy-aws.md) is the tested, single-instance EC2 deployment: instance sizing and swap, the security group (open only the mTLS port + SSH; keep the app, CA, Postgres, and signer private), host prep, the `.env` with `COMMAND_POST_ENV=production` and fresh secrets, bringing up server services only, verifying the `403` on the mTLS door, reaching the dashboard by SSH tunnel, installing the cert-refresh timer, and onboarding/offboarding with the mint/revoke scripts. It also lists the hardening follow-ups (dedicated enroll CA, split TLS roles, a secrets manager, volume backups, and the concurrent-push merge caveat).

## Tips & gotchas

- **Only the mTLS port is public.** The app, step-ca, Postgres, and the signer stay internal. The impersonation fix depends on it.
- **`cert-init` Exited (0) is correct.** It's a bootstrapper, not a service.
- **The stack is stateful.** Back up the `pgdata`, `certs`, and `stepca` volumes; don't treat the box as disposable.
- **One box, on purpose.** The shared CA + Postgres state make a single durable instance the right call over ECS/k8s for this prototype.

---
**Related:** [02. Installation](02-installation.md), [17. Data model & schema](17-data-model.md), [16→AWS runbook](../deploy-aws.md)

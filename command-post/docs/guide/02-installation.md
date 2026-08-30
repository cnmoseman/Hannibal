# Installation

> [Documentation](README.md) / Installation

**What it is.** How to get from the `command-post/` source to a running Command Post: first the pure-logic test suite (no infrastructure at all), then the full `docker compose` stack. For a hardened single-instance cloud deployment, this page hands off to the tested [AWS runbook](../deploy-aws.md).

## Prerequisites

- **Python 3.10+** for the test suite and the app. The `core/` package and the tests import **only the Python standard library**, so the suite runs with nothing installed beyond `pytest`.
- **Docker + the compose plugin** for the full stack (`postgres`, `step-ca`, `cert-init`, `nginx`, `command-post`, `signer`). Plus `make` and `gettext-base` (for `envsubst`, used to render the nginx config).

## Run the pure-logic tests (zero infrastructure)

The reconciliation keystone (fingerprint merge, idempotency, the cursor, the hash-chained audit, cert trust/RBAC) is stdlib-only and fully unit-tested without a database or the app:

```bash
cd command-post
python -m pytest -q          # or: make test
```

This exercises the whole `core/` package: the fingerprint merge dedupes two operators into one row with a unioned `reported_by`; a replayed idempotent batch is a no-op; `verify_chain` returns True for a clean chain and False on any tamper; the cursor pages correctly at boundaries; and an unknown cert fingerprint is rejected. If this passes, the logic is sound regardless of how you deploy it.

## Bring up the full stack

```bash
cp .env.example .env         # then edit, see Configuration
make up                      # docker compose up -d --build
```

`make up` builds and starts every service on a private `cp-net` network. The startup order is enforced by health checks and completion gates:

1. **`postgres`** comes up and passes `pg_isready`. On a fresh volume, initdb runs the migrations mounted into it (`001`–`007` plus `011`) from `infra/postgres/`; the app applies the rest (`008`–`010`) at boot (see [Data model](17-data-model.md#the-migration-runner)).
2. **`step-ca`** self-initializes the team certificate authority.
3. **`cert-init`** (a one-shot, runs as root) mints the CA root, the server cert, the operator leaf certs, and writes `trust.json` into the shared `certs` volume, then **exits 0**. That `Exited (0)` status is correct; everything downstream waited on its successful completion.
4. **`nginx`** renders its config with `envsubst` and starts terminating mTLS on `:8443`.
5. **`command-post`** connects to Postgres, applies any pending migrations, and serves the API + dashboard on plain HTTP `:8000` behind nginx.
6. **`signer`** starts internally as the sole CSR-signing sidecar.

> [!IMPORTANT]
> Do **not** run a bare `docker compose up` in production. The compose file also defines `operator-alice` and `operator-bob`, one-shot **dev** client agents that push a sample batch and exit. On a real server bring up only the server services:
> ```bash
> docker compose up -d --build postgres step-ca cert-init nginx command-post signer
> ```

## Verify

```bash
docker compose ps                                                  # all Up/healthy; cert-init Exited (0)
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost:8443/  # 403 = mTLS door up, cert enforced
```

A **403** from the operator door means the server is reachable and mTLS is being enforced (you presented no client cert, so you were rejected, exactly right). The dashboard is deliberately **not** on the public operator port; reach it on the lead door (`127.0.0.1:8009`, published loopback-only by the base compose; via an SSH tunnel in the cloud) and log in with the lead account.

## The P0 acceptance test

`scripts/e2e.sh` (also `make e2e`) is the end-to-end gate. It wipes volumes, brings the stack up, waits for the two operator one-shots to exit cleanly, asserts a finding landed in `findings_agg` + `event_log`, proves a no-cert push is rejected, and runs the full enrollment path (a lead mints a token, a new operator self-enrolls with a CN-only CSR, and its cert lands live in the trust store). Exit 0 is a pass.

## Tips & gotchas

- **`cert-init` showing `Exited (0)` is not an error.** It is a one-shot bootstrapper, not a long-running service.
- **The tests need no Docker.** If `make test` fails, it is a logic or Python-version issue, not an infrastructure one. The suite is stdlib + pytest only.
- **`make down` destroys data.** It runs `docker compose down -v`, removing the `pgdata`, `stepca`, and `certs` volumes. Losing `stepca`/`certs` means re-issuing the CA and every operator cert.
- **Docker must be wired into your distro.** On WSL/Kali the compose stack needs Docker actually installed in the distro before `make up` will work.

---
**Related:** [03. Configuration](03-configuration.md), [16. Deployment](16-deployment.md), [02→AWS runbook](../deploy-aws.md)

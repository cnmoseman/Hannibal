# Configuration

> [Documentation](README.md) / Configuration

**What it is.** Every knob the Command Post reads, where it reads it from, and the fail-closed guard that refuses to boot a production server left on dev defaults. The CP has **no runtime settings API**: all server configuration is environment variables, set once at boot (via `.env` and the compose `environment:` blocks). The dashboard's [Settings](11-settings.md) are a separate, browser-local concern and change nothing on the server.

## Where configuration comes from

Two layers:

1. **`.env`** (copied from `.env.example`) carries the deployment's short-name variables: `POSTGRES_PASSWORD`, `CP_PROXY_SECRET`, `LEAD_USER`/`LEAD_PASS`, `SERVER_FQDN`, `CP_PUBLIC_PORT`, and so on. `docker-compose.yml` maps these into the app's `COMMAND_POST_*` variables (e.g. `CP_PROXY_SECRET` → `COMMAND_POST_PROXY_SECRET`).
2. **`command_post/config.py`** is the source of truth for what the *app* actually reads. Everything below resolves through it.

## The app's environment variables

### Store, trust & RBAC

| Variable | Purpose | Default | Secret |
|---|---|---|---|
| `DATABASE_URL` | Postgres DSN. Unset ⇒ in-memory store (tests/dev only). | unset | yes (embeds the PG password) |
| `COMMAND_POST_TRUST_FILE` | Path to `trust.json`, the boot seed for the DB trust store. | `/certs/trust.json` | no |
| `COMMAND_POST_TRUSTED_FPS` | Env fallback list `"fp1,fp2"` of trusted cert fingerprints (tests). | `""` | no (fingerprints are public) |
| `COMMAND_POST_RBAC` | Env fallback RBAC `"alice:eng-1\|eng-2,bob:eng-1"`. | `""` | no |
| `COMMAND_POST_MIGRATIONS_DIR` | Override the migration SQL directory. | `infra/postgres` | no |

When `DATABASE_URL` is set the app uses the Postgres store, runs migrations, and seeds the trust store from `trust.json` on first boot only. Trust is then read **live per request** from the database, so a lead's grant or revoke takes effect on the very next request, no restart.

### Lead account (the management door)

| Variable | Purpose | Default | Secret |
|---|---|---|---|
| `COMMAND_POST_LEAD_USER` | Initial named lead username, bootstrapped on first boot. | `lead` | no |
| `COMMAND_POST_LEAD_PASS` | Initial lead password. Blank disables bootstrap. | `""` | **yes** |

Lead passwords are stored as PBKDF2-HMAC-SHA256 hashes (600k iterations, per-account salt), never plaintext. Named accounts (not one shared `admin`) make the audit chain's `created_by` identify the actual human.

### Viewer auth (optional read-only dashboard login)

| Variable | Purpose | Default | Secret |
|---|---|---|---|
| `COMMAND_POST_VIEWER_USER` | Basic-auth user for the read-only view. | `admin` | no |
| `COMMAND_POST_VIEWER_PASS` | Basic-auth password. **Blank disables the viewer.** | `""` | **yes** |

Blank `VIEWER_PASS` means the read surface (dashboard, findings, metrics) falls back to the lead credential, a single-account deploy. It is never anonymous and never a guessable default.

### The security door

| Variable | Purpose | Default | Secret |
|---|---|---|---|
| `COMMAND_POST_PROXY_SECRET` | Shared secret nginx injects as `X-CP-Proxy-Auth`; the app trusts client-cert headers **only** on requests carrying it. | `""` | **yes** |
| `COMMAND_POST_ENV` | `production` flips the fail-closed boot guard. | `development` | no |

The proxy secret is the fix that closes operator impersonation: without it, anyone who can reach the plain-HTTP `:8000` door directly could forge `X-SSL-Client-*` headers. See [Security model](14-security-model.md).

### The signer sidecar

| Variable | Purpose | Default | Secret |
|---|---|---|---|
| `COMMAND_POST_SIGNER_URL` | Internal signer base URL. | `http://signer:9001` | no |
| `COMMAND_POST_SIGNER_TOKEN` | Bearer secret the app presents to the signer. | `""` | **yes** |

### Compose / other-service variables (`.env.example`)

These are consumed by the other containers, not by `config.py` directly: `POSTGRES_USER`/`_PASSWORD`/`_DB`; `CA_NAME`, `CA_PROVISIONER`, `CA_URL`, `CERT_TTL`, `STEPCA_INIT_PASSWORD` (**secret**: protects the CA signing key); `SIGNER_TOKEN`, `SIGNER_PROVISIONER`; `SERVER_FQDN` (public host folded into the server cert's SANs); `CP_PUBLIC_PORT` (operator door's host-published port, default `8443`); `CP_LEAD_PORT` (optional lead browser door's host port, default `8219`) with `LEAD_P12_PASS`/`LEAD_CA_TTL` (optional lead-cert generation, consumed by cert-init); `MINIO_ROOT_USER`/`_PASSWORD`; and the `LOCALSTACK_*` dev AWS mock (irrelevant on real AWS).

## The fail-closed production guard

`config.py` keeps an `_INSECURE_DEFAULTS` map of each app secret to its weak values (blank plus a known dev default):

- `COMMAND_POST_PROXY_SECRET` → `{"", "changeit-proxy-dev-only"}`
- `COMMAND_POST_LEAD_PASS` → `{"", "changeit-lead-dev-only"}`
- `COMMAND_POST_SIGNER_TOKEN` → `{"", "changeit-signer-dev-only"}`

At boot the app calls `assert_secure_config()`:

- In **production** (`COMMAND_POST_ENV=production`), if *any* of those secrets is still at a weak value, it raises `RuntimeError` and **refuses to boot**.
- In **development**, it logs a warning listing the weak variables: `"running with blank/default secrets: …, fine for local dev, but set them before exposing this."`

> [!WARNING]
> Set every secret to a fresh, unique value **before** setting `COMMAND_POST_ENV=production`. Generate them with `openssl rand -hex 32` (proxy secret, signer token) / `openssl rand -hex 16` (Postgres password). A production server will not start until they are real.

## Tips & gotchas

- **No runtime config API.** To change a server setting you edit `.env` and restart the container. There is no admin form for `PROXY_SECRET` or `LEAD_PASS`.
- **`VIEWER_PASS` defaults to blank, not `changeme`.** An older docstring mentions `changeme`; the code defaults blank. Blank means "lead credential only," which is a safe default, not an open one.
- **Trust is live, not cached.** The app does not snapshot trust into memory at boot; it queries the `operator_certs`/`operators` tables per request, which is why revoke is instant.
- **`chmod 600 .env`.** It holds every secret in plaintext. Lock it down, and prefer a secrets manager for real deployments (see the [AWS runbook](../deploy-aws.md) §10).

---
**Related:** [02. Installation](02-installation.md), [14. Security model](14-security-model.md), [17. Data model & schema](17-data-model.md)

---
name: roadrecon
description: Use this skill whenever a task involves Azure AD / Entra ID enumeration, dumping a Microsoft cloud tenant directory, post-authentication recon of Azure AD (users, groups, roles, applications, service principals, devices, MFA status, Conditional Access policies), offline analysis of an Entra tenant, or building Azure attack paths from directory data. Trigger on phrases like "enumerate Entra ID", "dump the Azure AD tenant", "who are the Global Admins", "find users without MFA", "list app registrations and secrets", "map Azure AD attack paths", "analyze Conditional Access policies", "BloodHound for Azure", or any mention of roadrecon or ROADtools — even if the user doesn't name it, when the task is authenticated Azure AD/Entra directory enumeration and offline analysis.
---

# Roadrecon (ROADtools)

## What It Is

Roadrecon, the recon component of the ROADtools framework, authenticates to Azure AD / Entra ID and dumps the **entire tenant directory** (users, groups, roles, applications, service principals, devices, OAuth grants, Conditional Access policies) into a local SQLite database for fast offline analysis through a web GUI or plugins (including a BloodHound export). It reads from the Azure AD Graph / Microsoft Graph APIs using a valid identity.

**Check installed:** `roadrecon --help` (install: `pip3 install roadtools`)
**No OS root needed — needs valid Entra ID credentials/token.** Roadrecon requires an authenticated principal in the target tenant (user creds, device code, or an existing access/refresh token). Any authenticated user can enumerate most of the directory; some data (e.g. full MFA detail) needs higher privilege. It only reads — but the reads are logged in the tenant's sign-in/audit logs.

---

## How It Works

1. **Authenticate** — `roadrecon auth` obtains a token (interactive device code, username/password, or a supplied token) and writes it to a token file (`.roadtools_auth` by default).
2. **Gather** — `roadrecon gather` walks the directory via the Graph APIs and writes every object to a local SQLite DB (`roadrecon.db` by default). This is the bulk, network-heavy step.
3. **Analyze (GUI)** — `roadrecon gui` serves an interactive web UI over the DB (localhost:5000) for browsing users, roles, apps, and relationships offline.
4. **Analyze (plugins)** — `roadrecon plugin <name>` runs analysis/export plugins over the DB (e.g. `bloodhound` to build Azure attack-path JSON, `policies` to dump Conditional Access).
5. **Offline & shareable** — once gathered, the SQLite DB needs no further tenant contact; it can be copied to teammates for offline analysis.

**Default behavior** (`roadrecon gather`): reads the token from `.roadtools_auth` and enumerates the standard directory objects into `roadrecon.db`. `roadrecon gui` then binds `http://127.0.0.1:5000`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell, three phases — `roadrecon auth ...` → `roadrecon gather` → `roadrecon gui` / `roadrecon plugin <name>`. Auth writes a token file the later steps read.
- **Privileges:** no OS root. Requires valid Entra ID credentials or a token for the target tenant. More privilege = more complete data, but a standard user enumerates the bulk of the directory.
- **Timeouts:** `auth` seconds (device-code flow waits for human approval — bound it); `gather` minutes on a small tenant to 10s of minutes on a large one (object count dominates); `gui` is a long-running server — run it backgrounded and stop it when done.
- **Exit codes:** `auth`/`gather` exit `0` on success, non-zero on auth failure (bad creds, MFA challenge, expired token) or API/network error. A failed/expired token is the most common failure — re-auth.
- **Nothing found vs failure:** a successful `gather` always populates core objects; an *empty* DB means auth didn't actually succeed or the token lacked directory read — re-check `auth`. Sparse results for privileged-only data (full MFA, some app secrets) reflect the principal's permissions, not a tool error.
- **Cleanup:** roadrecon writes `roadrecon.db` (the dump) and the token file (`.roadtools_auth`) to the working directory — both contain sensitive tenant data and a live token; secure/delete them per rules of engagement. No persistent tenant-side change beyond the sign-in/audit log entries from the reads.
- **Chain output to:** **BloodHound** (import the `roadrecon plugin bloodhound` JSON for Azure attack paths), AzureHound (alternative collector), the broader ROADtools suite / `roadtx` (token manipulation), ScoutSuite / Prowler (Azure resource-plane posture, complementing the identity-plane view), MFASweep/o365 tooling.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Authenticate via device code (no creds on disk) | `roadrecon auth --device-code` |
| Authenticate with username/password | `roadrecon auth -u <user@tenant> -p '<password>'` |
| Authenticate with an existing access token | `roadrecon auth --access-token <token>` |
| Re-use a refresh token | `roadrecon auth --refresh-token <token>` |
| Target a specific tenant | add `-t <tenant-id-or-domain>` |
| Dump the whole directory | `roadrecon gather` |
| Also collect MFA detail | `roadrecon gather --mfa` |
| Browse the data interactively | `roadrecon gui` → `http://127.0.0.1:5000` |
| Export for BloodHound attack paths | `roadrecon plugin bloodhound` |
| Analyze Conditional Access policies | `roadrecon plugin policies` |
| Use a non-default DB file | add `-d <file.db>` (gather/gui/plugin) |

---

## Subcommands

| Subcommand | Purpose |
|------------|---------|
| `auth` | Obtain and store an access/refresh token for the tenant (the prerequisite for everything else). |
| `gather` | Enumerate the directory into the SQLite database. The core recon step. |
| `gui` | Serve the interactive web analysis UI over the gathered database. |
| `plugin <name>` | Run an analysis/export plugin (BloodHound export, Conditional Access policy analysis, etc.). |

> Confirm the exact flag set for each subcommand with `roadrecon <subcommand> --help`; ROADtools evolves and some options differ by version.

---

## `auth` — Authentication

Writes a token to `.roadtools_auth` (override with `-f`/`--tokenfile`).

| Flag | Description |
|------|-------------|
| `--device-code` | Interactive device-code flow (paste a code at microsoft.com/devicelogin) — avoids putting a password on the host |
| `-u`, `--username <upn>` | Username (UPN). **Note:** password auth creates a clear sign-in log entry |
| `-p`, `--password <pw>` | Password |
| `-t`, `--tenant <id/domain>` | Target tenant (GUID or domain) |
| `-c`, `--client <id>` | OAuth client/app ID to authenticate as |
| `-r`, `--resource <url>` | Target resource/audience (default: AAD Graph) |
| `--access-token <token>` | Use a supplied access token |
| `--refresh-token <token>` | Use a supplied refresh token |
| `-f`, `--tokenfile <file>` | Token file to write/read (default `.roadtools_auth`) |
| `--as-app` | Authenticate as an application (client credentials) |

---

## `gather` — Directory Enumeration

| Flag | Description |
|------|-------------|
| `-d`, `--database <file>` | SQLite DB to write (default `roadrecon.db`) |
| `-f`, `--tokenfile <file>` | Token file to read (default `.roadtools_auth`) |
| `--mfa` | Also collect MFA registration details (slower; may need privilege) |
| `--tokens-stdin` | Read tokens from stdin instead of a file |

Collected objects include: users, groups (and memberships), directory roles and their members, applications / app registrations, service principals (and OAuth2 permission grants), devices, and tenant/authorization policies — everything needed to reason about identity-plane attack paths offline.

---

## `gui` — Offline Analysis UI

| Flag | Description |
|------|-------------|
| `-d`, `--database <file>` | Database to serve (default `roadrecon.db`) |
| `--port <n>` | Listen port (default 5000) |
| `--host <addr>` | Bind address (default localhost) |
| `--debug` | Debug mode |

Browse at `http://127.0.0.1:5000`. **Do not bind to `0.0.0.0`/untrusted networks** — the UI exposes the full tenant dump unauthenticated.

---

## `plugin` — Analysis & Export

| Plugin | What it does |
|--------|--------------|
| `bloodhound` | Export the gathered directory to BloodHound-compatible JSON for Azure AD attack-path analysis |
| `policies` | Dump/analyze Conditional Access policies from the database |

```bash
roadrecon plugin bloodhound        # produces BloodHound import files
roadrecon plugin policies          # Conditional Access policy overview
```

> Additional plugins ship with some builds (e.g. spreadsheet export, timeline). List/confirm with `roadrecon plugin --help`.

---

## Key Analysis Targets

Once gathered, hunt (via GUI or `db`/BloodHound) for:

- Users with **no MFA** registered (especially privileged ones).
- **Guest accounts** with elevated access.
- Members of **privileged directory roles** (Global Administrator, Privileged Role Admin, Application Admin, etc.).
- **App registrations / service principals with secrets or certificates** (credential abuse / privilege escalation).
- **Conditional Access policy gaps** (legacy auth allowed, exclusions, disabled policies).
- Dangerous **OAuth2 permission grants** and over-privileged applications.

---

## Common Commands

```bash
# 1) Authenticate (device code — nothing sensitive on disk but the token)
roadrecon auth --device-code

# 1b) Or with credentials against a specific tenant
roadrecon auth -u user@target.com -p 'Password123' -t target.onmicrosoft.com

# 1c) Or reuse an already-obtained access token
roadrecon auth --access-token eyJ0eXAiOiJKV1Qi...

# 2) Dump the whole directory to roadrecon.db
roadrecon gather

# 2b) Include MFA registration detail
roadrecon gather --mfa

# 3) Analyze interactively (localhost only)
roadrecon gui          # browse http://127.0.0.1:5000

# 4) Export for BloodHound attack-path analysis
roadrecon plugin bloodhound

# 5) Review Conditional Access policies
roadrecon plugin policies

# Use a named DB + token file (multiple tenants / clean separation)
roadrecon auth --device-code -f acme.auth
roadrecon gather -f acme.auth -d acme.db
roadrecon gui -d acme.db
```

---

## Caveats

- **Authorization is mandatory.** Only enumerate tenants you own or are explicitly authorized (in writing) to assess. Even read-only enumeration generates Entra ID sign-in and audit-log entries attributable to the principal you authenticated as.
- **Credentials/tokens are sensitive artifacts.** `.roadtools_auth` holds a live, reusable token and `roadrecon.db` holds the entire directory dump (including app secrets where readable). Protect and delete both per the rules of engagement.
- **Auth is the usual failure point.** Expired tokens, MFA challenges, or Conditional Access blocking the client cause `gather` to fail or return empty — re-run `auth`. Empty DB = auth didn't truly succeed.
- **Data completeness tracks privilege.** A standard user sees most of the directory; full MFA detail and some sensitive attributes require higher privilege. Sparse results may reflect permissions, not a bug.
- **Never expose the GUI.** `roadrecon gui` serves the unauthenticated tenant dump — keep it on localhost; do not bind to external interfaces.
- **Version drift.** ROADtools is actively developed; subcommand flags and available plugins change between releases. Confirm with `roadrecon <subcommand> --help`.
- **Identity plane only.** Roadrecon maps Azure AD/Entra (the directory), not the Azure resource plane (VMs, storage, RBAC on subscriptions) — pair with ScoutSuite/Prowler for resource posture.

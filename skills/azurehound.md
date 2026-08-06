---
name: azurehound
description: Use this skill whenever a task involves Azure / Entra ID (Azure AD) attack-path mapping, BloodHound data collection for Azure, cloud privilege-escalation discovery, enumerating Azure RBAC role assignments, app-role / OAuth grant / service-principal relationships, group memberships, tenant/subscription object collection, finding the shortest path to Global Administrator, or any use of azurehound. Trigger on phrases like "collect Azure data for BloodHound", "map Azure attack paths", "who can become Global Admin", "enumerate Entra ID with BloodHound", "azure privilege escalation graph", "AzureHound collection", or any mention of azurehound directly — even if the user doesn't name it explicitly but the task is BloodHound-style Azure/Entra attack-path enumeration.
---

# AzureHound

## What It Is

AzureHound is the official BloodHound data collector for Azure and Entra ID (Azure AD). It queries Microsoft Graph and Azure Resource Manager (ARM) APIs read-only, then emits a JSON file describing tenants, users, groups, roles, RBAC assignments, app registrations, service principals, VMs, key vaults, and the relationships between them — for import into BloodHound to compute privilege-escalation attack paths.

**Check installed:** `azurehound --version` (or `azurehound -h`)
**No root required.** AzureHound is a single cross-platform Go binary from the BloodHound releases page — not a default Kali apt package. It is **passive**: read-only API calls, no writes to the tenant, minimal audit footprint compared to active tooling. It needs valid Azure credentials with at least `Directory.Read.All` (or an equivalent reader role).

---

## How It Works

1. **Authenticate** — service principal (client ID + secret or certificate), an existing access token (JWT), username/password (ROPC), refresh token, or interactive device-code flow against the target tenant.
2. **Enumerate** — calls Microsoft Graph (`graph.microsoft.com`) and ARM (`management.azure.com`) to read directory objects (users, groups, roles, apps, SPs) and resource objects (subscriptions, resource groups, VMs, key vaults, automation accounts).
3. **Relate** — records edges: group membership, role assignment, ownership, app-role grants, RBAC scope — the data BloodHound turns into attack paths.
4. **Serialize** — writes a single JSON file (`-o`) in BloodHound's import format.
5. **Import & analyze** — load the JSON into BloodHound CE/Enterprise and run pre-built Azure queries (e.g. "Shortest Path to Global Administrator").

**Default behavior:** `azurehound list -o output.json --tenant <tenant>` collects **all** supported object types. `list` does **not** accept a comma-separated list of types — to narrow the collection, run a specific subcommand (`azurehound list users`, `azurehound list groups`, `azurehound list az-role-assignments`, etc.) once per type, or run plain `list` for the full graph.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `azurehound list [auth flags] -o output.json`. The primary verb is `list`; `configure` writes a config file.
- **Privileges:** no OS root needed. Requires an Azure principal with directory **read** access (`Directory.Read.All` or Reader). More privilege = more complete graph (e.g. RBAC on resources needs reader at subscription scope).
- **Auth modes:** service principal (`-a <app_id> -s <secret> --tenant <t>` — note `-a`/`-s`, not `-u`/`-p`), access token (`--jwt <token>`), refresh token (`-r`), username/password (`-u <user> -p <pass>`), or device code (omit secret, just `--tenant`). Confirm exact flag spelling with `azurehound list -h` on the installed build.
- **Timeouts:** small tenant full collection ~1–5 min; large enterprise tenant (tens of thousands of objects) **15 min – 1 hour+**. Collect specific object types to bound it. Honors API throttling/back-off automatically.
- **Exit codes:** `0` on a successful collection (even a small tenant); non-zero on auth failure, insufficient scope, or network/throttling errors. Auth/permission errors print to stderr.
- **Nothing-found vs failure:** a valid JSON file with few objects and exit `0` = a small or low-visibility tenant, not a failure. Empty/missing output with non-zero exit and an auth error = bad credentials or missing scope — re-check the principal's roles.
- **Cleanup:** writes only the local JSON output file; no tenant-side state. Delete the JSON (contains sensitive directory data) when done.
- **Chain output to:** BloodHound CE/Enterprise (import the JSON, run Azure attack-path queries), `az` CLI (verify/abuse a discovered path: `az role assignment`, `az ad sp`, `az vm`), ROADtools (`roadrecon` for complementary Entra data), `roadtx` for token manipulation.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Collect everything (device-code login) | `azurehound list -o all.json --tenant <tenant>` |
| Collect with a service principal | `azurehound list -a <app_id> -s <secret> --tenant <tenant> -o all.json` |
| Collect using a stolen JWT | `azurehound list --jwt <token> -o all.json` |
| Faster: only one object type | `azurehound list users -o users.json` (repeat per type — no comma-separated list) |
| Only role assignments (priv-esc) | `azurehound list az-role-assignments -o roles.json` |
| Write a reusable config file | `azurehound configure` |
| See every supported list target | `azurehound list -h` |
| Increase log verbosity | add `-v 2` |
| Reduce output noise | run without `-v` (default) |

---

## Authentication Options

| Flag(s) | Method | Use when |
|---------|--------|----------|
| `--tenant <tenant>` (only) | Device-code interactive | You have user creds and can complete a browser prompt |
| `-a <app_id> -s <secret> --tenant <t>` | Service principal (secret) | You hold app credentials — best for automation/headless |
| `-a <app_id> --cert <pem> --key <key> --tenant <t>` | Service principal (certificate) | Cert-based app auth |
| `--jwt <token>` | Existing access token | You stole/obtained a valid Graph/ARM JWT |
| `-r <refresh_token>` | Refresh token | You have a refresh token to mint access tokens |
| `-u <user> -p <pass> --tenant <t>` | Username/password (ROPC) | Legacy/ROPC-enabled tenant, no MFA on the account |

> Service-principal auth uses `-a` (application ID) and `-s` (secret), **not** `-u`/`-p` — those are username/password for ROPC. The bearer-token flag is `--jwt`; `--access-token` is not a valid AzureHound flag. Confirm with `azurehound list -h`.

---

## Collection Targets (`list` arguments)

Pass a **single** target as the sub-command argument (e.g. `azurehound list users`) to scope the collection; omit the target to collect all. `list` does **not** accept a comma-separated list of types — run the command once per type if you need more than one but not all. Common targets:

| Target | Collects |
|--------|----------|
| `tenants` | Tenant root object |
| `users` | Entra ID user accounts |
| `groups` | Security/M365 groups + memberships |
| `roles` | Directory (Entra) roles + assignments |
| `apps` | App registrations |
| `service-principals` | Enterprise apps / SPs + app-role assignments |
| `devices` | Registered/joined devices |
| `subscriptions` | Azure subscriptions |
| `resource-groups` | Resource groups |
| `virtual-machines` | VMs (lateral-movement targets) |
| `key-vaults` | Key Vaults + access policies |
| `management-groups` | Management group hierarchy |
| `az-role-assignments` | Azure RBAC assignments (priv-esc edges) |

> The exact granular target names (`az-*` vs bare nouns) differ between versions — run `azurehound list -h` to list valid targets for the installed build.

---

## Required Permissions

| Scope | Grants visibility into |
|-------|------------------------|
| `Directory.Read.All` (Graph) | Users, groups, roles, apps, SPs, devices |
| `Reader` RBAC at subscription/MG scope | Subscriptions, RGs, VMs, key vaults, RBAC assignments |
| Global Reader (Entra role) | Broad directory read in one role |

A principal with only directory read but no ARM reader will return the Entra graph but miss Azure resource RBAC paths — collect with both for full coverage.

---

## Post-Collection — BloodHound Analysis

```bash
# 1. Stand up BloodHound CE (Docker)
curl -L https://ghst.ly/getbhce | docker compose -f - up
# 2. In the BloodHound web UI: Administration > File Ingest > upload all.json
# 3. Run pre-built Azure queries:
#    - "Shortest Path to Global Administrator"
#    - "Azure Users with Privileged Roles"
#    - "Service Principals with high-privilege app roles"
#      (e.g. RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All)
```

Key paths to hunt: shortest path to Global Administrator; users/SPs with `Owner` or `User Access Administrator` RBAC; SPs holding dangerous Graph app roles; VM Contributor over sensitive VMs (run-command → host access).

---

## Common Commands

```bash
# Full collection via interactive device-code login
azurehound list -o azurehound_all.json --tenant target.onmicrosoft.com

# Full collection with a service principal (headless / automation)
azurehound list -a <app_id> -s <secret> --tenant <tenant_id> -o azurehound_all.json

# Collect using a stolen/obtained access token (JWT)
azurehound list --jwt eyJ0eXAi... -o azurehound_all.json

# Fast, quiet: only one directory object type at a time (no comma-separated list)
azurehound list users              -a <app_id> -s <secret> --tenant <t> -o users.json
azurehound list groups             -a <app_id> -s <secret> --tenant <t> -o groups.json
azurehound list service-principals -a <app_id> -s <secret> --tenant <t> -o sps.json

# Only Azure RBAC role assignments
azurehound list az-role-assignments -o roles.json

# Write a config file so future runs reuse auth/settings
azurehound configure

# Verbose run for troubleshooting auth/throttling
azurehound list --tenant target.onmicrosoft.com -o out.json -v 2

# Chain: collect, then import to BloodHound CE and query Global Admin paths
azurehound list -a <app_id> -s <secret> --tenant <t> -o out.json
# -> upload out.json in BloodHound UI -> run "Shortest Path to Global Administrator"
```

---

## Caveats

- **Authorization is mandatory.** Only collect against tenants you own or are explicitly contracted to assess — directory enumeration of a third-party tenant is unauthorized access.
- **Passive but logged.** Read-only and low-noise, yet Graph/ARM sign-ins and queries still appear in Entra sign-in and audit logs. Defenders with proper monitoring can spot a bulk collection.
- **Permissions cap completeness.** Missing ARM `Reader` hides resource RBAC paths; missing `Directory.Read.All` hides directory objects. Verify the principal's scope before trusting an "empty" result.
- **Credentials in output.** The JSON exposes the full directory/relationship graph — treat it as sensitive and delete after import.
- **Not a default Kali tool.** It is a standalone Go binary from the BloodHound releases page; ensure the version matches your BloodHound (CE vs legacy) import schema.
- **Throttling.** Very large tenants hit Graph/ARM rate limits; AzureHound backs off but collection slows — budget time and avoid parallel duplicate runs.
- **Flag/target drift between versions.** Confirm auth flags and `list` targets with `azurehound list -h` on the installed build.

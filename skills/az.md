---
name: az
description: Use this skill whenever a task involves the Azure CLI, Azure cloud enumeration, Entra ID (Azure AD) reconnaissance, listing or interacting with Azure subscriptions/resource groups/VMs/storage accounts/key vaults, enumerating Azure RBAC role assignments, listing users/groups/service-principals/app-registrations, reading storage blobs or secrets, calling the Azure REST/Graph API, or any use of the `az` command. Trigger on phrases like "enumerate Azure", "list Azure subscriptions", "what can this Azure account access", "Azure pentest recon", "check Azure storage for public blobs", "list Entra ID users", "dump role assignments", "az login", "Azure privilege escalation", or any mention of the az / Azure CLI directly — even if the user doesn't name az explicitly but the task is Azure/Entra cloud enumeration or resource interaction.
---

# az (Azure CLI)

## What It Is

`az` is Microsoft's official cross-platform command-line interface for authenticating to Azure and enumerating, reading, or managing every Azure resource and Entra ID (Azure AD) object. For a red-teamer it is the primary tool for cloud recon: once authenticated, it lists subscriptions, resources, identities, RBAC assignments, and secrets the principal can see.

**Check installed:** `az version` (or `az --version`)
**No OS root required.** `az` is a Python-based CLI installed cross-platform (Windows winget/MSI, Linux apt/curl, macOS brew). It is **not** a privileged tool — its power comes entirely from the **Azure credentials** you authenticate with. Read operations are passive but appear in Azure sign-in and activity logs.

---

## How It Works

1. **Authenticate** — `az login` (interactive/device-code) or `az login --service-principal` caches a token in `~/.azure/`.
2. **Select context** — pick the active subscription (`az account set`); commands run against it unless scoped otherwise.
3. **Invoke a command group** — `az <group> <subcommand>` maps to Azure Resource Manager (ARM) or Microsoft Graph (`az ad ...`) API calls.
4. **Filter/shape output** — default JSON, or `-o table`/`-o tsv`, plus server-side `--query` (JMESPath).
5. **Act on findings** — read blobs/secrets, run VM commands, or enumerate role assignments to find privilege-escalation paths.

**Default behavior:** with no `-o` flag, `az` returns **JSON**. Most `list` commands operate on the **currently active subscription** only; add `--all` (role assignments) or loop over subscriptions to widen scope. `az ad` commands operate at the **tenant/directory** level, not per-subscription.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `az <group> <subcommand> [options]`. Use `--only-show-errors` to suppress warnings and `-o json`/`-o tsv` for parseable output.
- **Privileges:** no OS root. Capability = the Azure RBAC roles + Entra roles held by the logged-in principal. Always confirm identity first with `az account show`.
- **Auth for headless agents:** `az login --use-device-code` (prints a code to enter in a browser) or fully non-interactive `az login --service-principal -u <app_id> -p <secret> --tenant <tenant_id>`.
- **Timeouts:** single `list`/`show` calls 1–10s; tenant-wide `az ad user list` / `az role assignment list --all` on a large tenant can take **30s–several minutes** (paged). Bound large pulls with `--query`/server-side filters.
- **Exit codes:** `0` on success; non-zero on auth failure, missing permission (403), or not-found (404). `az` prints errors to stderr.
- **Nothing-found vs failure:** an empty JSON array `[]` with exit `0` means the principal simply can't see any objects of that type (or none exist) — **not** an error. A non-zero exit with `AuthorizationFailed`/`Forbidden` means the identity lacks the role — pivot to a different identity or scope.
- **Cleanup:** cached tokens live in `~/.azure/`. Run `az logout` (or delete the dir) to clear credentials when done.
- **Chain output to:** `azurehound` (BloodHound attack-path graph of the same tenant), BloodHound, ROADtools/roadrecon, `jq` for filtering, `nmap`/`crackmapexec` against discovered VM public IPs, and follow-on `az` calls (read a secret a role assignment exposed).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Log in (headless) | `az login --use-device-code` |
| Log in as service principal | `az login --service-principal -u <app_id> -p <secret> --tenant <t>` |
| Who am I / current context | `az account show` |
| List subscriptions I can access | `az account list -o table` |
| Switch active subscription | `az account set --subscription <id>` |
| List resource groups | `az group list -o table` |
| List every resource | `az resource list -o table` |
| List VMs | `az vm list -o table` |
| Find VM public IPs | `az vm list-ip-addresses -o table` |
| List storage accounts | `az storage account list -o table` |
| List blobs in a container | `az storage blob list --account-name <a> --container-name <c> -o table` |
| List Key Vaults | `az keyvault list -o table` |
| List/read vault secrets | `az keyvault secret list --vault-name <v>` → `az keyvault secret show ...` |
| List Entra users | `az ad user list -o table` |
| List service principals | `az ad sp list --all -o table` |
| List app registrations | `az ad app list -o table` |
| All role assignments | `az role assignment list --all -o table` |
| My role assignments | `az role assignment list --assignee <upn/objectId> -o table` |
| Arbitrary REST/Graph call | `az rest --method GET --url '<url>'` |

---

## Recon Command Groups (red-team focus)

### `az account` — identity & subscription context
| Command | Purpose |
|---------|---------|
| `az account show` | Current identity, tenant, subscription |
| `az account list -o table` | Subscriptions the principal can access |
| `az account set --subscription <id>` | Change active subscription |
| `az account tenant list` | Tenants visible to the identity |
| `az account get-access-token` | Print a raw bearer token (reuse against Graph/ARM) |

### `az ad` — Entra ID (Azure AD) directory
| Command | Purpose |
|---------|---------|
| `az ad signed-in-user show` | Details of the current user |
| `az ad user list` | All directory users |
| `az ad group list` | Groups (then `az ad group member list -g <id>`) |
| `az ad sp list --all` | Service principals (enterprise apps) |
| `az ad app list` | App registrations |
| `az ad app credential list --id <appId>` | App secrets/cert metadata |
| `az ad app permission list --id <appId>` | Delegated/app API permissions |

### `az role` — RBAC (privilege-escalation hunting)
| Command | Purpose |
|---------|---------|
| `az role assignment list --all` | Every assignment in the subscription |
| `az role assignment list --assignee <id>` | What a principal can do |
| `az role definition list` | Available role definitions |
| `az role assignment list --include-inherited --all` | Include inherited/MG-scope grants |

### `az vm` — compute (lateral movement)
| Command | Purpose |
|---------|---------|
| `az vm list -o table` | All VMs |
| `az vm list-ip-addresses -o table` | Public/private IPs |
| `az vm run-command invoke -g <rg> -n <vm> --command-id RunShellScript --scripts '<cmd>'` | Run a command on a Linux VM (needs VM Contributor / run-command rights) |
| `az vm run-command invoke ... --command-id RunPowerShellScript ...` | Run PowerShell on a Windows VM |

### `az storage` — data exfil
| Command | Purpose |
|---------|---------|
| `az storage account list -o table` | Storage accounts |
| `az storage account keys list --account-name <a>` | Account keys (full data access) |
| `az storage container list --account-name <a>` | Containers (note public ones) |
| `az storage blob list --account-name <a> --container-name <c>` | Blobs in a container |
| `az storage blob download --account-name <a> -c <c> -n <blob> -f out` | Pull a blob |

### `az keyvault` — secrets
| Command | Purpose |
|---------|---------|
| `az keyvault list` | Vaults |
| `az keyvault secret list --vault-name <v>` | Secret names |
| `az keyvault secret show --vault-name <v> -n <name>` | Read a secret value |
| `az keyvault key list` / `az keyvault certificate list` | Keys / certs |

### `az resource` / `az rest` — broad + raw
| Command | Purpose |
|---------|---------|
| `az resource list -o table` | Everything ARM can see |
| `az rest --method GET --url '<arm-or-graph-url>'` | Call any ARM/Graph endpoint (undocumented or unsupported by a command group) |

---

## Output & Filtering

| Flag | Effect |
|------|--------|
| `-o json` | Default — structured, best for piping to `jq` |
| `-o table` | Human-readable columns |
| `-o tsv` | Tab-separated — best for shell scripting / `awk` |
| `-o yaml` | YAML |
| `--query "<JMESPath>"` | Server/client-side filter, e.g. `--query "[].{name:name, id:id}"` |
| `--only-show-errors` | Suppress warnings (cleaner agent parsing) |
| `--all` | (role assignment) include all scopes |

```bash
# JMESPath: just the names of all storage accounts
az storage account list --query "[].name" -o tsv

# Pipe JSON to jq instead
az resource list -o json | jq -r '.[] | .name'
```

---

## Common Commands

```bash
# --- Auth & context ---
az login --use-device-code                              # headless interactive login
az login --service-principal -u <app_id> -p <secret> --tenant <tenant_id>
az account show                                         # confirm WHO / WHICH tenant first
az account list -o table                                # all accessible subscriptions
az account get-access-token --query accessToken -o tsv  # raw bearer token to reuse

# --- Identity / Entra recon ---
az ad signed-in-user show
az ad user list -o table
az ad sp list --all -o table
az ad app list -o table

# --- Privilege-escalation hunting ---
az role assignment list --all -o table                  # everything in the subscription
az role assignment list --assignee <upn-or-objectId> -o table

# --- Resource enumeration ---
az group list -o table
az resource list -o table
az vm list -o table
az vm list-ip-addresses -o table                        # find internet-facing VMs

# --- Data: storage & secrets ---
az storage account list -o table
az storage container list --account-name <acct> --auth-mode login -o table
az storage blob list --account-name <acct> --container-name <c> -o table
az keyvault list -o table
az keyvault secret list --vault-name <vault> -o table
az keyvault secret show --vault-name <vault> -n <secret-name> --query value -o tsv

# --- Lateral movement: run a command on a VM (needs rights) ---
az vm run-command invoke -g <rg> -n <vm> \
  --command-id RunShellScript --scripts 'id; hostname; cat /etc/passwd'

# --- Raw API for undocumented endpoints ---
az rest --method GET --url 'https://management.azure.com/subscriptions?api-version=2020-01-01'
az rest --method GET --url 'https://graph.microsoft.com/v1.0/me'

# --- Cleanup ---
az logout
```

---

## Caveats

- **Authorization is mandatory.** Only authenticate to and enumerate tenants/subscriptions you own or are explicitly contracted to test. `az` actions run with the real privileges of the identity and can change/delete resources — stick to read-only `list`/`show`/`get` during recon.
- **Everything is logged.** Sign-ins (Entra sign-in logs), management actions (Azure Activity Log), and Graph queries are recorded. `run-command`, key-vault reads, and storage-key listing are high-signal events.
- **Capability = the credential, not the tool.** An empty result usually means the principal lacks the role, not that nothing exists. Confirm with `az account show` and try other identities/scopes.
- **Scope traps.** Most `list` commands only see the **active subscription**; `az ad` commands are tenant-wide. Iterate subscriptions for full coverage; use `--all` where supported.
- **Secrets land on disk.** Cached tokens in `~/.azure/`, plus any downloaded blobs/secrets, are sensitive — clean up and `az logout`.
- **Destructive subcommands exist.** `delete`, `create`, `update`, `run-command`, key rotation, etc. mutate the tenant — never run them outside an authorized, scoped engagement.
- **Confirm flags per version.** `az` evolves quickly and uses extensions; verify subcommand/flag spelling with `az <group> --help` on the installed version.

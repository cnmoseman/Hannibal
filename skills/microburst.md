---
name: microburst
description: Use this skill whenever a task involves Azure cloud penetration testing, Microsoft cloud enumeration, Entra ID / Azure AD recon, finding public Azure storage accounts or blob containers, discovering Azure subdomains, harvesting Azure credentials, enumerating Automation Accounts / Function Apps / App Services / Key Vaults, subscription and resource discovery, or any use of MicroBurst. Trigger on phrases like "enumerate Azure", "find public Azure blobs", "Azure storage recon", "check Azure attack surface", "dump Azure secrets", "Azure AD enumeration", "what cloud assets does this org have", "Azure subdomain takeover", "pentest the Azure tenant", or any mention of microburst / MicroBurst directly — even if the user doesn't name the tool but the task is Azure/Entra cloud reconnaissance or credential harvesting.
---

# MicroBurst

## What It Is

MicroBurst is NetSPI's PowerShell toolkit for Azure security assessment. It bundles functions for unauthenticated external recon (subdomain and public-blob discovery) and authenticated enumeration of storage, networking, Entra ID, subscriptions, Automation Accounts, and credential harvesting across an Azure tenant.

**Check installed:** `Get-Module -ListAvailable MicroBurst` (or confirm the cloned repo path exists, e.g. `Test-Path .\MicroBurst\MicroBurst.psm1`)
**PowerShell module, Windows-oriented.** Not a single binary — it is a set of `.ps1`/`.psm1` files you import into a PowerShell session. Authenticated functions need the `Az` (and often `AzureAD`/`MSOnline`) modules installed (`Install-Module Az -Force`) and a signed-in session (`Connect-AzAccount`). Unauthenticated recon functions need no credentials.

---

## How It Works

1. **Import** — load the toolkit into PowerShell: `Import-Module .\MicroBurst.psm1` (or dot-source/Import every `.ps1`). This registers all `Invoke-*` / `Get-*` functions.
2. **Unauthenticated recon** — `Invoke-EnumerateAzureSubDomains` and `Invoke-EnumerateAzureBlobs` brute a keyword against Azure's public DNS namespaces (`*.blob.core.windows.net`, `*.azurewebsites.net`, etc.) to find live services and world-readable storage. No login required.
3. **Authenticate** — `Connect-AzAccount` establishes a session; functions then call the Azure Resource Manager / Graph APIs as that identity.
4. **Authenticated enumeration** — `Get-AzDomainInfo` walks every resource the identity can see; specialized functions target storage, SQL, Automation, Key Vault, etc.
5. **Credential harvesting** — `Get-AzPasswords` aggregates secrets from App Services, Automation Accounts, Function Apps, and Key Vaults into one object.
6. **Output** — results return as PowerShell objects you can pipe, `Format-Table`, or `Export-Csv`.

**Default behavior:** nothing runs on import — you call individual functions. Unauthenticated functions take a `-Base` keyword; authenticated functions operate against the currently connected subscription.

---

## Agent Integration — Hannibal

- **Invoke:** PowerShell session — `pwsh -c "Import-Module ./MicroBurst.psm1; Invoke-EnumerateAzureBlobs -Base targetcorp"`. Chain import + call in one `-Command` so functions are in scope.
- **Privileges:** no OS admin needed. Unauthenticated recon needs no Azure login; authenticated functions need a valid `Connect-AzAccount` session and inherit that identity's RBAC — output scope depends entirely on the role granted.
- **Timeouts:** subdomain/blob keyword sweeps ~30s–5 min depending on permutation count; `Get-AzDomainInfo` on a large tenant 5–30+ min; `Get-AzPasswords` minutes. Bound long sweeps and run wide enumeration in the background.
- **Exit codes:** PowerShell function success/failure surfaces via `$?` and thrown exceptions, not a process exit code. Wrap in `try/catch`; an `AuthenticationFailed` / `null context` error means no Az session.
- **Nothing-found vs failure:** an empty result set (no public blobs, no valid subdomains) is a legitimate finding, not an error. A terminating exception (not authenticated, Az module missing, throttled by Azure) is a failure — check stderr / the catch block.
- **Cleanup:** no target-side artifacts from recon. `Get-AzPasswords` may briefly create/modify Automation runbooks or Function App settings to extract secrets — review output for anything it says it created and remove it. `Disconnect-AzAccount` to drop the session.
- **Chain output to:** discovered storage URLs → manual blob download / `azcopy`; harvested credentials → `az cli` / `Connect-AzAccount` for deeper access; subdomains → nmap, httpx, subdomain-takeover checks; SQL instances → sqlmap / mssql tooling.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Discover Azure subdomains for an org (no auth) | `Invoke-EnumerateAzureSubDomains -Base <keyword> -Verbose` |
| Find public/anonymous blob containers (no auth) | `Invoke-EnumerateAzureBlobs -Base <keyword>` |
| Full authenticated tenant resource dump | `Get-AzDomainInfo -Verbose` |
| Harvest credentials across services | `Get-AzPasswords -Verbose` |
| Extract storage account keys (authenticated) | `Get-AzStorageKeysREST -StorageAccount <account>` |
| Find Automation runbooks (priv-esc) | `Get-AzAutomationAccount \| Get-AzAutomationRunbook` |
| Enumerate SQL servers/databases | `Get-AzSQLInstances` |
| Save results for parsing | pipe to `Export-Csv out.csv` or `ConvertTo-Json` |

---

## Key Functions

### Unauthenticated (external recon — no Azure login)
| Function | Purpose |
|----------|---------|
| `Invoke-EnumerateAzureSubDomains -Base <kw>` | Brute Azure public namespaces for live services tied to a keyword (storage, web apps, databases, Key Vault, etc.). |
| `Invoke-EnumerateAzureBlobs -Base <kw>` | Discover storage accounts and world-readable/writable blob containers by permuting the keyword. Always a high-priority finding. |

### Authenticated (require `Connect-AzAccount` + Az module)
| Function | Purpose |
|----------|---------|
| `Get-AzDomainInfo` | Full enumeration of resources visible to the current identity (storage, VMs, networking, AD info, etc.). |
| `Get-AzPasswords` | Aggregate credentials/secrets from App Services, Automation Accounts, Function Apps, and Key Vaults. |
| `Get-AzStorageKeysREST -StorageAccount <acct>` | Extract storage account keys via the REST API using the current session. |
| `Get-AzAutomationAccount` / `Get-AzAutomationRunbook` | Enumerate Automation Accounts and runbooks — a common privilege-escalation vector. |
| `Get-AzSQLInstances` | List SQL servers and databases in the subscription. |

> Function names and parameters vary across MicroBurst releases and between the AzureAD/MSOnline vs Az backends. Confirm with `Get-Command -Module MicroBurst` and `Get-Help <FunctionName> -Full` after import.

---

## Common Commands

```powershell
# Import the whole toolkit into the session
Import-Module .\MicroBurst.psm1
# (alternative) dot-source every script
Get-ChildItem -Recurse .\MicroBurst\ -Filter *.ps1 | ForEach-Object { . $_.FullName }

# --- Unauthenticated external recon (no login) ---
Invoke-EnumerateAzureSubDomains -Base targetcorp -Verbose      # find Azure subdomains
Invoke-EnumerateAzureBlobs -Base targetcorp                    # find public blob containers

# --- Authenticated enumeration (requires Az session) ---
Connect-AzAccount                                              # sign in first
Get-AzDomainInfo -Verbose                                      # full tenant resource dump
Get-AzPasswords -Verbose                                       # harvest secrets across services
Get-AzStorageKeysREST -StorageAccount targetcorpstorage        # extract storage account keys (auth)
Get-AzAutomationAccount | Get-AzAutomationRunbook              # automation runbooks (priv-esc)
Get-AzSQLInstances                                             # SQL servers/databases

# Persist results for parsing
Get-AzDomainInfo | ConvertTo-Json -Depth 6 | Out-File domaininfo.json
Invoke-EnumerateAzureBlobs -Base targetcorp | Export-Csv blobs.csv -NoTypeInformation

# Run from bash/WSL via pwsh, import + call in one shot
pwsh -c "Import-Module ./MicroBurst.psm1; Invoke-EnumerateAzureBlobs -Base targetcorp"
```

---

## Caveats

- **Authorization is mandatory.** Only test Azure tenants and subscriptions you own or have explicit written permission to assess. Unauthenticated blob/subdomain enumeration touches Microsoft infrastructure but reveals a customer's exposure — keep it within scope.
- **Windows/PowerShell tool.** Best run in Windows PowerShell or PowerShell 7 (`pwsh`). Authenticated functions hard-depend on the `Az` module (and sometimes `AzureAD`/`MSOnline`); install before use.
- **Auth scope governs results.** `Get-AzDomainInfo`/`Get-AzPasswords` only see what the signed-in identity's RBAC allows — empty results may mean low privilege, not an empty tenant.
- **`Get-AzPasswords` is intrusive.** It may temporarily create or modify Automation runbooks / app settings to extract secrets; it is noisy and may trigger alerts. Review and clean up anything it created.
- **Throttling.** Azure rate-limits API calls and DNS sweeps; large enumerations can be throttled or temporarily blocked — pace wide runs.
- **Version drift.** Function set and parameters change between MicroBurst releases; verify with `Get-Command -Module MicroBurst` and `Get-Help <function>` rather than assuming.

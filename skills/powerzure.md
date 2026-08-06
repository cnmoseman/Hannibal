---
name: powerzure
description: Use this skill whenever a task involves Azure or Entra ID red-team post-exploitation, enumerating Azure role assignments and overprivileged accounts, hunting credentials in App Registrations or Key Vaults, listing storage accounts and public blobs, abusing Automation Accounts/runbooks for privilege escalation, creating Azure persistence/backdoor accounts, lateral movement in an Azure tenant, or any use of powerzure. Trigger on phrases like "enumerate the Azure tenant", "find overprivileged Azure roles", "dump Key Vault secrets", "hunt for app registration credentials", "Azure privilege escalation", "create an Azure backdoor", "post-exploitation in Entra ID", or any mention of powerzure directly — even if the user doesn't name powerzure explicitly but the task is post-compromise enumeration/escalation/persistence inside an Azure/Entra ID environment.
---

# PowerZure

## What It Is

PowerZure is a PowerShell red-team framework for **post-compromise** operations against Azure and Entra ID (Azure AD): enumerating roles, users, service principals, Key Vaults, storage, and Automation resources, then escalating privileges, moving laterally, and establishing persistence. It assumes you already have an authenticated foothold in the tenant.

**Check installed:** `Get-Module -ListAvailable PowerZure` (after import: `Get-AzureTarget` shows the current context)
**PowerShell module — not a binary.** Load it with `Import-Module .\PowerZure.ps1` (or the module manifest). It depends on the **Az PowerShell module** (`Install-Module Az -Force`) and an **active authenticated session** (`Connect-AzAccount` / `az login`). Cross-platform PowerShell (`pwsh`) works where Az does; no OS root needed, but you need valid Azure credentials/token.

---

## How It Works

1. **Authenticate** — establish an Azure session with stolen/valid credentials, a token, or a managed identity (`Connect-AzAccount`).
2. **Import** — `Import-Module PowerZure.ps1` exposes the function set; `Get-Command -Module PowerZure` lists what is available, and `Get-AzureTarget` shows the currently-selected subscription/context.
3. **Enumerate** — query role assignments, users, service principals, app secrets, Key Vaults, and storage to map the tenant and find privilege/credential opportunities.
4. **Escalate / loot** — read Key Vault secrets, extract app-registration credentials, abuse Automation runbooks, access storage blobs.
5. **Persist** — create backdoor users or credentials for durable access.

**Default behavior:** importing the module does nothing on its own; each function is an explicit action. Functions operate in the context (subscription/tenant) of the current Az session — set the right subscription first if the principal has several.

---

## Agent Integration — Hannibal

- **Invoke:** PowerShell host — `pwsh` (cross-platform) or Windows PowerShell. Sequence: `Connect-AzAccount`, `Import-Module .\PowerZure.ps1`, then call functions. Functions return **PowerShell objects** — pipe to `ConvertTo-Json` / `Export-Csv` for capture.
- **Privileges:** no OS root. You need a valid Azure identity; what you can *do* is bounded by that principal's Azure RBAC and Entra roles. Many actions silently return nothing if the principal lacks rights.
- **Timeouts:** individual enumeration calls are seconds to a minute against the Azure REST APIs; tenant-wide sweeps (all users, all role assignments in a big org) can take several minutes and are rate-limited by Azure. Throttling/`429` responses can slow large enumerations.
- **Exit codes:** PowerShell does not use shell exit codes the way CLIs do — judge success by the returned objects and `$?`/`$Error`. An empty result is usually "nothing found or no permission," not a crash; a thrown exception (auth expired, module not loaded, missing Az) is the real failure.
- **Nothing found vs failure:** empty output from an enumeration = either no matching resources or insufficient rights on this principal (try a different subscription/identity) — not a tool error. Exceptions about `Connect-AzAccount`/expired tokens = re-authenticate.
- **Cleanup:** **most functions write Azure activity/audit logs you cannot remove.** Persistence actions (backdoor users, added app secrets) create real, durable objects — track and remove anything you create when the engagement ends.
- **Chain output to:** harvested credentials/secrets → `az login` / further PowerZure with the new principal, or microsoft365 tooling; discovered storage/Key Vault data → exfil triage; valid users from omnispray → import as targets here. PowerZure is typically the post-access stage after omnispray/credential phishing yields a tenant foothold.

---

## Decision Tree — Pick Your Command

| Goal | Function |
|------|----------|
| Show current context (subscription/identity) | `Get-AzureTarget` |
| List every available PowerZure function | `Get-Command -Module PowerZure` |
| Map role assignments / find overprivilege | `Get-AzureRoleAssignment` |
| Enumerate Entra ID users | `Get-AzureADUser` |
| Enumerate apps / service principals | `Get-AzureADServicePrincipal` |
| List Key Vaults | `Get-AzureKeyVault` |
| Read a Key Vault secret | `Get-AzureKeyVaultContent -VaultName <vault>` |
| Enumerate storage accounts / public blobs | `Get-AzureStorageContent` |
| Establish persistence | `New-AzureBackdoor -Username <u> -Password <p>` |
| Read an Automation runbook (starting point for priv-esc) | `Get-AzureRunbookContent -ResourceGroup <rg> -AutomationAccount <aa>` |

> Function names and parameters have drifted across PowerZure versions. Treat `Get-Command -Module PowerZure` as the **authoritative list for the installed build** and confirm parameters with `Get-Help <Function> -Detailed` before relying on them.

---

## Function Reference

### Enumeration (read-only recon)

| Function | What it does |
|----------|--------------|
| `Get-AzureTarget` | Print the currently-selected subscription/identity context |
| `Get-AzureRoleAssignment` | List role assignments — look for Owner/Contributor/`*` on high-value scopes |
| `Get-AzureADUser` | Enumerate Entra ID users |
| `Get-AzureADServicePrincipal` | Enumerate app registrations and service principals |
| `Get-AzureKeyVault` | List Key Vaults in scope |
| `Get-AzureKeyVaultContent -VaultName <v>` | Read the contents (secrets/keys/certificates) of a specific Key Vault |
| `Get-AzureStorageContent` | Enumerate storage accounts and enumerate/read blob content |

### Post-Exploitation (escalation & persistence — intrusive)

| Function | What it does |
|----------|--------------|
| `New-AzureBackdoor -Username <u> -Password <p>` | Create a persistent backdoor account |
| `Get-AzureRunbookContent -ResourceGroup <rg> -AutomationAccount <aa>` | Read the code of an Automation runbook — starting point for runbook-based privilege-escalation analysis |

---

## What To Look For In Output

Functions return objects; high-value indicators:

| Signal | Why it matters |
|--------|----------------|
| Role = `Owner` / `Contributor` / `*` on subscriptions or key resources | Privilege-escalation / takeover path |
| Secrets/certificates in app registrations | Reusable credentials for lateral movement |
| Publicly accessible storage containers/blobs | Data exposure / exfil target |
| Automation Accounts with elevated managed identities | Runbook-based priv-esc path |
| Key Vault access on the current principal | Direct secret looting |

---

## Common Commands

```powershell
# 1) Authenticate with the compromised identity, then load PowerZure
Connect-AzAccount                      # or: az login (then import the Az session)
Import-Module .\PowerZure.ps1
Get-AzureTarget                        # confirm current subscription/identity context
Get-Command -Module PowerZure          # authoritative function list for this build

# 2) Map the tenant — find overprivileged principals
Get-AzureRoleAssignment | ConvertTo-Json -Depth 4 > roles.json

# 3) Enumerate identities and apps
Get-AzureADUser
Get-AzureADServicePrincipal

# 4) Hunt for credentials via Key Vault
Get-AzureKeyVault
Get-AzureKeyVaultContent -VaultName TargetVault

# 5) Storage exposure / blob content
Get-AzureStorageContent

# 6) Persistence (intrusive — authorized engagements only)
New-AzureBackdoor -Username backdoor@target.com -Password 'P@ssw0rd123'

# 7) Runbook analysis (starting point for priv-esc via Automation)
Get-AzureRunbookContent -ResourceGroup ProdRG -AutomationAccount AutomationAcct

# Confirm exact parameters before use
Get-Help Get-AzureKeyVaultContent -Detailed
```

---

## Caveats

- **Authorization required.** PowerZure is post-compromise tooling; running it against a tenant without explicit written authorization is unlawful. Persistence and escalation functions make real, lasting changes.
- **Loud by design.** Most functions generate Azure Activity Log / Entra audit entries you **cannot** delete. Assume the blue team can see your enumeration and any objects you create.
- **Bounded by the principal.** What you can read or do depends entirely on the compromised identity's RBAC/Entra roles. Empty results often mean "no permission," not "nothing exists" — pivot to another identity/subscription.
- **Dependencies.** Requires the Az PowerShell module and an active authenticated session. If functions throw, verify `Get-Module Az` and re-run `Connect-AzAccount` (tokens expire).
- **Version drift.** Function names/parameters vary across PowerZure releases (the project is older/less maintained). Use `Get-Command -Module PowerZure` and `Get-Help <Function>` on the installed version rather than assuming names.
- **Clean up persistence.** Remove backdoor users, added app secrets, and any escalated assignments at engagement end; document everything created.

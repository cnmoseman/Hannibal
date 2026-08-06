---
name: cloudsploit
description: Use this skill whenever a task involves scanning a live cloud account for security misconfigurations, auditing AWS / Azure / GCP / Oracle against CIS and best-practice benchmarks, finding insecure cloud resources (public storage, open security groups, weak IAM, missing encryption/logging) using read-only API access, generating a cloud security posture report, or any use of CloudSploit. Trigger on phrases like "audit our AWS account", "scan the Azure subscription for misconfigurations", "check cloud security posture", "run a CIS benchmark on GCP", "find insecure cloud resources", "cloud config audit with credentials", or any mention of cloudsploit directly — even if the user doesn't name cloudsploit explicitly but the task is an authenticated read-only security audit of a deployed cloud environment.
---

# CloudSploit

## What It Is

CloudSploit (by Aqua Security) is an open-source cloud configuration security scanner. Given read-only credentials for an AWS, Azure, GCP, or Oracle Cloud account, it runs 500+ plugin checks across all major services and reports misconfigurations — public storage, permissive security groups, weak IAM, missing encryption, disabled logging — with severity and remediation, mapped to compliance frameworks.

**Check installed:** `cloudsploit --version` (global npm install) or run from the repo: `node index.js -h`
**No root required.** It is a **cross-platform Node.js CLI** (Node.js required). It is **PASSIVE** in that it only makes **read-only API calls** to the cloud provider — it does not change resources — but it **requires valid cloud credentials** and those API calls are authenticated and logged in the account.

---

## How It Works

1. **Authentication** — loads provider credentials from a config file (`--config`) or environment; Azure needs an App Registration (ApplicationID, KeyValue, DirectoryID, SubscriptionID), AWS an access key/role, GCP a service-account key.
2. **Collection** — performs read-only `Describe`/`List`/`Get` API calls across the account to snapshot resource configuration.
3. **Plugin evaluation** — each check plugin (organized by service category) evaluates the collected data against a security best practice / CIS control.
4. **Result classification** — every check returns PASS, FAIL, WARN, or UNKNOWN per resource, with a severity and a remediation message.
5. **Compliance mapping** — results can be tagged to frameworks (CIS, HIPAA, PCI) where supported.
6. **Reporting** — output to console, or machine formats (JSON, CSV, JUnit XML) for pipelines/reports.

**Default behavior** (`./index.js --cloud <provider> --config <file>`): collects across all supported services for that provider and prints every check result (PASS/FAIL/WARN/UNKNOWN). FAIL entries are the findings. There is **no `scan` subcommand** and **no `--azure`/`--aws`/`--gcp` shortcut flag** — the provider is passed as `--cloud <provider>`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `./index.js --cloud azure --config <file>` (or `node index.js --cloud azure --config <file>`) from the cloned repo. Select provider with `--cloud aws|azure|gcp|oracle`. There is no `scan` subcommand.
- **Privileges:** OS-level none. Cloud-level: requires **read-only** credentials (e.g. Azure Reader + a Security Reader role; AWS `SecurityAudit`/`ReadOnlyAccess`). No write permissions needed.
- **Timeouts:** a full account scan is API-bound — small accounts ~1–3 min; large multi-region/multi-service accounts 5–20+ min and may hit provider rate limits. Narrow with `--plugin` to a category, or bound with an external timeout for large estates.
- **Exit codes:** treat the **report**, not the exit code, as the source of truth — capture machine output. A clean run with FAIL entries is the expected "findings" outcome. Hard errors (bad credentials, missing config, API auth failure) print to stderr; UNKNOWN results usually mean the credentials lacked permission for that check, not a tool bug.
- **Nothing-found vs failure:** all-PASS = well-configured (or the scope/permissions were too narrow to see issues). Many UNKNOWNs = under-privileged credentials — broaden the read-only role and rerun. Auth errors at startup = bad/expired credentials, a real failure.
- **Output for parsing:** `--json <file>` (structured, preferred), `--csv <file>` (reporting), `--junit <file>` (CI). Each result carries category, check title, resource, region, status, and message — FAIL rows are your findings.
- **Cleanup:** writes only the output files you request; no target-side changes. The read-only API calls are logged in CloudTrail / Azure Activity / GCP Audit Logs and cannot be unmade.
- **Chain output to:** **checkov** (compare deployed findings here vs. the IaC templates that produced them), **ScoutSuite / Prowler** (cross-validation / different coverage), **cloudpeas** (post-compromise angle once you hold creds), and feed FAIL findings + resource IDs straight into the engagement report.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Scan an Azure subscription | `./index.js --cloud azure --config config.js` |
| Scan AWS | `./index.js --cloud aws --config aws_config.js` |
| Scan GCP | `./index.js --cloud gcp --config gcp_config.js` |
| Run from the cloned repo | `node index.js --cloud azure --config config.js` |
| JSON for the report pipeline | add `--json results.json` |
| CSV for stakeholders | add `--csv results.csv` |
| CI/CD gate | add `--junit results.xml` |
| Limit to one service category | add `--plugin <category>` (e.g. `storageAccounts`) |
| Reduce noise / fail only | add `--console none` and parse the file output |
| Compliance-mapped run | add `--compliance <framework>` (where supported) |

---

## Credential Config

CloudSploit reads credentials from a JS/JSON config passed with `--config` (or environment variables).

**Azure** — needs an Azure AD App Registration with a read role:
```js
// config.js (Azure)
module.exports = {
  ApplicationID:  '<app_id>',      // client/application ID
  KeyValue:       '<client_secret>',
  DirectoryID:    '<tenant_id>',
  SubscriptionID: '<subscription_id>'
};
```

| Provider | Required credential fields |
|----------|---------------------------|
| Azure | `ApplicationID`, `KeyValue`, `DirectoryID`, `SubscriptionID` |
| AWS | `accessKeyId`, `secretAccessKey` (or an assumable role / instance profile) |
| GCP | `project`, service-account key JSON (`keyfile`) |
| Oracle | tenancy/user OCIDs, key fingerprint, private key |

> Use a dedicated **read-only** principal (Azure Reader + Security Reader; AWS `SecurityAudit`). UNKNOWN results indicate that principal lacked permission for a check.

---

## Key Options Reference

> Confirm exact flags on the installed build with `./index.js -h` (or `node index.js -h`).

| Flag | Description |
|------|-------------|
| `--config <file>` | Credential configuration file |
| `--cloud <aws\|azure\|gcp\|oracle>` | Select the cloud provider to scan |
| `--json <file>` | Write results as JSON |
| `--csv <file>` | Write results as CSV |
| `--junit <file>` | Write results as JUnit XML (CI/CD) |
| `--collection <file>` | Save/load the raw collected data (rescan offline) |
| `--plugin <name>` | Run only a specific plugin/category |
| `--compliance <framework>` | Map/filter results to a compliance standard (e.g. `cis`, `hipaa`, `pci`) |
| `--console <level>` | Console verbosity (`none` to suppress and rely on file output) |
| `--ignore-ok` | Show only non-passing results |
| `--govcloud` / `--china` | AWS partition selection |

---

## Azure Plugin Categories (examples)

| Category | Covers |
|----------|--------|
| `activedirectory` | Azure AD / Entra ID hardening |
| `storageaccounts` | Public access, HTTPS-only, encryption, logging |
| `keyvaults` | Key Vault access policies, logging, purge protection |
| `networksecuritygroups` | Open/permissive NSG rules |
| `virtualmachines` | Disk encryption, public IPs, extensions |
| `sqldatabases` | TDE, auditing, firewall rules |
| `monitor` | Diagnostic/activity logging coverage |
| `securitycenter` | Defender for Cloud configuration |
| `mysqlserver` | MySQL SSL/enforcement settings |
| `blobcontainers` | Public blob container exposure |

(AWS/GCP have their own equivalent category sets — list them per provider in the repo's `plugins/` tree.)

---

## Common Commands

```bash
# Full Azure subscription scan to console
./index.js --cloud azure --config config.js

# Same, invoked via node explicitly
node index.js --cloud azure --config config.js

# Emit JSON for the report pipeline
./index.js --cloud azure --config config.js --json results.json

# CSV for stakeholders
./index.js --cloud azure --config config.js --csv results.csv

# CI/CD gate (JUnit)
./index.js --cloud azure --config config.js --junit results.xml

# Limit to one noisy service category
./index.js --cloud azure --config config.js --plugin storageAccounts

# Collect once, rescan offline (avoid re-hitting the API)
./index.js --cloud azure --config config.js --collection collected.json
./index.js --cloud azure --config config.js --collection collected.json --json out.json

# AWS / GCP equivalents
./index.js --cloud aws --config aws_config.js --json aws.json
./index.js --cloud gcp --config gcp_config.js --json gcp.json

# Triage: pull only failures from JSON
jq '.[] | select(.status=="FAIL") | {plugin, region, resource, message}' results.json
```

---

## Output Parsing

```python
import json
with open("results.json") as f:
    results = json.load(f)              # list of result objects
fails = [r for r in results if r.get("status") == "FAIL"]
for r in fails:
    print(r.get("category"), r.get("title"), r.get("region"),
          r.get("resource"), r.get("message"))
```
Status values: `PASS` (compliant), `FAIL` (finding), `WARN` (review), `UNKNOWN` (couldn't evaluate — usually missing read permission). FAIL rows are the findings; include resource ID, region, and remediation in the report.

---

## Caveats

- **Authorization required.** Only scan cloud accounts you own or are explicitly authorized to audit. Even read-only API calls are authenticated activity in the client's tenant and are logged (CloudTrail / Azure Activity / GCP Audit Logs).
- **Needs valid read-only credentials.** Without a properly scoped principal you get auth errors or large numbers of UNKNOWN results; provision Reader/Security-Reader (Azure) or `SecurityAudit` (AWS) before scanning.
- **Deployed vs. declared.** CloudSploit audits the *live account*; pair with **checkov** (which audits the IaC templates) to see configured-vs-deployed drift.
- **Rate limits / scale.** Large estates produce many API calls and can be throttled; narrow with `--plugin`, use `--collection` to scan offline, and budget time for big subscriptions.
- **UNKNOWN ≠ secure.** Treat UNKNOWN as "not evaluated," not "passed" — usually a permission gap to fix and rerun.
- **Credentials are sensitive.** The config file holds secrets — protect it, never commit it, and remove it after the engagement.
- **Plugin/flag drift.** Coverage and flags evolve between releases; confirm provider categories and options with `--help` and the repo's `plugins/` directory.

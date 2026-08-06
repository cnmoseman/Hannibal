---
name: komiser
description: Use this skill whenever a task involves cloud asset inventory, cloud resource discovery, mapping a cloud attack surface, cloud cost/spend analysis, finding cloud security misconfigurations (public buckets, open security groups/NSGs, unencrypted volumes, untagged resources), or visibility across AWS / Azure / GCP / DigitalOcean / OCI, or any use of komiser. Trigger on phrases like "inventory the cloud account", "what resources are in this AWS/Azure/GCP", "map the cloud attack surface", "find public buckets", "cloud misconfigurations", "list all cloud assets", "cloud cost breakdown", or any mention of komiser directly — even if the user doesn't name komiser explicitly but the task is cloud asset enumeration or cloud security visibility.
---

# Komiser

## What It Is

Komiser is a cloud-environment visibility tool that connects to your cloud providers with **read-only** credentials and builds a single web dashboard mapping every resource, its cost, and its security/governance posture across AWS, Azure, GCP, DigitalOcean, OCI, and others. For red-team work it is an asset-inventory and attack-surface mapper — one pane of glass showing everything that exists in an account.

**Check installed:** `komiser version` (or `which komiser`)
**No root required.** Komiser runs as a normal user. It does need **read-only cloud credentials** (e.g. an Azure `Reader` role, an AWS read-only IAM policy). It is **passive** — it only makes read API calls to the provider and changes nothing.

---

## How It Works

1. **Credential load** — Komiser reads provider credentials from a config file (`--config`) or environment variables (AWS profile, Azure service principal, GCP service-account JSON, etc.).
2. **Resource enumeration** — it calls each provider's read APIs to inventory compute, storage, networking, IAM, databases, and more across all enabled regions.
3. **Cost association** — where billing APIs are available it attaches cost data to each resource.
4. **Analysis** — it flags security and governance issues: public storage, wide-open security groups/NSGs, unencrypted volumes, untagged/orphaned resources.
5. **Dashboard + API** — results are served on a local web UI (default `http://localhost:3000`) and stored in a local database so the inventory persists between runs.

**Default behavior** (`komiser start`): launches the web server on port 3000 and begins inventorying whatever providers your config/env credentials grant access to. It runs as a long-lived server, not a one-shot command.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `komiser start --config <config.toml>`, or with credentials in the environment, `komiser start`. There is no `komiser configure` subcommand — hand-author `config.toml` before starting.
- **Privileges:** no OS root. Requires read-only cloud creds with enough scope to list resources (Azure `Reader`, AWS read-only). Insufficient permissions silently shrink the inventory rather than erroring loudly.
- **Long-running server:** `komiser start` does not exit — it stays up serving the dashboard. Treat it as a daemon: start it, wait for the initial inventory sweep to populate, query the data, then terminate.
- **Timeouts:** the initial inventory of a large multi-region account can take from tens of seconds to several minutes. Give it a generous window before reading results; do not expect a completion exit.
- **Exit codes:** non-zero on startup failure (bad/missing credentials, malformed config, port 3000 already bound). A clean shutdown (SIGTERM) is `0`.
- **Nothing-found vs failure:** an empty or thin inventory usually means the credentials lack read scope or point at the wrong subscription/account — not that the cloud is empty. Verify the provider/subscription in the config and that auth succeeded in the startup logs.
- **Data source:** Komiser persists to a local DB and exposes its data through the web UI and an HTTP API on port 3000 — query that rather than scraping the page.
- **Cleanup:** no cloud-side state is created (read-only). Locally it leaves a database file and a listening server — stop the process and remove the DB if a clean slate is wanted. **Never expose port 3000** to untrusted networks during an engagement.
- **Chain output to:** ScoutSuite / Prowler (deeper cloud-config auditing of the same account), nmap/masscan (scan the public IPs of discovered VMs/load balancers), and manual cloud CLI (`az`/`aws`/`gcloud`) to pivot on flagged misconfigurations.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Prepare a config file | Hand-author a `config.toml` with each provider block (no scaffold subcommand exists) |
| Start with a config file | `komiser start --config config.toml` |
| Start using env-var credentials (Azure) | `AZURE_SUBSCRIPTION_ID=… AZURE_CLIENT_ID=… AZURE_CLIENT_SECRET=… AZURE_TENANT_ID=… komiser start` |
| Start using AWS profile/env | export AWS creds/profile, then `komiser start` |
| Change the listen port | confirm flag with `komiser start --help` |
| Check version | `komiser version` |

---

## Subcommands

| Subcommand | Purpose |
|------------|---------|
| `start` | Launch the inventory engine + web dashboard (the main command). |
| `version` | Print the installed Komiser version. |

> Flag set varies by Komiser release. Confirm exact flags with `komiser --help` and `komiser start --help`.

---

## Credential / Provider Setup

Komiser authenticates the same way each provider's SDK does. Common paths:

| Provider | How credentials are supplied |
|----------|------------------------------|
| AWS | Shared credentials/profile (`~/.aws/credentials`), or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` env vars; read-only IAM policy |
| Azure | Service principal via `AZURE_SUBSCRIPTION_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_TENANT_ID`; `Reader` role |
| GCP | Service-account JSON key referenced in the config |
| DigitalOcean / OCI / others | API token / config block in the config file |

Providers and their credentials are listed in a hand-authored `config.toml` (fed via `komiser start --config config.toml`), or supplied through environment variables as above.

---

## Dashboard Views (what to look at)

| View | Surfaces |
|------|----------|
| **Resources** | Full inventory by type, region, and provider — the attack surface |
| **Costs** | Spend broken down by service/account |
| **Security** | Public S3/blob buckets, open security groups / NSGs, unencrypted volumes |
| **Governance** | Untagged resources, orphaned/unused assets, tagging compliance |

For an engagement, the **Resources** and **Security** views are the highest value: they enumerate every reachable asset and immediately highlight publicly exposed or misconfigured ones to pivot on.

---

## Common Commands

```bash
# 1. Hand-author config.toml with your provider blocks (no scaffold subcommand)
#    See https://docs.komiser.io/configuration for the schema per cloud.

# 2. Start the dashboard from that config
komiser start --config config.toml
# -> web UI on http://localhost:3000 ; let the initial sweep finish, then review

# Azure via environment variables (service principal, Reader role)
AZURE_SUBSCRIPTION_ID=xxxx \
AZURE_CLIENT_ID=yyyy \
AZURE_CLIENT_SECRET=zzzz \
AZURE_TENANT_ID=aaaa \
komiser start

# AWS via an exported read-only profile
export AWS_PROFILE=recon-readonly
komiser start

# Check the version
komiser version
```

---

## Caveats

- **Authorization is mandatory.** Only inventory cloud accounts you own or are explicitly authorized to assess. Even read-only enumeration must be in scope.
- **Read-only ≠ invisible.** Komiser's API calls appear in CloudTrail / Azure Activity Log / GCP audit logs and can trip detection. It is passive to the resources but not silent.
- **Coverage tracks credential scope.** Missing permissions or the wrong subscription/account yield a misleadingly empty inventory — verify auth in the startup logs.
- **It's a long-running server, not a one-shot scan.** Start it, wait for the sweep, query the API/UI, then stop it. Don't wait for an exit code that won't come.
- **Never expose the dashboard.** Port 3000 should stay bound to localhost / a trusted host during an engagement; it can reveal the whole cloud footprint.
- **Costs/coverage depend on billing API access** — cost figures are approximate and may be incomplete without billing-read permissions.
- **Not a config auditor.** Komiser flags obvious misconfigurations but is shallower than ScoutSuite/Prowler — chain to those for a thorough cloud-security audit.

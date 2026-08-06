---
name: scoutsuite
description: Use this skill whenever a task involves multi-cloud security auditing, cloud posture review, generating a visual HTML security report for AWS/Azure/GCP/Alibaba/Oracle Cloud, finding cloud misconfigurations across services, reviewing IAM/storage/network/key-vault exposure, or a client-deliverable cloud security assessment. Trigger on phrases like "audit our cloud", "scout the AWS account", "generate a cloud security report", "check Azure misconfigurations", "review the GCP project's security", "is our storage/bucket public", "visual report of cloud posture", "assess multi-cloud security", or any mention of scoutsuite or scout — even if the user doesn't name it, when the task is read-only multi-cloud security auditing with an HTML report.
---

# ScoutSuite

## What It Is

ScoutSuite (NCC Group) is an open-source, multi-cloud security auditing tool that reads a cloud account's configuration through its APIs and produces an interactive, offline **HTML report** ranking findings (danger/warning/good) across every service. It supports AWS, Azure, GCP, Alibaba Cloud, and Oracle Cloud and is invoked as `scout <provider>`.

**Check installed:** `scout --version` (install: `pip3 install scoutsuite`)
**No OS root needed — needs cloud credentials.** ScoutSuite authenticates with the target cloud (an `az login` session, AWS profile/keys, GCP credentials, etc.) and makes only **read-only** API calls. It never modifies resources, but it requires an identity with read/security-audit permissions and its reads are logged in the tenant's audit trail.

---

## How It Works

1. **Provider + auth** — pick a provider subcommand (`scout aws|azure|gcp|aliyun|oci`) and an auth mode (CLI session, service principal, profile, key file).
2. **Fetch** — ScoutSuite enumerates the account's configuration across services via read-only API calls and builds an in-memory model.
3. **Rule evaluation** — a ruleset (default or custom) flags each resource as **danger**, **warning**, or **good** and attaches remediation guidance.
4. **Report generation** — results are written as an interactive HTML dashboard plus a machine-readable results file, all stored locally (offline, no live cloud needed to view).
5. **Review** — open the HTML dashboard for a per-service drill-down of findings and affected resources.

**Default behavior** (`scout <provider> <auth>`): audits **all** supported services in the account, writes the report to `./scoutsuite-report/`, and opens it in a browser. Narrow with `--services` / `--skip-services`; suppress the browser with `--no-browser`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `scout <provider> <auth-flags> [options]`. For automation always add `--no-browser` (and usually `--force` to overwrite a prior report).
- **Privileges:** no OS root. Requires valid cloud credentials with read/audit access (e.g. AWS `SecurityAudit`+`ViewOnlyAccess`, Azure `Reader`+`Security Reader`). Authenticate first (`az login`, AWS profile/SSO, `gcloud auth`).
- **Timeouts:** a targeted `--services` subset ~1–5 min; a full single-account/subscription audit ~10–30 min; large multi-subscription tenants 15–60 min. Bound with `--services` to stay fast; throttle API pressure with `--max-rate`.
- **Exit codes:** `0` on a successful audit (regardless of how many findings); non-zero on auth/execution error. Findings present is **not** a failure — parse the results file.
- **Nothing found vs failure:** a clean run with all "good" is a real result. Auth/permission errors abort fetching for a service and print to stderr — confirm the report was written and that services weren't silently skipped for `AccessDenied`.
- **Cleanup:** ScoutSuite only writes local files under `scoutsuite-report/` (or `--report-dir`); no cloud-side state. Remove that directory when done. Cloud CLI token caches persist on the host — clear separately if required.
- **Chain output to:** Prowler (compliance-framework mapping of the same account — the standard pairing: ScoutSuite for the visual report, Prowler for CIS/NIST/SOC2 evidence), roadrecon (Azure AD/Entra identity-plane deep-dive), checkov/tfsec (IaC static analysis), Pacu (AWS exploitation), the JSON results into your reporting pipeline.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Audit AWS (default credential chain) | `scout aws` |
| Audit AWS via a named profile | `scout aws --profile <name>` |
| Audit Azure via az session | `scout azure --cli` |
| Audit Azure via service principal | `scout azure --service-principal --tenant <id> --client-id <id> --client-secret <secret>` |
| Audit GCP project | `scout gcp --user-account --project-id <id>` |
| Audit a subset of services (faster) | add `--services storageaccounts keyvaults aad` |
| Skip noisy/slow services | add `--skip-services <names>` |
| Headless (no browser) | add `--no-browser` |
| Overwrite an existing report | add `--force` |
| Custom output location | `--report-dir <dir>` `--report-name <name>` |
| Pure-JSON results (not .js) | add `--result-format json` |
| Throttle API call rate | `--max-rate <n>` |

---

## Providers & Authentication

Each cloud is its own subcommand with provider-specific auth modes.

| Provider | Subcommand | Common auth modes |
|----------|-----------|-------------------|
| AWS | `scout aws` | Default boto chain; `--profile <name>`, explicit `--access-key-id`/`--secret-access-key`/`--session-token`, `--regions`, `--all-regions` |
| Azure | `scout azure` | `--cli` (az login), `--service-principal`, `--user-account`, `--user-account-browser`, `--file-auth <file>`, `--msi` (managed identity) |
| GCP | `scout gcp` | `--user-account`, `--service-account <key.json>`, scope with `--project-id` / `--folder-id` / `--organization-id` / `--all-projects` |
| Alibaba | `scout aliyun` | `--access-key-id` / `--access-key-secret` |
| Oracle | `scout oci` | config-file based |

**Azure service-principal flags:** `--tenant <id>`, `--client-id <appid>`, `--client-secret <secret>`. Subscription scoping (single vs all subscriptions) and the exact subscription flag vary by version — confirm with `scout azure --help`.

---

## Common Options (global)

| Flag | Description |
|------|-------------|
| `--services <names>` | Audit only these services (space-separated) — faster |
| `--skip-services <names>` | Audit everything except these services |
| `--report-dir <dir>` | Output directory (default `./scoutsuite-report/`) |
| `--report-name <name>` | Base name for the report |
| `--no-browser` | Do not auto-open the report (use for automation) |
| `--force` | Overwrite an existing report without prompting |
| `--result-format <json|sqlite>` | Write results as JSON or SQLite instead of the default JS wrapper |
| `--max-rate <n>` | Cap API requests per second (avoid throttling) |
| `--max-workers <n>` | Concurrency for fetching |
| `--ruleset <file>` | Use a custom ruleset |
| `--exceptions <file>` | Apply an exceptions/suppressions file |
| `--debug` | Verbose debug logging |

> Confirm any uncertain flag with `scout <provider> --help` — auth and scoping options differ between providers and versions.

---

## Key Azure Services

Use these names with `--services` / `--skip-services`:

`aad` (Entra ID), `storageaccounts`, `keyvaults`, `virtualmachines`, `sqldatabases`, `appservices`, `networksecuritygroups`, `loadbalancers`, `securitycenter`, `rbac`

(AWS examples: `iam`, `s3`, `ec2`, `vpc`, `cloudtrail`, `rds`, `kms`, `lambda`. GCP: `iam`, `cloudstorage`, `computeengine`, `kms`, `cloudsql`. Browse with `scout <provider> --help`.)

---

## Output

| Artifact | Path |
|----------|------|
| Interactive HTML dashboard | `scoutsuite-report/scoutsuite_report.html` |
| Results data (default) | `scoutsuite-report/scoutsuite-results/scoutsuite_results_<provider>-<id>.js` (JavaScript-wrapped JSON) |
| Results as pure JSON | use `--result-format json` to emit parseable `.json` |
| Exceptions data | `scoutsuite-report/scoutsuite-results/scoutsuite_exceptions_*.js` |

The dashboard shows per-service **DANGER / WARNING / GOOD** counts with drill-down into each finding and its affected resources.

**Parse the results (Python):** the default `.js` file is JSON prefixed by a variable assignment (`scoutsuite_results =`). Either run with `--result-format json` for clean JSON, or strip the prefix:
```python
import json
raw = open('scoutsuite-report/scoutsuite-results/scoutsuite_results_azure-tenant.js').read()
data = json.loads(raw[raw.index('{'):])   # drop the leading "var ... =" assignment
for svc, svc_data in data.get('services', {}).items():
    print(svc, svc_data.get('dashboard', {}))
```

---

## Common Commands

```bash
# Full AWS audit (default credential chain), headless, overwrite prior report
scout aws --no-browser --force

# AWS audit via a named profile, all regions
scout aws --profile audit --all-regions --no-browser

# Full Azure audit using an existing az login session
scout azure --cli

# Azure via service principal (CI / non-interactive)
scout azure --service-principal --tenant abc.onmicrosoft.com \
  --client-id yyy --client-secret zzz --no-browser --force

# Azure targeted scan — fastest: identity + storage + key vault
scout azure --cli --services aad storageaccounts keyvaults --no-browser

# Azure: everything except a slow/noisy service
scout azure --cli --skip-services virtualmachines --no-browser

# GCP project audit with a service-account key file
scout gcp --service-account ./sa.json --project-id my-project --no-browser

# Write a client-named report to a custom folder, pure JSON results
scout azure --cli --report-dir ./reports/acme_azure \
  --report-name acme --result-format json --no-browser

# Entra ID (Azure AD) only
scout azure --cli --services aad --no-browser
```

---

## Caveats

- **Authorization is mandatory.** Only audit cloud accounts you own or are explicitly authorized (in writing) to assess. Read-only API calls are still logged in CloudTrail / Azure Activity Log / GCP Audit Logs and attributable to your identity.
- **Read-only, but permission-bound.** ScoutSuite changes nothing, but findings are limited by the auditing identity's permissions — under-permissioned credentials silently skip services as `AccessDenied`. Verify coverage in the report.
- **Findings ≠ failure.** Exit code reflects whether the audit ran, not how many issues it found. Parse the results file for the actual posture.
- **Default results file is `.js`, not `.json`.** It's JSON wrapped in a JS assignment; use `--result-format json` (or strip the prefix) for clean machine parsing.
- **Big tenants are slow.** Full multi-service audits on large accounts take 15–60 min and generate heavy API traffic (watch for throttling) — narrow with `--services` and pace with `--max-rate`.
- **Snapshot in time.** The report reflects configuration at scan time; re-run for current state. Pair with Prowler when you need compliance-framework (CIS/NIST/SOC2) mapping rather than just a visual posture report.
- **Flag drift across versions/providers.** Auth and scoping flags differ between providers and ScoutSuite releases — confirm with `scout <provider> --help`.

---
name: prowler
description: Use this skill whenever a task involves cloud security assessment, cloud posture review, compliance auditing (CIS, NIST, SOC2, ISO27001, PCI, HIPAA, GDPR), or hardening review of AWS, Azure, GCP, or Kubernetes. Trigger on phrases like "audit our AWS account", "check cloud security posture", "run a CIS benchmark", "find misconfigurations in Azure", "compliance scan of the cloud", "is our S3/storage exposed", "review IAM for least privilege", "MITRE ATT&CK for cloud", "assess GCP security", or any mention of prowler directly — even if the user doesn't name prowler, when the task is read-only cloud security/compliance auditing against a provider's APIs.
---

# Prowler

## What It Is

Prowler is an open-source cloud security assessment CLI that runs hundreds of read-only checks against AWS, Azure, GCP, and Kubernetes, mapping each finding to CIS Benchmarks, NIST, SOC2, ISO27001, PCI, HIPAA, GDPR, and MITRE ATT&CK for Cloud. It is the standard tool for compliance-grade cloud posture reports.

**Check installed:** `prowler --version`
**No OS root needed — needs cloud credentials.** Prowler authenticates with the target cloud (an `az login` session, AWS profile/keys, GCP ADC, or a kubeconfig) and only makes read-only API calls. It never modifies resources, but it must have a valid, in-scope identity with read/security-audit permissions.

---

## How It Works

1. **Provider + auth** — you pick a provider (`prowler aws|azure|gcp|kubernetes`) and an auth method (CLI session, env-var service principal, AWS profile, etc.).
2. **Check selection** — Prowler loads its check library for that provider (400+ checks); you can narrow by service, category, severity, compliance framework, or specific check IDs.
3. **Read-only enumeration** — it calls the cloud's management/security APIs to read configuration (IAM, storage, logging, network, key vaults, etc.). No writes.
4. **Evaluation** — each check returns `PASS`, `FAIL`, `MANUAL`, or `MUTED` with the affected resource, region/subscription, severity, and remediation guidance.
5. **Output** — results are written to the chosen format(s) under an output directory; compliance summaries are produced per framework.

**Default behavior** (`prowler <provider>` with valid auth, no other flags): runs the entire check suite for that provider across all reachable accounts/subscriptions/projects, prints colorized PASS/FAIL to the terminal, and writes CSV, JSON-OCSF, and HTML reports to `./output/`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `prowler <provider> <auth-flag> [options]` (e.g. `prowler aws`, `prowler azure --az-cli-auth`).
- **Privileges:** no OS root. Requires valid cloud credentials with read/security-audit access (e.g. AWS `SecurityAudit` + `ViewOnlyAccess`, Azure `Reader` + `Security Reader`). Authenticate first (`az login`, `aws configure`/SSO, `gcloud auth`).
- **Timeouts:** a single service or `--check`/`--compliance` subset ~1–5 min; a full single-account scan ~10–30 min; large multi-subscription/multi-account orgs 30+ min. Bound scope with `--service` / `--check-id` / `--compliance` to stay fast.
- **Exit codes:** `0` = ran successfully and no failed findings; `3` = ran successfully but findings were present (FAILs); other non-zero = execution/auth error. Do not treat a non-zero "findings present" code as a tool failure — parse the report.
- **Nothing found vs failure:** a clean run with all PASS is a real result (exit `0`). Auth/permission errors print to stderr and abort checks for that service — verify the output report exists and that services were actually scanned, not skipped for `AccessDenied`.
- **Cleanup:** Prowler only writes local report files under the output dir; it leaves no cloud-side state. Remove the `./output/` directory (or `--output-directory`) when done. Credentials/tokens remain in the host's cloud CLI cache — clear those separately if required.
- **Chain output to:** ScoutSuite (visual HTML cross-check), checkov/tfsec (IaC static analysis of the same misconfig), roadrecon (Azure AD/Entra graph deep-dive), Pacu (AWS exploitation), the JSON findings into your reporting pipeline.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Full AWS audit (default profile) | `prowler aws` |
| Full Azure audit via az session | `prowler azure --az-cli-auth` |
| Azure via service principal env vars | `prowler azure --sp-env-auth` |
| Full GCP audit | `prowler gcp` |
| Kubernetes cluster audit | `prowler kubernetes` |
| Run one compliance framework | `prowler <provider> <auth> --compliance cis_2.0_aws` |
| List available frameworks | `prowler <provider> --list-compliance` |
| Limit to specific services | `--service s3 iam` / `--service storage keyvault` |
| Run specific checks only | `--check-id <id> [<id>...]` |
| List all checks | `prowler <provider> --list-checks` |
| Filter by severity | `--severity critical high` |
| Filter by category | `--category encryption logging` |
| HTML / JSON report | `-M html` / `-M json-ocsf` |
| Custom output location | `--output-directory <dir>` |
| Specific AWS region(s) | `--region us-east-1 eu-west-1` |
| Quiet — only show fails | `--status FAIL` |

---

## Providers & Authentication

Each provider is its own subcommand with provider-specific auth flags.

| Provider | Subcommand | Common auth |
|----------|-----------|-------------|
| AWS | `prowler aws` | Default credential chain (profile/env/role); `-p <profile>`, `--role <arn>` |
| Azure | `prowler azure` | `--az-cli-auth` (existing `az login`), `--sp-env-auth` (env vars), `--browser-auth`, `--managed-identity-auth` |
| GCP | `prowler gcp` | Application Default Credentials; `--credentials-file <path>` |
| Kubernetes | `prowler kubernetes` | `--kubeconfig-file <path>`; in-cluster context by default |

**Azure service-principal env vars** (used by `--sp-env-auth`): `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_TENANT_ID`, and the target subscription. Confirm the exact set with `prowler azure --help` on the installed version.

---

## Scoping Flags

Narrow the run to stay fast and relevant.

| Flag | Description |
|------|-------------|
| `--service <names>` | Only checks for these services (space-separated) |
| `--check-id <ids>` | Run only these specific check IDs |
| `--checks-file <file>` | Run check IDs listed in a JSON file |
| `--excluded-check <ids>` | Skip these checks |
| `--excluded-service <names>` | Skip these services |
| `--category <names>` | Only checks in these categories (e.g. `encryption`, `logging`, `internet-exposed`) |
| `--severity <levels>` | Only findings of these severities (`critical high medium low informational`) |
| `--compliance <framework>` | Evaluate against a named framework (see below) |
| `--region <regions>` | AWS: limit to specific regions |
| `--status <states>` | Only show given statuses (`PASS FAIL MANUAL`) |

---

## Compliance Frameworks

Prowler ships dozens of framework mappings; names differ per provider and version. **Always list first** with `prowler <provider> --list-compliance`, then pass the exact id to `--compliance`.

| Framework family | Example ids (confirm with `--list-compliance`) |
|------------------|------------------------------------------------|
| CIS Benchmarks | `cis_2.0_aws`, `cis_3.0_aws`, `cis_2.0_azure`, `cis_2.0_gcp` |
| NIST | `nist_800_53_revision_5_aws`, `nist_csf_1.1_aws` |
| SOC 2 | `soc2_aws` |
| ISO 27001 | `iso27001_2013_aws` |
| PCI DSS | `pci_3.2.1_aws` |
| HIPAA | `hipaa_aws` |
| MITRE ATT&CK | `mitre_attack_aws` |

```bash
prowler aws --list-compliance                 # exact ids for this provider/version
prowler aws --compliance cis_3.0_aws          # run just that benchmark
```

---

## Output Formats

| Flag / value | Format | Use |
|--------------|--------|-----|
| `-M csv` | CSV | Spreadsheet / quick triage (default includes it) |
| `-M json-ocsf` | JSON (OCSF schema) | **Agent parsing — preferred**, normalized findings |
| `-M json-asff` | JSON (AWS Security Finding Format) | Push to AWS Security Hub |
| `-M html` | HTML | Client-deliverable executive report |
| `--output-directory <dir>` | — | Where reports are written (default `./output/`) |
| `--output-filename <name>` | — | Base filename for the reports |

> Flag names for output have shifted across major versions (Prowler v3 vs v4). If `-M`/`--output-modes` is rejected, confirm with `prowler <provider> --help`.

**Parse JSON-OCSF findings (Python):**
```python
import json
with open('output/prowler-output.ocsf.json') as f:
    findings = json.load(f)
for r in findings:
    if r.get('status_code') == 'FAIL':
        print(r.get('severity'), r.get('finding_info', {}).get('title'),
              r.get('resources', [{}])[0].get('uid'))
```

---

## Common Commands

```bash
# Full AWS audit with the default credential chain
prowler aws

# AWS audit using a named profile, only critical/high, HTML report
prowler aws -p audit-profile --severity critical high -M html

# AWS CIS 3.0 benchmark, S3 + IAM only
prowler aws --compliance cis_3.0_aws --service s3 iam

# Azure full audit using an existing az login session
prowler azure --az-cli-auth

# Azure via service principal (env vars set), CIS 2.0 Azure benchmark
prowler azure --sp-env-auth --compliance cis_2.0_azure

# Azure targeted scan — identity + storage + key vault, JSON for parsing
prowler azure --az-cli-auth --service entra storage keyvault -M json-ocsf

# GCP audit with an explicit service-account credentials file
prowler gcp --credentials-file ./sa.json

# Kubernetes cluster audit from a kubeconfig
prowler kubernetes --kubeconfig-file ~/.kube/config

# Discover what is available before scanning
prowler aws --list-checks
prowler aws --list-compliance
prowler aws --list-services

# Only failed findings, write to a client folder
prowler aws --status FAIL --output-directory ./reports/acme_aws
```

---

## Caveats

- **Authorization is mandatory.** Only assess cloud accounts you own or are explicitly authorized (in writing) to audit. Even read-only API calls are logged in the target's CloudTrail / Azure Activity Log / GCP Audit Logs and attributable to your identity.
- **Read-only, but credential-bound.** Prowler does not change resources, but the scope of its findings is limited by the permissions of the identity used — under-permissioned identities silently skip checks as `AccessDenied`. Verify coverage.
- **Findings ≠ tool failure.** A non-zero exit can simply mean FAILs were found (exit `3`). Parse the report rather than treating exit codes alone as success/failure.
- **Framework ids are version-specific.** Don't hardcode compliance ids; run `--list-compliance` first.
- **Scope big tenants.** Full multi-account/subscription scans are slow and API-heavy and may hit throttling — narrow with `--service`, `--check-id`, or `--compliance`.
- **Flag drift across majors.** v3 and v4 differ on some output/auth flag names; confirm with `prowler <provider> --help` on the installed build.

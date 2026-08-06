---
name: checkov
description: Use this skill whenever a task involves static analysis of Infrastructure-as-Code, scanning Terraform / CloudFormation / ARM / Bicep / Kubernetes / Helm / Dockerfile / Serverless templates for cloud misconfigurations, finding insecure IaC before deployment, checking IaC against CIS benchmarks, detecting hardcoded secrets in config, SCA/SBOM of IaC dependencies, or any use of checkov. Trigger on phrases like "scan this Terraform", "check the IaC for misconfigurations", "audit the CloudFormation template", "find security issues in the k8s manifests", "is this Bicep secure", "shift-left cloud security scan", "lint the infra code for CIS", or any mention of checkov directly — even if the user doesn't name checkov explicitly but the task is static security analysis of infrastructure templates.
---

# Checkov

## What It Is

Checkov (by Bridgecrew/Prisma Cloud) is a static analysis tool for Infrastructure-as-Code. It parses Terraform, CloudFormation, ARM, Bicep, Kubernetes, Helm, Serverless, and Dockerfiles and evaluates hundreds of built-in policies (mapped to CIS benchmarks and CVEs) to flag misconfigurations — public storage, missing encryption, open security groups, absent logging — before anything is deployed.

**Check installed:** `checkov --version` (or `which checkov`)
**No root required.** Checkov is a **cross-platform Python CLI** (Windows/Linux/macOS) that reads local files only. It is fully **PASSIVE** — it makes no API calls to any cloud account and touches no live infrastructure; it only analyses template files on disk.

---

## How It Works

1. **Discovery** — Checkov walks the target file or directory and identifies IaC files by framework (`.tf`, `.yaml`/`.json` CFN/k8s, `.bicep`, ARM JSON, `Dockerfile`, etc.).
2. **Parsing** — each file is parsed into a resource graph; Terraform variable/module resolution is performed so values are evaluated in context.
3. **Policy evaluation** — built-in checks (IDs like `CKV_AWS_*`, `CKV_AZURE_*`, `CKV_GCP_*`, `CKV2_*` graph checks) and any custom policies run against each resource.
4. **Secret scanning** — detector checks flag hardcoded credentials/keys embedded in the templates.
5. **Result classification** — every check yields PASSED, FAILED, or SKIPPED (via inline `# checkov:skip=` comments), each tied to a resource, file, and line range.
6. **Reporting** — results are printed (CLI colour) or exported in machine formats (JSON, JUnit XML, SARIF, etc.).

**Default behavior** (`checkov -d <dir>`): runs **all** frameworks it auto-detects in the directory and prints a per-resource passed/failed summary to the terminal, exiting non-zero if any check fails (unless soft-fail is set).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `checkov -d <directory>` or `checkov -f <file>`. Prefer `-d` on a repo root; use `--framework` to narrow scope and speed it up.
- **Privileges:** none. Local file read only; no cloud credentials needed and none used.
- **Timeouts:** small directory ~seconds; a large multi-module Terraform repo or full Helm/k8s tree can take 1–5+ minutes (the first run also fetches the policy DB). Bound very large repos with an external timeout.
- **Exit codes:** `0` = no failed checks (or soft-fail enabled); **non-zero = at least one check FAILED** — this is the normal "findings exist" signal, not a tool error. Use `--soft-fail` to force exit `0` when you only want the report. A parse/usage error also returns non-zero but prints an error to stderr.
- **Nothing-found vs failure:** exit `0` with all-passed = clean IaC. Exit non-zero with a FAILED list = findings (expected). Distinguish a real crash by checking stderr for a Python traceback / "no IaC files found" rather than a normal results table.
- **Output for parsing:** use `-o json` (structured; `results.failed_checks[]` with `check_id`, `resource`, `file_path`, `file_line_range`), or `-o sarif` for code-scanning ingestion, `-o junitxml` for CI. `--compact`/`--quiet` trims passed checks.
- **Cleanup:** none beyond any `--output-file-path` you write. Checkov caches the policy DB under the user config/home dir; harmless to leave.
- **Chain output to:** pair with **Prowler / ScoutSuite / cloudsploit** (deployed-vs-configured comparison — Checkov audits the *templates*, those audit the *live account*); feed FAILED findings into the report; cross-reference `CKV_*` IDs to CIS controls for the engagement writeup.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Scan a whole IaC directory | `checkov -d ./infra` |
| Scan one template file | `checkov -f main.tf` |
| Limit to one framework (faster) | `checkov -d ./infra --framework terraform` |
| Scan Azure ARM templates | `checkov -d ./arm --framework arm` |
| Scan Kubernetes manifests | `checkov -d ./k8s --framework kubernetes` |
| Machine-readable output | `checkov -d ./infra -o json` |
| Code-scanning / SARIF | `checkov -d ./infra -o sarif` |
| CI gate (JUnit) | `checkov -d ./infra -o junitxml` |
| Run only specific checks | `checkov -d ./infra --check CKV_AZURE_1,CKV_AZURE_3` |
| Suppress specific checks | `checkov -d ./infra --skip-check CKV_AWS_20` |
| Report but never fail the build | add `--soft-fail` |
| Hide passed checks (noise) | add `--compact` and/or `--quiet` |
| List all available checks | `checkov --list` |
| Scan a built Terraform plan | `checkov -f tfplan.json` |
| Scan a container image config | `checkov -f Dockerfile --framework dockerfile` |

---

## Supported Frameworks (`--framework`)

| Value | Targets |
|-------|---------|
| `terraform` | `.tf` HCL files / modules |
| `terraform_plan` | A `terraform plan -out` exported to JSON |
| `cloudformation` | AWS CloudFormation (YAML/JSON) |
| `arm` | Azure Resource Manager templates |
| `bicep` | Azure Bicep |
| `kubernetes` | Kubernetes manifests |
| `helm` | Helm charts |
| `kustomize` | Kustomize overlays |
| `serverless` | Serverless Framework |
| `dockerfile` | Dockerfiles |
| `secrets` | Hardcoded-secret detection across files |
| `sca_image` / `sca_package` | Software composition (image / package vulns) |
| `all` | Auto-detect everything (default if `--framework` omitted) |

---

## Key Options Reference

> Confirm exact flags on the installed build with `checkov --help`.

### Targets
| Flag | Description |
|------|-------------|
| `-d, --directory <dir>` | Scan a directory recursively |
| `-f, --file <file>` | Scan a single file (repeatable) |
| `--framework <name>` | Restrict to a framework (see table above) |
| `--skip-framework <name>` | Exclude a framework |

### Check selection
| Flag | Description |
|------|-------------|
| `-c, --check <ids>` | Run only these check IDs / wildcards (comma-separated) |
| `--skip-check <ids>` | Skip these check IDs / wildcards |
| `--external-checks-dir <dir>` | Load custom policies (Python/YAML) from a directory |
| `-l, --list` | List built-in checks and exit |

### Output & behavior
| Flag | Description |
|------|-------------|
| `-o, --output <fmt>` | `cli`, `json`, `junitxml`, `sarif`, `github_failed_only`, `csv`, `cyclonedx`, etc. |
| `--output-file-path <path>` | Write report to a file/dir instead of stdout |
| `--compact` | Omit passed-check detail |
| `--quiet` | Show only failed checks |
| `--soft-fail` | Always exit 0 (report without failing) |
| `--soft-fail-on <ids>` | Soft-fail only for specific checks |
| `--hard-fail-on <ids>` | Force failure on specific checks |
| `--config-file <file>` | Load options from a `.checkov.yaml` |
| `--compact --no-guide` | Trim remediation guide links |

---

## Common Commands

```bash
# Scan a Terraform directory (everything auto-detected)
checkov -d ./terraform

# Scan a single file
checkov -f main.tf

# Narrow to Terraform only and emit JSON for the report pipeline
checkov -d ./infra --framework terraform -o json --output-file-path checkov_out

# Azure ARM templates
checkov -d ./arm-templates --framework arm

# Kubernetes manifests
checkov -d ./k8s-manifests --framework kubernetes

# Run only specific Azure checks
checkov -d ./terraform --check CKV_AZURE_1,CKV_AZURE_3

# Skip a noisy/known-accepted check, hide passes, but still fail the build
checkov -d ./infra --skip-check CKV_AWS_20 --compact

# Report only, never fail (useful when just collecting findings)
checkov -d ./infra --soft-fail -o json

# SARIF for code-scanning ingestion
checkov -d ./infra -o sarif --output-file-path .

# List every Azure check available
checkov --list --framework terraform_plan | grep AZURE

# Scan a built Terraform plan (resolved values, fewer false positives)
terraform plan -out=tfplan.bin && terraform show -json tfplan.bin > tfplan.json
checkov -f tfplan.json

# Dockerfile hardening
checkov -f Dockerfile --framework dockerfile
```

### Common Azure check IDs
| Check ID | What it flags |
|----------|---------------|
| `CKV_AZURE_1` | Storage account does not enforce HTTPS-only traffic |
| `CKV_AZURE_3` | Storage account allows public/anonymous access |
| `CKV_AZURE_8` | AKS cluster missing RBAC |
| `CKV_AZURE_13` | VM has a public IP |
| `CKV_AZURE_35` | Key Vault logging/diagnostics not enabled |

---

## Output Parsing

```python
import json, subprocess
out = subprocess.run(["checkov", "-d", "./infra", "-o", "json", "--quiet"],
                     capture_output=True, text=True).stdout
data = json.loads(out)
# checkov -o json may emit a list (one per framework) or a single object
reports = data if isinstance(data, list) else [data]
for rep in reports:
    for f in rep.get("results", {}).get("failed_checks", []):
        print(f["check_id"], f["resource"], f["file_path"], f["file_line_range"])
```

---

## Caveats

- **Authorization / scope.** Only scan IaC you are authorized to review. Checkov itself is harmless (local static analysis), but treat the templates and any secrets they reveal as sensitive client data.
- **Templates ≠ deployed reality.** Checkov audits *what the code declares*; drift, manual changes, and runtime config are invisible to it. Pair with live-account scanners (Prowler/ScoutSuite/cloudsploit) to compare configured vs. deployed.
- **False positives/negatives exist.** Unresolved variables, dynamic blocks, and modules can hide or fabricate issues — scanning a resolved `terraform plan` JSON gives more accurate results than raw HCL.
- **Non-zero exit is expected with findings.** Don't treat a non-zero exit as a crash; use `--soft-fail` when you only want the report. Check stderr for a traceback to tell a real error from normal failures.
- **First run is slower** — it downloads the policy database; subsequent runs use the cache.
- **Custom/suppressed checks change coverage.** `--check`/`--skip-check` and inline `# checkov:skip=` comments can silently narrow what's evaluated; note any suppressions in the report.

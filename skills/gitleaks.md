---
name: gitleaks
description: Use this skill whenever a task involves scanning source code, a local directory, or a git repository's commit history for hardcoded secrets — API keys, cloud access keys (AWS/GCP/Azure), private keys, tokens, passwords, database connection strings, and other credentials committed to a repo. Trigger on phrases like "scan this repo for secrets", "find leaked API keys", "check git history for credentials", "did anyone commit a password", "secret scanning", "detect hardcoded keys", "audit a codebase for exposed credentials", or any mention of gitleaks directly — even if the user doesn't name gitleaks explicitly but the task is finding secrets in code or git history. For scanning a live URL or a plain directory of files (no git), the native hannibal-secretscan covers that; gitleaks is the tool that can walk full git history.
---

# GitLeaks

## What It Is

GitLeaks is a fast, rule-driven secret scanner. It detects hardcoded secrets — API keys, cloud credentials, private keys, JWTs, tokens, passwords, connection strings — in a filesystem directory or across a git repository's **entire commit history** (including secrets that were committed and later "removed" but still live in history). Detection comes from a curated regex + entropy rule set rather than heuristics.

**Check installed:** `gitleaks version`
**No root required.** GitLeaks reads local files / git objects only — it makes no network connection to any target. It is a read-only local scan.

It fills a specific gap in Hannibal: the native `hannibal-secretscan` scans a URL or a directory tree but **cannot walk git history**. GitLeaks can, so a repo cloned from a target org (found via GitHub code search) gets its full history scanned.

---

## How It Works

1. **Source intake** — reads a directory (`dir`), a git repo (`git`, walking every commit), or (older binaries) a source path via `detect`.
2. **Rule matching** — applies the built-in rule set (regex patterns + Shannon-entropy thresholds) to file contents / diffs.
3. **Allowlisting** — honors `.gitleaks.toml` allowlists and inline `gitleaks:allow` annotations to suppress known false positives.
4. **Reporting** — emits one record per leak: rule id, description, file, line range, the offending commit/author (git mode), a stable fingerprint, and the matched secret.

**Default behavior:** exit code `1` when leaks are found, `0` when clean, non-zero (other) on a fatal error. "No leaks" is a clean `0`, not a failure.

---

## Version Split — Which Subcommand

GitLeaks **v8.19** replaced the single `detect` command with explicit `git` / `dir` subcommands. Kali's apt build may lag the go-install version, so pick the form the installed binary supports (`gitleaks version`):

| GitLeaks version | Scan a directory (no git) | Scan git history |
|------------------|---------------------------|------------------|
| **≥ 8.19** | `gitleaks dir <path>` | `gitleaks git <path>` |
| **< 8.19** | `gitleaks detect --source <path> --no-git` | `gitleaks detect --source <path>` |

Hannibal's tool definition ships both shapes; the tier-1 autopilot uses whichever the box has.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `gitleaks dir <path> -f json -r out.json` (or `gitleaks git <path> …`). Always use `-f json -r <file>` for a parseable report.
- **Privileges:** none required.
- **Network:** none — it never contacts the target. Safe to run unattended (tier 1, `vuln_scan` stage).
- **Timeouts:** a small repo scans in seconds; a large repo with deep history can take minutes. Scope with `--no-git` (skip history) when only the working tree matters.
- **Findings:** upload the `-f json` report to Hannibal's Parser tab — `src/parsers/gitleaks.py` turns each leak into a `secret` target tagged `cleartext-cred` (ATT&CK **T1552.001**), located at `File:StartLine`.
- **REDACTION — non-negotiable:** the raw secret is present in gitleaks JSON. Hannibal **redacts every secret** (masked prefix…suffix + length) before it enters a finding, the DB, a report, or the Command-Post sync. Never paste a raw gitleaks report into a shared channel — the credential is in it verbatim.
- **Cleanup:** none on any target. Local artifacts are only your output file.
- **Chain from:** clone a target-org repo discovered via GitHub code search → `gitleaks git ./repo -f json`. Pairs with trufflehog (verified-secret focus) for coverage.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Scan a checked-out repo's full history | `gitleaks git ./repo -f json -r out.json` |
| Scan a directory of files (no git) | `gitleaks dir ./path -f json -r out.json` |
| Older binary (< 8.19), with history | `gitleaks detect --source ./repo -f json -r out.json` |
| Older binary (< 8.19), no history | `gitleaks detect --source ./path --no-git -f json -r out.json` |
| Suppress known false positives | add a `.gitleaks.toml` allowlist or `gitleaks:allow` comment |
| Scan only staged changes (pre-commit) | `gitleaks protect --staged` |
| Custom rule set | `gitleaks … -c my-config.toml` |

---

## Key Flags

| Flag | Description |
|------|-------------|
| `-f`, `--report-format <fmt>` | Report format: `json` (parse this), `csv`, `sarif`, `junit` |
| `-r`, `--report-path <file>` | Write the report to a file |
| `--no-git` | Treat the source as a plain directory, not a git repo (dir/detect) |
| `-c`, `--config <file>` | Use a custom rule/allowlist config |
| `--redact` | Redact secrets in gitleaks' own report output |
| `-v`, `--verbose` | Print each leak as it is found |
| `-l`, `--log-level <lvl>` | Log verbosity |
| `--exit-code <n>` | Override the exit code returned when leaks are found |

---

## Output Parsing

With `-f json`, the report is a JSON **array**, one object per leak. Key fields: `RuleID`, `Description`, `File`, `StartLine`/`EndLine`, `Commit`, `Author`, `Fingerprint`, and the raw `Secret`/`Match`.

```python
import json
with open("out.json") as f:
    leaks = json.load(f)                     # a list
for leak in leaks:
    rule = leak.get("RuleID")
    loc = f"{leak.get('File')}:{leak.get('StartLine')}"
    # NEVER print leak['Secret'] verbatim — redact it first.
    print(rule, loc)
```

Hannibal's parser (`src/parsers/gitleaks.py`) does exactly this and **redacts** the `Secret`/`Match` before it reaches any stored field.

---

## ATT&CK

- **T1552.001** — Unsecured Credentials: Credentials In Files (the core finding: a credential hardcoded in a file or commit)
- **T1213** — Data from Information Repositories (secrets harvested from a source-code / git repository)

---

## Caveats

- **Authorization required.** Only scan repositories you own or are explicitly authorized to assess. A cloned target repo is still target data.
- **The report contains real secrets.** gitleaks embeds the matched credential verbatim. Handle the raw JSON as sensitive; redact before sharing. Hannibal redacts on ingest.
- **False positives exist** — high-entropy strings (test fixtures, sample keys, UUIDs) can match. Verify before acting; use allowlists to suppress known-benign hits.
- **Coverage = rules.** A secret with no matching rule is missed; "no leaks" means "nothing matched," not "nothing there." Pair with trufflehog for a second engine.
- **Rotate on real hits.** A confirmed committed credential must be treated as compromised and rotated — it lives in history even after deletion.

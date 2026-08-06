---
name: lynis
description: Use this skill whenever a task involves host security auditing, system hardening assessment, Unix/Linux configuration review, compliance checking (CIS/PCI/HIPAA-style hardening), post-exploitation local enumeration, finding misconfigurations and weak settings on a box you have access to, computing a hardening score, or any use of lynis. Trigger on phrases like "audit this host", "harden the system", "security audit of the server", "check the box for misconfigurations", "run a hardening scan", "local privilege/enumeration after foothold", "compliance scan", or any mention of lynis directly — even if the user doesn't name lynis explicitly but the task is auditing or hardening a Unix/Linux host you can run commands on.
---

# Lynis

## What It Is

Lynis is a host-based security auditing and hardening tool for Unix/Linux/macOS. Run **on** the target system, it executes 200+ checks across the OS, installed software, configuration, and compliance, then produces findings, warnings, suggestions, and an overall Hardening Index (0–100). For red teams it doubles as a fast post-foothold local enumeration tool.

**Check installed:** `lynis --version` (or `lynis show version`)
**Best run as root** for complete results — root can read shadow files, kernel params, and service configs an unprivileged user cannot. It still runs unprivileged (`--pentest` mode) but with reduced coverage.

---

## How It Works

1. **Initialize** — loads its profile(s) and detects the OS and package manager.
2. **Plugin + test load** — enables the relevant test categories for the detected platform.
3. **Run tests** — walks through categories (boot, kernel, auth, file systems, networking, software, logging, etc.), inspecting real config files and live system state.
4. **Score + suggest** — each finding is recorded; results roll up into warnings, suggestions, and a Hardening Index.
5. **Report out** — human-readable output to the terminal/`lynis.log`, machine-readable data to a report file (default `/var/log/lynis-report.dat`).

**Default behavior** (`lynis audit system`): runs the full local audit interactively, pausing between sections, and writes `/var/log/lynis.log` (verbose) plus `/var/log/lynis-report.dat` (parseable). Add `--quick` to remove the pauses for unattended runs.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `lynis audit system [options]`. For unattended agent runs always add `--quick` (no pauses) and usually `--no-colors` (clean, parseable stdout).
- **Privileges:** run as root for full coverage; use `--pentest` to run as a normal user (skips root-only checks — useful right after gaining a low-priv foothold).
- **Runs locally on the target**, not across the network — Hannibal must already have execution on the host (it can audit a remote host over SSH with the positional `lynis audit system remote <host>` sub-command where supported; confirm with `lynis --help`).
- **Timeouts:** a `--quick` full audit typically completes in well under a minute to a few minutes depending on the host. Bound it anyway.
- **Exit codes:** Lynis generally exits `0` on a completed audit regardless of findings; a non-zero exit indicates the run itself failed (bad option, unsupported platform). Do not treat findings as exit-code failures — parse the report.
- **Nothing-found vs failure:** Lynis essentially always produces findings/suggestions; an empty report means the run was interrupted or misconfigured, not a clean host. Confirm `lynis-report.dat` was written and `lynis.log` shows tests ran.
- **Cleanup:** writes `/var/log/lynis.log` and `/var/log/lynis-report.dat` (and may leave temp files in `/tmp`). On an engagement these are forensic artifacts — relocate the report with `--logfile`/`--report-file` to a non-default path or remove them per ROE.
- **Chain output to:** local privesc tooling (LinPEAS, linux-exploit-suggester) for exploitable paths the suggestions hint at; the suggestions and `warning[]`/`suggestion[]` lines in the report directly enumerate weak config to pivot on.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Full local audit (interactive) | `lynis audit system` |
| Unattended audit (no pauses) | `lynis audit system --quick` |
| Run without root after a foothold | `lynis audit system --pentest` |
| Clean parseable stdout | add `--no-colors` |
| Save report to a chosen path | `--report-file <file>` and/or `--logfile <file>` |
| Audit only one category | `lynis audit system --tests-from-group <group>` (confirm groups with `--help`) |
| Run a single test | `--tests <TEST-ID>` |
| Audit a Dockerfile/container image | `lynis audit dockerfile <file>` |
| Show available tests/groups | `lynis show tests` / `lynis show groups` |
| Remote audit over SSH | `lynis audit system remote <host>` (positional sub-command; confirm with `--help`) |
| Print version | `lynis --version` |

---

## Audit Commands & Modes

| Command / flag | Description |
|----------------|-------------|
| `audit system` | Full local system audit (the main command). |
| `audit dockerfile <file>` | Audit a Dockerfile for hardening issues. |
| `--quick` (`-Q`) | Non-interactive — skip the "press enter" pauses between sections. |
| `--pentest` | Unprivileged pentest mode — run as non-root; root-only tests are skipped. |
| `--no-colors` | Disable ANSI color (cleaner for parsing/logging). |
| `--quiet` (`-q`) | Suppress most screen output; rely on the report file. |
| `--auditor "<name>"` | Tag the report with an auditor name. |
| `--tests <ID,ID>` | Run only the named test IDs. |
| `--tests-from-group <grp>` | Run only tests in a category/group. |
| `--profile <file>` | Use a custom profile (`.prf`). |
| `--cronjob` | Non-interactive mode tuned for scheduled runs. |

> Flag availability varies by Lynis version. Confirm with `lynis --help` and `lynis show options`.

---

## Output & Reporting

| File / flag | Contents |
|-------------|----------|
| `/var/log/lynis.log` | Verbose, step-by-step log of every test (default). |
| `/var/log/lynis-report.dat` | Machine-parseable `key=value` report — **agent parsing, preferred**. |
| `--logfile <file>` | Redirect the verbose log. |
| `--report-file <file>` | Redirect the parseable report. |
| Terminal output | Warnings, Suggestions, and the **Hardening Index** summary. |

The report file is flat `key[]=value` lines. Pull the highlights:

```bash
grep -E '^(warning|suggestion)\[\]' /var/log/lynis-report.dat   # actionable findings
grep '^hardening_index=' /var/log/lynis-report.dat               # overall score 0-100
grep '^vulnerable_package' /var/log/lynis-report.dat             # flagged packages
```

---

## Common Commands

```bash
# Standard full audit as root
sudo lynis audit system

# Unattended audit, clean output (good default for the agent)
sudo lynis audit system --quick --no-colors

# Post-foothold, low-priv user — what can we see without root
lynis audit system --pentest --quick

# Save artifacts off the default path (engagement hygiene)
lynis audit system --quick --report-file /tmp/.lr.dat --logfile /tmp/.ll.log

# Audit a container build file
lynis audit dockerfile ./Dockerfile

# List what tests/groups exist
lynis show groups
lynis show tests

# Pull the actionable findings + score from the report
grep -E '^(warning|suggestion)\[\]' /var/log/lynis-report.dat
grep '^hardening_index=' /var/log/lynis-report.dat
```

---

## Caveats

- **Authorization is mandatory.** Run Lynis only on hosts you own or are authorized to assess; it reads sensitive config and credential-bearing files.
- **Local tool, not a network scanner.** Lynis audits the machine it runs on (or a single SSH-reachable host) — it does not discover or scan other hosts. Use nmap/masscan for that.
- **Root vs `--pentest` coverage gap.** Without root, many high-value checks are skipped and the Hardening Index is not comparable to a root run.
- **It writes logs to `/var/log` by default** — on an engagement these are artifacts; redirect or clean them per rules of engagement.
- **Suggestions ≠ confirmed vulnerabilities.** Lynis flags hardening gaps and weak settings; validate exploitability before acting.
- **Version drift in flags/tests.** Test IDs, groups, and options change across releases — confirm with `lynis --help`, `lynis show tests`, and `lynis show groups`.

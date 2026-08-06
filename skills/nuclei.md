---
name: nuclei
description: Use this skill whenever a task involves template-based vulnerability scanning, checking targets against known CVEs, detecting exposed panels/login pages, finding misconfigurations, exposures (env files, git dirs, backups), default credentials, technology fingerprinting, or scanning a list of URLs/hosts for known issues, or any use of nuclei. Trigger on phrases like "scan for known vulnerabilities", "check these URLs for CVEs", "run nuclei against", "find exposed panels", "template-based scan", "check for misconfigurations", "vuln scan this list of hosts", "detect default logins", or any mention of nuclei directly — even if the user doesn't name nuclei explicitly but the task is matching targets against a library of known-vulnerability/exposure signatures.
---

# Nuclei

## What It Is

Nuclei (ProjectDiscovery) is a fast, template-driven vulnerability scanner. It sends requests defined in community-maintained YAML templates and matches responses to detect CVEs, misconfigurations, exposures, default logins, exposed panels, and technologies across HTTP, DNS, TCP, SSL, and more. Its accuracy and coverage come from the template library rather than heuristics.

**Check installed:** `nuclei -version`
**No root required.** Nuclei runs unprivileged — it makes ordinary network/HTTP requests. Active scanning sends real traffic to the target and is visible in logs.

---

## How It Works

1. **Template load** — loads templates from `-t` (path/dir/id) or the default install at `~/nuclei-templates/`, applying any `-tags`/`-severity`/`-author` filters.
2. **Target intake** — reads `-u` (single) or `-l` (list); each line is a URL or host.
3. **Clustering & requests** — groups compatible requests and fires them at the configured rate/concurrency.
4. **Matching** — compares each response against the template's matchers (status, words, regex, DSL) and extractors.
5. **Reporting** — prints one line per confirmed match (`[template-id] [protocol] [severity] url`) and writes the chosen output format.

**Default behavior** (`nuclei -u <url>`): runs the full default template set (minus templates flagged for explicit opt-in) against the target, auto-updating templates on first run unless disabled.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `nuclei -u <url> [options]` or `nuclei -l targets.txt [options]`. Always add `-jsonl -o out.jsonl` for parseable results and `-silent` to suppress the banner.
- **Privileges:** none required.
- **Timeouts:** a single host with a focused template set runs in seconds–minutes; the full default set against many hosts can run much longer. Control duration with `-rate-limit`, `-concurrency`, and `-timeout`; for big lists, scope with `-tags`/`-severity`/`-t` instead of running everything.
- **`-t` and `-tags` are alternatives — never pass both.** `-t/-templates` sets the template POOL (a path or dir); `-tags`/`-severity` only FILTER within whatever pool is loaded. So `-t http/cves/ -tags grafana` runs only the grafana-tagged templates *inside* `http/cves/` and silently skips grafana templates in `exposures/`, `misconfiguration/`, `default-logins/`, panels, etc. For a tech/tag scan use `-tags <tech>` ALONE — with no `-t`, it searches the whole installed library. Use `-t <dir>` alone only when you deliberately want just that directory.
- **Exit codes:** exit `0` on a completed run regardless of whether findings were produced; non-zero on a fatal error (bad flags, unreadable templates, no targets). "No findings" is not an error.
- **Nothing found vs failure:** an empty output file with exit `0` = nothing matched (clean), not a failure. A template-load error or "no templates provided" message = misconfiguration — check `-t` paths and run `-ut` to install templates.
- **Cleanup:** none on the target beyond log entries. Local state is only the template cache (`~/nuclei-templates/`) and your output file.
- **Chain output to:** feed live hosts in from amass/httpx/subfinder (`amass enum -passive -d x | httpx-toolkit -silent | nuclei -l -`); feed findings into manual exploitation, metasploit, or sqlmap/nosqlmap for confirmed injectable endpoints. Often run after nmap/nikto identify web services.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Scan one URL with everything | `nuclei -u https://target` |
| Scan a list of targets | `nuclei -l targets.txt` |
| Only high/critical issues | `nuclei -u <t> -severity high,critical` |
| Only CVE templates | `nuclei -u <t> -t http/cves/` or `-tags cve` |
| Exposed admin panels | `nuclei -u <t> -tags panel` (or `-t http/exposed-panels/`) |
| Default credentials | `nuclei -u <t> -t http/default-logins/` |
| Exposures (.git, .env, backups) | `nuclei -u <t> -t http/exposures/` |
| Tech fingerprint only | `nuclei -u <t> -t http/technologies/` |
| Auto-pick templates by detected tech | `nuclei -u <t> -as` (automatic scan) |
| One specific template/CVE | `nuclei -u <t> -id CVE-2021-44228` |
| Parseable output | add `-jsonl -o out.jsonl` |
| Go faster / slower | tune `-rate-limit`, `-concurrency` |
| Refresh template library | `nuclei -update-templates` |
| Validate a template before use | `nuclei -t <file> -validate` |

---

## Target & Template Selection

| Flag | Description |
|------|-------------|
| `-u`, `-target <url>` | Single target (comma-separated for several) |
| `-l`, `-list <file>` | File of targets, one per line (`-` = stdin) |
| `-t`, `-templates <path>` | Template file, directory, or comma list to run |
| `-w`, `-workflows <path>` | Run a workflow (chained templates) |
| `-id`, `-template-id <id>` | Run only templates with the given ID(s) |
| `-tags <tags>` | Run templates with these tags (e.g. `cve,rce,exposure`) |
| `-author <name>` | Run only templates by these authors |
| `-et`, `-exclude-templates <path>` | Exclude template files/dirs |
| `-etags`, `-exclude-tags <tags>` | Exclude templates with these tags |
| `-as`, `-automatic-scan` | Auto-select templates from detected technologies (Wappalyzer-style) |
| `-nt`, `-new-templates` | Only run templates added in the latest template release |

---

## Severity Filtering

`-severity` / `-s` accepts a comma list. Valid values:

| Value | Meaning |
|-------|---------|
| `info` | Informational (tech detection, banners) |
| `low` | Low impact |
| `medium` | Medium impact |
| `high` | High impact |
| `critical` | Critical — prioritize |
| `unknown` | Severity not set in template |

Use `-exclude-severity` / `-es` to drop levels (e.g. `-es info` to cut noise).

---

## Template Library Layout

Default templates install to `~/nuclei-templates/`. Common directories to target with `-t`:

| Path | Contents |
|------|----------|
| `http/cves/` | Known CVEs (by year) |
| `http/vulnerabilities/` | Verified vulnerabilities |
| `http/exposures/` | Leaked files — `.git`, `.env`, backups, configs |
| `http/exposed-panels/` | Login/admin panels |
| `http/default-logins/` | Default credential checks |
| `http/misconfiguration/` | Server/app misconfigurations |
| `http/technologies/` | Technology fingerprinting |
| `http/takeovers/` | Subdomain takeover signatures |
| `network/` | Raw TCP service checks |
| `dns/` | DNS-based checks |
| `ssl/` | TLS/SSL checks |
| `headless/` | Browser-driven templates (need `-headless`) |

Protocol types for `-pt`/`-type` filtering include: `dns`, `file`, `http`, `headless`, `tcp`/`network`, `ssl`, `websocket`, `whois`, `code`, `javascript`.

---

## Performance & Rate Control

| Flag | Default | Description |
|------|---------|-------------|
| `-rl`, `-rate-limit <n>` | 150 | Max requests per second |
| `-rlm`, `-rate-limit-minute <n>` | — | Max requests per minute (alternative cap) |
| `-c`, `-concurrency <n>` | 25 | Templates run in parallel |
| `-bs`, `-bulk-size <n>` | 25 | Hosts analyzed in parallel per template |
| `-timeout <secs>` | 10 | Per-request timeout |
| `-retries <n>` | 1 | Retries on failure |
| `-mhe`, `-max-host-error <n>` | 30 | Skip a host after this many errors |
| `-proxy <url>` | — | Route through HTTP/SOCKS proxy |
| `-H`, `-header <h>` | — | Add a custom header to every request |

---

## Output & Maintenance

| Flag | Description |
|------|-------------|
| `-o <file>` | Write findings to a file |
| `-jsonl`, `-j` | JSON-lines output — **agent parsing, preferred** |
| `-je <dir>` | Export findings as JSON files |
| `-me <dir>` | Export findings as Markdown |
| `-sarif-export <file>` | SARIF report |
| `-silent` | Only print findings (no banner/progress) |
| `-stats` | Periodic progress statistics |
| `-nc` | Disable colored output |
| `-v` / `-debug` | Verbose / debug request-response |
| `-ut`, `-update-templates` | Update the template library |
| `-up`, `-update` | Update the nuclei binary |
| `-duc`, `-disable-update-check` | Don't auto-check for updates |
| `-ni`, `-no-interactsh` | Disable the interactsh OAST server (skip out-of-band templates) |
| `-iserver`, `-interactsh-server` | Use a self-hosted interactsh server URL |
| `-itoken`, `-interactsh-token` | Auth token for a self-hosted interactsh server |
| `-validate` | Validate the selected templates without scanning |

---

## Common Commands

```bash
# Scan one URL with the full default set, parseable output
nuclei -u https://target.local -jsonl -o findings.jsonl -silent

# Scan a list of hosts
nuclei -l targets.txt -o results.txt

# Only high/critical CVEs
nuclei -l targets.txt -t http/cves/ -severity high,critical -jsonl -o cves.jsonl

# Exposed panels and default logins
nuclei -u https://target.local -tags panel,default-login

# Exposures: leaked .git/.env/config/backup files
nuclei -u https://target.local -t http/exposures/ -o exposures.txt

# Single known CVE (e.g. Log4Shell)
nuclei -u https://target.local -id CVE-2021-44228

# Automatic scan — pick templates from detected tech
nuclei -u https://target.local -as -o auto.txt

# Polite/slow scan through a proxy
nuclei -u https://target.local -rate-limit 20 -concurrency 5 -proxy http://127.0.0.1:8080

# Keep templates current before a run
nuclei -update-templates

# Chain: amass -> live web hosts -> nuclei
amass enum -passive -d acme.com -o subs.txt
cat subs.txt | httpx-toolkit -silent | nuclei -l - -severity high,critical -jsonl -o acme_findings.jsonl

# Validate a custom template before trusting it
nuclei -t ./my-template.yaml -validate
```

---

## Output Parsing

With `-jsonl`, each finding is one JSON object per line. Key fields: `template-id`, `info.severity`, `info.name`, `host`, `matched-at`, `type`.

```python
import json
with open('findings.jsonl') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        sev = r.get('info', {}).get('severity')
        print(sev, r.get('template-id'), r.get('matched-at'))
```

---

## Caveats

- **Authorization required.** Active scanning sends real requests; only run against systems you own or are authorized to test. Findings are attributable in target logs.
- **Coverage = templates.** Nuclei only finds what a template describes. Keep templates updated (`-ut`) and select the right directories/tags; missing a finding can mean "no template," not "not vulnerable."
- **False positives exist** and vary by template quality — verify high-impact findings manually before acting.
- **Default set can be large/noisy.** On big target lists, scope with `-tags`/`-severity`/`-t` and tune `-rate-limit`/`-concurrency` to avoid hammering targets or getting rate-limited/blocked.
- **Some templates are intrusive** (fuzzing, RCE checks) — review before running against fragile production systems.
- **Headless templates need a browser** (`-headless`) and are slower/heavier. Confirm any unfamiliar flag with `nuclei -h`.

---

## User-Agent

nuclei sends a User-Agent on every request; set it with `-H "User-Agent: <ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal's automated funnel/Surus run of nuclei injects a rotated UA from that pool. A chat- or operator-issued nuclei command isn't auto-rewritten, so set the UA explicitly — the chat is grounded on a current one, so a suggested command already includes it.

```bash
nuclei -u https://t -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

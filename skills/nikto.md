---
name: nikto
description: Use this skill whenever a task involves web server vulnerability scanning, checking a web server for outdated software, dangerous files, default files, server misconfigurations, exposed CGI scripts, known web CVEs/OSVDB issues, insecure HTTP headers, or any use of nikto. Trigger on phrases like "scan this web server", "check for web vulnerabilities", "find dangerous files on the site", "is this webserver outdated", "audit the HTTP server", "web server misconfig scan", "check the website for known vulns", or any mention of nikto directly — even if the user doesn't name nikto explicitly but the task is auditing an HTTP/HTTPS server for known weaknesses and misconfigurations.
---

# Nikto

## What It Is

Nikto is a Perl-based web server scanner that tests an HTTP/HTTPS server against thousands of checks for outdated server software, dangerous/default files and scripts, insecure configurations, and known vulnerabilities (OSVDB/CVE references). It is fast, noisy, and aimed at the server layer rather than custom application logic.

**Check installed:** `nikto -Version`
**No root required.** Nikto runs as any user — it only makes ordinary HTTP/HTTPS requests. It is loud and will fill the target's web access logs and trip IDS/WAF.

---

## How It Works

1. **Target setup** — resolves the host, picks the port and protocol (HTTP, or HTTPS with `-ssl`), and fingerprints the server banner.
2. **Plugin/database checks** — runs each enabled plugin against its database of known paths, files, and signatures (over 6,700 potentially dangerous files/programs and version checks).
3. **Request and match** — issues GET/HEAD/POST requests, compares responses against expected signatures, and reports matches as findings.
4. **Tuning** — scan classes can be narrowed with `-Tuning` so only chosen check types run.
5. **Output** — findings are streamed to the console and optionally written to a file in the chosen format.

**Default behavior** (`nikto -h <host>`): scans port 80 over HTTP with the full plugin set and prints findings to stdout. Findings are prefixed with `+`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `nikto -h <host> [options]`. Always pair with `-o <file> -Format <fmt>` so output is captured for parsing.
- **Privileges:** none. Runs unprivileged.
- **Timeouts:** a single-host default scan typically runs ~2–15 min depending on server responsiveness and number of valid paths; large/slow servers can run much longer. Bound it with `-maxtime <time>` (e.g. `-maxtime 600s`) so the agent never hangs.
- **Exit codes:** exit `0` on a completed run (even with zero findings); non-zero on a usage/connection error. Do not treat "no findings" as a failure.
- **Nothing found vs failure:** a completed scan with no `+` finding lines = the server is clean of Nikto's checks, not a failure. A connection refused / host unreachable message with a non-zero exit = failure. Confirm the server fingerprint line appeared.
- **Cleanup:** none on the target beyond log entries. Nikto leaves no local state except the output file you requested.
- **Chain output to:** feed interesting paths/ports into nuclei (template-based confirmation), gobuster/ffuf (content discovery on found directories), sqlmap/nosqlmap (injection on dynamic endpoints found), or manual exploitation. Often run after nmap identifies an open web port.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Basic HTTP scan | `nikto -h <host>` |
| Scan a non-default port | `nikto -h <host> -port <n>` |
| HTTPS / TLS server | `nikto -h <host> -ssl -port 443` |
| Host + port in one URL | `nikto -h https://<host>:443/` |
| Behind HTTP basic auth | `nikto -h <host> -id <user>:<pass>` |
| Through a proxy (Burp/ZAP) | `nikto -h <host> -useproxy http://127.0.0.1:8080` |
| Limit scan to chosen check classes | `nikto -h <host> -Tuning <classes>` |
| Save machine-readable output | add `-o out.xml -Format xml` (or `csv`/`json`) |
| Bound the runtime | add `-maxtime <time>` |
| Reduce false positives on odd 404s | add `-no404` |
| Evade simple IDS | add `-evasion <techniques>` |
| Many hosts | `-h <file-of-hosts>` |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-h <host>` | Target host, IP, URL, or a file of hosts (one per line) |
| `-port <n>` | Port(s) to scan (default 80); accepts a list like `80,443,8080` |
| `-ssl` | Force HTTPS/TLS on the connection |
| `-nossl` | Force plain HTTP (disable TLS) |
| `-id <user:pass>` | HTTP basic auth credentials (`-id user:pass:realm` for a realm) |
| `-useproxy <url>` | Route requests through the given proxy (overrides config) |
| `-o <file>` | Write output to a file (long form: `-output <file>`) |
| `-output <file>` | Write output to a file (long form of `-o`) |
| `-Format <fmt>` | Output format: `txt`, `csv`, `json`, `xml`, `htm`, `nbe`, `sql` |
| `-C <dirs>` | CGI directories to scan; `-C all` scans all, `-C none` skips (long form: `-Cgidirs`) |
| `-Cgidirs <dirs>` | CGI directories to scan (long form of `-C`) |
| `-Tuning <x>` | Restrict to chosen scan classes (see table below) |
| `-Plugins <list>` | Run only the named plugins |
| `-list-plugins` | List available plugins and databases, then exit |
| `-evasion <ids>` | IDS evasion techniques (LibWhisker encodings) |
| `-maxtime <time>` | Maximum scan duration (e.g. `600s`, `15m`, `1h`) |
| `-nointeractive` | Run with no interactive prompts — required for unattended/agent scans |
| `-no404` | Disable 404 guessing — fewer false positives on custom error pages |
| `-Display <opts>` | Control on-screen verbosity (`V` = verbose, `1`–`4`, `D` = debug, etc.) |
| `-timeout <secs>` | Per-request timeout (default 10s) |
| `-Pause <secs>` | Delay between tests (slows scan, lowers noise) |
| `-vhost <name>` | Set the Host: header for virtual-host scanning |
| `-update` | Update plugin/signature databases |
| `-Version` | Print Nikto, plugin, and database versions |

---

## `-Tuning` Scan Classes

Pass one or more class characters to `-Tuning` to limit what is tested (e.g. `-Tuning 12b` runs only those classes). Prefix with `x` to **exclude** the listed classes instead.

| ID | Class |
|----|-------|
| `0` | File Upload |
| `1` | Interesting File / Seen in logs |
| `2` | Misconfiguration / Default File |
| `3` | Information Disclosure |
| `4` | Injection (XSS/Script/HTML) |
| `5` | Remote File Retrieval — inside web root |
| `6` | Denial of Service |
| `7` | Remote File Retrieval — server-wide |
| `8` | Command Execution / Remote Shell |
| `9` | SQL Injection |
| `a` | Authentication Bypass |
| `b` | Software Identification |
| `c` | Remote Source Inclusion |
| `d` | WebService |
| `e` | Administrative Console |
| `x` | Reverse tuning — exclude the classes listed |

---

## Output Formats

| `-Format` value | Use |
|-----------------|-----|
| `txt` | Human-readable console-style report |
| `csv` | Spreadsheet / quick field extraction |
| `json` | **Agent parsing — preferred** structured findings |
| `xml` | Import into reporting tools |
| `htm` | Standalone HTML report |
| `nbe` | Nessus-style export |
| `sql` | SQL insert statements |

Findings on stdout/txt are prefixed with `+`. High-priority lines mention `OSVDB`, `CVE`, `outdated`, `dangerous`, or `default`. The server fingerprint and `Server:` banner appear near the top.

---

## Common Commands

```bash
# Basic HTTP scan, text output saved
nikto -h target.local -port 80 -o nikto.txt -Format txt

# HTTPS scan on 443
nikto -h target.local -ssl -port 443

# Full URL form (protocol + port inline)
nikto -h https://target.local:8443/

# Behind HTTP basic auth
nikto -h target.local -id admin:password

# JSON output for the agent to parse
nikto -h target.local -o nikto.json -Format json

# Only software identification + misconfig + default files
nikto -h target.local -Tuning 2b3

# Exclude noisy/dangerous DoS checks
nikto -h target.local -Tuning x6

# Route through Burp/ZAP for inspection
nikto -h target.local -useproxy http://127.0.0.1:8080

# Bound runtime and slow down to reduce noise
nikto -h target.local -maxtime 600s -Pause 1

# Scan many hosts from a file
nikto -h hosts.txt -o multi.csv -Format csv

# Virtual-host scan (one IP, named site)
nikto -h 10.0.0.5 -vhost app.target.local

# Two-stage: nmap finds the web port, nikto scans it
nmap -p 80,443,8080 --open target.local
nikto -h target.local -port 8080 -o nikto.json -Format json
```

---

## Caveats

- **Authorization required.** Only scan web servers you own or have explicit written permission to test. Nikto generates a clear, attributable attack trail.
- **Loud and detectable.** Every check is an HTTP request; the scan floods access logs and trips IDS/WAF/rate-limiting. Use `-Pause`, `-Tuning`, or `-maxtime` to reduce footprint when needed.
- **False positives happen.** Servers with custom error pages or catch-all routing can confuse the 404 logic — use `-no404` and verify findings before acting.
- **Class `6` (DoS) and aggressive checks can disrupt fragile services** — exclude them (`-Tuning x6`) on production targets.
- **Server-layer focus.** Nikto finds known files, versions, and misconfigurations — it does **not** deeply test custom application logic; pair with nuclei, ffuf, and injection tools.
- **Keep databases current** with `-update`; signature freshness drives result quality. Confirm any unfamiliar flag with `nikto -Help`.

---

## User-Agent

nikto sends a User-Agent on every request; set it with `-useragent "<ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal's executor auto-injects a rotated UA from that pool into any run of nikto that doesn't already set one (an operator-supplied UA is always respected), and the chat is grounded on a current one. Never hard-code a stale UA.

```bash
nikto -h https://t -useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

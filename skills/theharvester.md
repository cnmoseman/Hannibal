---
name: theharvester
description: Use this skill whenever a task involves OSINT email harvesting, gathering email addresses for a domain, finding employee names, discovering subdomains/hosts/IPs from public sources, passive reconnaissance, footprinting an organization, building a target list for phishing or password spraying, or any use of theHarvester. Trigger on phrases like "find emails for", "harvest email addresses", "who works at", "gather OSINT on", "passive recon", "enumerate subdomains from search engines", "footprint this company", "collect employee names", "build a target list", or any mention of theHarvester / the harvester directly — even if the user doesn't name it explicitly but the task is passive email/host/name collection from public sources.

---

# theHarvester

## What It Is

theHarvester is a passive OSINT reconnaissance tool that gathers emails, employee names, subdomains, hosts, and IP addresses for a target domain by querying public data sources — search engines, certificate transparency, DNS databases, and threat-intel APIs. It is a first-phase footprinting tool for building a target list before active engagement.

> **Command name — always `theHarvester` (capital H).** The all-lowercase `theharvester` is a
> deprecated alias that is absent on current installs; never recommend or run it. Invoke the
> tool as `theHarvester …` in every command.

**Check installed:** `theHarvester --help` (the binary is **`theHarvester`**, capital H)
**No root required.** Runs unprivileged. It is passive by default — queries third-party sources, not the target — though some sources and the optional DNS/screenshot stages do touch the target or its DNS.

---

## How It Works

1. **Source query** — for each selected source (`-b`), theHarvester issues API/search queries for records mentioning the target domain.
2. **Parsing** — it scrapes emails, hostnames, and names out of the responses.
3. **Aggregation** — results are de-duplicated and grouped into emails / hosts / IPs / people.
4. **Optional DNS resolution** — with `-n`/`-r`-style flags it can resolve discovered hosts to confirm they are live.
5. **Optional active stages** — DNS brute-force (`-c`), virtual-host check, and screenshots are available but go beyond pure passive OSINT.
6. **Output** — printed to the terminal and optionally saved to JSON/XML/HTML (`-f`).

**Default behavior** (`theHarvester -d <domain> -b <source>`): queries the named source(s), prints discovered emails and hosts, and exits. `-b` is required — there is no default source. `-b all` sweeps every configured source.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `theHarvester -d <domain> -b <source> [options]`. `-d` and `-b` are mandatory.
- **Privileges:** none required. Runs as any user.
- **Passive by design:** most sources never contact the target. The DNS brute-force (`-c`), DNS lookup, and screenshot stages DO generate traffic to the target/its DNS — skip them for a zero-contact OSINT phase.
- **API keys multiply results.** Sources like Shodan, Hunter, SecurityTrails, GitHub, Censys, and IntelX need keys in `api-keys.yaml`; without them those sources return little or error out.
- **Timeouts:** a single fast source ~5–30s; `-b all` can take several minutes and may stall on a slow/rate-limited source — bound it with an external timeout.
- **Exit codes:** `0` = ran to completion (even if nothing found); non-zero = error (bad args, missing source, Python traceback). Source-level failures (rate limit, missing key) usually print a warning but do not abort the whole run.
- **Nothing found vs failure:** empty emails/hosts sections with exit `0` = nothing public for that domain/source, not a failure. A non-zero exit or Python traceback = real error.
- **Cleanup:** writes only the `-f` output files locally; no target-side artifacts. Delete output files if a clean slate is needed.
- **Chain output to:** amass/subfinder (expand subdomains), nmap/httpx (probe discovered hosts), and the harvested emails feed phishing frameworks (gophish), credential-spray tooling, and username generation.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Harvest from every configured source | `theHarvester -d <domain> -b all` |
| Single source, capped results | `theHarvester -d <domain> -b duckduckgo -l 200` |
| Save results to a report | add `-f <basename>` (writes JSON + XML/HTML) |
| Use a paid/keyed source | `theHarvester -d <domain> -b shodan` (key in `api-keys.yaml`) |
| Just emails, fast | `theHarvester -d <domain> -b bing,duckduckgo,crtsh` |
| Resolve discovered hosts to IPs | add `-n` (DNS lookup of found hosts) |
| Brute-force subdomains (active) | add `-c` |
| Take screenshots of found hosts | add `-s <output-dir>` (active) |
| List available sources | `theHarvester -d x -b` (errors and lists), or check `--help` |
| Limit how many results per source | `-l <n>` |
| Skip the first N results | `-S <n>` |

---

## Key Options

| Flag | Description |
|------|-------------|
| `-d <domain>` | Target domain or company name (**required**) |
| `-b <source>` | Data source(s), comma-separated, or `all` (**required**) |
| `-l <n>` | Limit the number of results retrieved (per source) |
| `-S <n>` | Start — skip the first N results |
| `-f <name>` | Save results to file (JSON, plus XML/HTML depending on build) |
| `-n` | Perform a DNS lookup / resolution on discovered hosts |
| `-c` | DNS brute-force the domain (active — generates DNS queries) |
| `-r` | Reverse DNS on the resolved IP range |
| `-s <dir>` | Take screenshots of resolved hosts (active) |
| `-p` | Proxy mode (use proxies from `proxies.yaml`) |
| `-v` | Verify host names via DNS / verbose virtual-host check |
| `-h <shodan>` | Query Shodan for discovered hosts (needs key) |

> Flag names and source lists differ across versions/forks. Confirm the exact flags and available `-b` sources with `theHarvester --help` on the installed build.

---

## Data Sources (`-b`)

theHarvester supports many sources; some are free, some need API keys in `api-keys.yaml`. Use `all` to sweep them, or name specific ones to stay fast and quiet.

| Source | Type | Needs key? |
|--------|------|------------|
| `baidu`, `bing`, `duckduckgo`, `brave`, `yahoo` | Search engines | No |
| `crtsh`, `certspotter` | Certificate transparency | No |
| `anubis`, `hackertarget`, `threatminer`, `urlscan`, `rapiddns` | Passive DNS / OSINT aggregators | No |
| `dnsdumpster`, `subdomainfinderc99`, `sitedossier` | Subdomain DBs | No (some need free token) |
| `shodan` | Host/banner intel | Yes |
| `hunter`, `hunterhow` | Email enrichment | Yes |
| `securityTrails` | DNS history / subdomains | Yes |
| `censys` | Internet-wide scan data | Yes |
| `github-code` | Code search (emails/hosts in repos) | Yes |
| `intelx` | Intelligence X | Yes |
| `bevigil`, `binaryedge`, `bufferoverun`, `criminalip`, `fullhunt`, `netlas`, `onyphe`, `pentestTools`, `projectDiscovery`, `whoisxml`, `zoomeye` | Various intel APIs | Yes |
| `all` | Every configured source | Mixed |

> The exact source roster changes between releases. Get the authoritative list from `theHarvester --help` (the `-b` help text enumerates supported sources on the installed version).
>
> **Note — no `google` source in theHarvester 4.10+.** Google removed anonymous scraping; the built-in `google` module was dropped. Do **not** use `-b google` — it will error or return nothing. Valid keyless sources include `bing`, `duckduckgo`, `crtsh`, `brave`, `hackertarget`, `urlscan`, and `otx`.

---

## Output & Parsing

| Need | Approach |
|------|----------|
| Human review | Default terminal output (Emails / Hosts / IPs sections) |
| Machine parsing | `-f <name>` writes JSON (preferred for agents) |
| Report / sharing | `-f <name>` also emits XML/HTML on most builds |

```python
# Parse theHarvester JSON output
import json
with open('report.json') as f:
    data = json.load(f)
emails = data.get('emails', [])
hosts  = data.get('hosts', [])     # often "host:ip" strings
ips     = data.get('ips', [])
print(len(emails), "emails,", len(hosts), "hosts")
```

---

## Common Commands

```bash
# Sweep all configured sources for a domain
theHarvester -d example.com -b all

# Single source, capped at 200 results
theHarvester -d example.com -b duckduckgo -l 200

# Fast, key-free sources only, save a JSON/HTML report
theHarvester -d example.com -b bing,duckduckgo,crtsh,hackertarget -f example_osint

# Keyed source for richer host/banner intel
theHarvester -d example.com -b shodan -f example_shodan

# Harvest and resolve discovered hosts to IPs
theHarvester -d example.com -b all -n -f example_resolved

# Active: add DNS brute-force for more subdomains
theHarvester -d example.com -b crtsh,anubis -c -f example_brute

# Certificate-transparency subdomains, then feed to nmap
theHarvester -d example.com -b crtsh -f ct
# (extract hosts from ct.json, then) nmap -sV -iL hosts.txt -oA harvest_scan

# Pull emails for a phishing target list (authorized engagement only)
theHarvester -d example.com -b bing,hunter,intelx -l 500 -f targets
```

---

## Caveats

- **Authorization and legality.** Even passive OSINT can be restricted by engagement scope, terms of service, and local law — especially harvesting personal data (emails/names) for phishing. Only collect against domains you are authorized to test, and handle personal data accordingly.
- **Source results vary wildly.** Search engines rate-limit and de-rank scraping; results differ run-to-run. `-b all` is only as good as the sources that respond.
- **API keys are decisive.** Most high-value sources (Shodan, Hunter, SecurityTrails, Censys, IntelX, GitHub) return nothing useful without keys configured in `api-keys.yaml`.
- **`-c`/`-n`/`-s` are not passive.** DNS brute-force, host resolution, and screenshots touch the target or its DNS — skip them when stealth/zero-contact is required.
- **Stale and noisy data.** Cert-transparency and passive-DNS entries can be old, decommissioned, or wildcard noise — validate hosts before acting on them.
- **Flag/source drift.** Options and supported sources change between theHarvester versions and forks — confirm with `theHarvester --help`.

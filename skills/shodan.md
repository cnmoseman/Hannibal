---
name: shodan
description: Use this skill whenever a task involves passive internet reconnaissance, looking up what services/ports/banners a public IP exposes, searching the internet for hosts running a given product or vulnerable to a CVE, finding an organization's internet-facing assets, querying exposed devices/ICS/webcams, counting hosts matching a fingerprint, or any use of Shodan. Trigger on phrases like "what's exposed on this IP", "look up this host on Shodan", "find servers running X on the internet", "who has port Y open", "is this IP indexed", "find assets for this org", "passive recon", "internet-wide search", or any mention of shodan directly — even if the user doesn't name Shodan, when the task is passive lookup of internet-facing hosts without touching the target.
---

# Shodan (CLI)

## What It Is

The Shodan CLI is the command-line client for the Shodan internet-wide scan database — it lets you query Shodan's pre-collected banners, ports, services, and vulnerability data for any public IP without sending a single packet to the target. It is the standard passive-recon / OSINT lookup for internet-facing assets.

**Check installed:** `shodan version` (or `which shodan`)
**API key required, not root.** Configure once with `shodan init <APIKEY>` (stored in `~/.config/shodan/` or `~/.shodan/`). No root needed. Lookups (`host`, `search`, `count`, `download`) are 100% passive. **Exception:** `shodan scan submit` actively scans and sends packets — treat it as active.

---

## How It Works

1. **Authenticate** — `shodan init <APIKEY>` writes your key locally; every later command reuses it.
2. **Query** — commands hit the Shodan REST API and return data Shodan already collected from its own scanners.
3. **Search syntax** — free-text terms plus `filter:value` pairs (e.g. `apache port:443 country:US`). Filters narrow by port, org, product, CVE, etc.
4. **Credits** — `search`/`download` consume query credits per page (beyond the first); `scan submit` consumes scan credits. `shodan info` shows remaining credits.
5. **Output** — printed to stdout, or saved to a compressed `.json.gz` with `download` for offline re-parsing with `shodan parse`.

**Default behavior** (`shodan search '<query>'`): prints the first page (~100 results) as `IP  port  hostnames…` lines. Use `--fields` to choose columns, `--limit` to page further (costs credits), or `download` to capture everything to a file.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `shodan <subcommand> [options] [args]`. For parsing, prefer `download` → `parse --fields … ` or `search --fields … --separator`.
- **Privileges:** none (no root). Requires a valid API key via `shodan init`; without it every call errors.
- **Passive by default:** `host`, `search`, `count`, `download`, `stats`, `domain` send nothing to the target — safe in the recon phase. **`scan submit` is active** (Shodan scans on your behalf) and costs scan credits — gate it like any active scan.
- **Timeouts:** single `host`/`count` ~1–5s; `search` per page ~2–10s; `download` of large result sets can run minutes (rate-limited to ~1 page/sec). Bound `download` with `--limit`.
- **Exit codes:** `0` on success; non-zero on API error (invalid key, out of credits, rate limit, membership-only filter). Errors print to stderr.
- **Nothing found vs failure:** `host` on an un-indexed IP returns an error like "No information available" — that means Shodan hasn't scanned it, **not** that the host is down. An empty `search`/`count` of `0` with exit `0` = legitimately no matches.
- **Credits matter:** check `shodan info` before bulk work; the free tier caps results and blocks filters like `vuln:`. The first search page is usually free; paging and `download` spend credits.
- **Cleanup:** writes only the `.json.gz` files you ask for and the local API-key config. No target-side state. Delete download files when done.
- **Chain output to:** nmap / nuclei (actively verify the ports/CVEs Shodan reports), amass/sublist3r (combine with `shodan domain` subdomains), Metasploit (exploit the indexed service), httpx (probe the web hosts).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| First-time setup | `shodan init <APIKEY>` |
| Everything Shodan knows about one IP | `shodan host <ip>` |
| Historical banners for an IP | `shodan host --history <ip>` |
| Search the index | `shodan search '<query>'` |
| Pick output columns | `shodan search --fields ip_str,port,org,hostnames '<query>'` |
| Count matches (cheap, no result pull) | `shodan count '<query>'` |
| Bulk save all results to a file | `shodan download <outfile> '<query>'` |
| Re-parse a saved download | `shodan parse --fields ip_str,port <outfile>.json.gz` |
| Breakdown by facet (top ports/orgs/countries) | `shodan stats --facets port,org '<query>'` |
| Subdomains + DNS for a domain | `shodan domain <domain>` |
| Check remaining credits / plan | `shodan info` |
| Your current public IP | `shodan myip` |
| Actively scan an IP (sends packets, costs credits) | `shodan scan submit <ip>` |

---

## Core Subcommands

| Subcommand | Purpose |
|------------|---------|
| `init <key>` | Store the API key locally (run once) |
| `host <ip>` | All indexed data for one IP — ports, services, banners, vulns, location |
| `search '<query>'` | Search the Shodan index; `--fields`, `--limit`, `--separator`, `--save` |
| `count '<query>'` | Number of matching hosts only — does not pull/charge for results |
| `download <file> '<query>'` | Save matching results to `<file>.json.gz` for offline parsing |
| `parse <file.json.gz>` | Extract fields from a saved download; `--fields`, `--separator`, `--filters` |
| `stats --facets <f> '<query>'` | Aggregate breakdown (e.g. top ports, orgs, countries) for a query |
| `domain <domain>` | DNS/subdomain + indexed-host info for a domain |
| `info` | Account plan and remaining query/scan credits |
| `myip` | Your external IP as seen by Shodan |
| `scan submit <ip>` | **Active** — request Shodan scan a target (costs scan credits) |
| `scan status <id>` | Status of a submitted scan |
| `alert` | Manage network monitoring alerts |
| `honeyscore <ip>` | Probability (0–1.0) that an IP is a honeypot |
| `convert <in> <fmt>` | Convert a download to `csv`, `kml`, `geo.json`, `images` |

> Confirm exact subcommands/flags on the installed version with `shodan --help` and `shodan <subcommand> --help`.

---

## Search Filters

Combine free text with `filter:value`. Some filters (notably `vuln:`) require a paid membership.

| Filter | Matches |
|--------|---------|
| `port:443` | Hosts with that port open |
| `hostname:target.com` | Banner hostname contains string |
| `net:192.0.2.0/24` | IP range / CIDR |
| `country:US` | Two-letter country code |
| `city:"New York"` | City |
| `org:"Target Corp"` | Owning organization |
| `asn:AS13335` | Autonomous system |
| `product:Apache` | Detected product |
| `version:2.4.49` | Product version |
| `os:Windows` | Operating system |
| `vuln:CVE-2021-44228` | Hosts flagged for a CVE (membership required) |
| `ssl:"Target"` / `ssl.cert.subject.cn:target.com` | TLS certificate fields |
| `http.title:"Login"` | HTTP page title |
| `has_screenshot:true` | Hosts with a captured screenshot |

Useful `--fields` values: `ip_str`, `port`, `org`, `hostnames`, `product`, `version`, `os`, `transport`, `location.country_code`, `data`.

---

## Common Commands

```bash
# One-time: store the API key
shodan init <APIKEY>

# Check plan and remaining credits before bulk work
shodan info

# Full intelligence on a single IP (passive)
shodan host 4.210.156.184

# With historical records
shodan host --history 4.210.156.184

# Targeted search with chosen columns
shodan search --fields ip_str,port,org,hostnames 'apache port:80 country:US'

# Cheap reconnaissance: just how many match
shodan count 'product:nginx country:DE'

# Hosts flagged vulnerable to Log4Shell (membership)
shodan search --fields ip_str,port,org 'vuln:CVE-2021-44228 org:"Target Corp"'

# Aggregate view: top ports/orgs for a query
shodan stats --facets port,org 'apache country:US'

# Subdomains + indexed hosts for a domain
shodan domain target.com

# Bulk capture to a file, capped, then parse offline
shodan download results --limit 1000 'org:"Target Corp"'
shodan parse --fields ip_str,port,org results.json.gz

# Convert a download to CSV for reporting
shodan convert results.json.gz csv

# Chain: pull Shodan IPs, then actively verify with nmap
shodan search --fields ip_str 'org:"Target Corp" port:443' > ips.txt
nmap -sV -iL ips.txt -oA shodan_verify
```

---

## Caveats

- **Authorization / scope.** Passive lookups are low-risk, but acting on the results (scanning, exploiting) is in-scope only for authorized targets. `shodan scan submit` actively scans and must be treated like any active engagement step.
- **Data can be stale.** Shodan banners reflect when its scanners last saw the host — ports/versions/CVEs may have changed. Always verify live before relying on them.
- **"No information available" ≠ host down.** It means Shodan hasn't indexed that IP, not that nothing is running. Confirm with an active scan.
- **Credits and tiers.** Free/low tiers cap results and disable filters like `vuln:`. Check `shodan info`; paging and `download` consume query credits, `scan` consumes scan credits.
- **Membership-only filters error out.** Queries using `vuln:`, `tag:`, etc. on an unentitled key return an API error, not empty results.
- **API key is a secret.** It lives in the local config; never commit it or echo it into shared logs.

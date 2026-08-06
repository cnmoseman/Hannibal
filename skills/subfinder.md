---
name: subfinder
description: Use this skill whenever a task involves passive subdomain enumeration, subdomain discovery, mapping an organization's external footprint, finding hosts belonging to a domain, DNS asset discovery, or any use of subfinder. Trigger on phrases like "find subdomains", "enumerate subdomains", "passive subdomain discovery", "what hosts belong to", "map the attack surface", "discover assets for", "external recon", or any mention of subfinder directly — even when the user doesn't name subfinder but the task is fast passive subdomain discovery. Subfinder is the aggregator of choice: it queries DNSDumpster, SecurityTrails, VirusTotal, crt.sh and ~30 other sources in one pass.
---

# Subfinder

## What It Is

Subfinder (ProjectDiscovery) is a fast, **passive** subdomain enumeration tool. It aggregates ~30+ passive data sources — certificate transparency, passive DNS, search engines, and threat-intel APIs (including DNSDumpster, SecurityTrails, VirusTotal, Censys, Shodan, Chaos, crt.sh, etc.) — and merges the results into one deduplicated subdomain list. It does **not** brute-force or send DNS to the target by default; it only queries third-party sources, so it leaves no footprint on the target.

**Check installed:** `subfinder -version` (or `which subfinder`)
**No root required.** Passive by default — never contacts the target. (`-active` only filters results by resolving them, still no brute-force.)

---

## How It Works

1. **Source query** — fans out to every configured passive source for names tied to the domain. Keyless sources work out of the box; keyed sources (SecurityTrails, VirusTotal, Censys, Shodan, Chaos, BinaryEdge, …) need API keys in the config.
2. **Aggregation + dedupe** — merges all source results into a unique subdomain set.
3. **(Optional) resolution** — `-active` resolves the discovered names and keeps only live ones; `-ip` appends resolved IPs. Default mode does neither (pure passive list).
4. **Output** — newline list (default), or JSON-lines (`-oJ`) with the source that found each name.

**Default behavior** (`subfinder -d <domain>`): queries the default source set and prints unique subdomains. Add `-all` to enable every source (slower, more coverage), `-silent` to print only results (no banner/log), `-recursive` for sources that support deeper enumeration.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `subfinder -d <domain> -all -silent -oJ <file>`
- **Privileges:** none. Passive; safe in the OSINT/recon phase (no target contact).
- **Used in the passive OSINT scan** via `src/osint/passive.py::subfinder_scan()` — runs `subfinder -d <domain> -silent -all -json`, filters to in-scope hostnames, and merges results into the Subdomains section + DNS map. Degrades gracefully (`installed: false`) if the binary is missing.
- **Always parse `-oJ` / `-json`** (JSON-lines, one object per host) rather than scraping stdout; use `-silent` so only data prints.
- **Timeouts:** keyless run ~5–30s; `-all` with keyed sources 30s–2 min. Cap with `-timeout <sec>` and a subprocess timeout to prevent agent hang.
- **Exit codes:** `0` = success (even with zero results); non-zero = error (bad flag, config). Zero results + exit 0 = legitimately nothing found, not a failure.
- **API keys are decisive.** Keyless, subfinder finds a fraction of what it can. Keys (SecurityTrails especially, plus VirusTotal/Censys/Shodan/Chaos) live in `$HOME/.config/subfinder/provider-config.yaml`. With keys it approaches DNSDumpster-level coverage.
- **Chain output to:** httpx (find live web hosts), nuclei (vuln scan), nmap (scan resolved IPs), gowitness (screenshot), dnsx (resolve/validate).

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Fast passive subdomains | `subfinder -d <domain> -silent` |
| Maximum coverage (all sources) | `subfinder -d <domain> -all -silent` |
| Subdomains with resolved IPs | add `-ip` (implies resolution) |
| Only live/resolving subdomains | add `-active` |
| Show which source found each name | add `-cs` (collect sources) or use `-oJ` |
| Machine-readable output | `-oJ <file>` (JSON-lines) |
| Many domains | `subfinder -dL <domains.txt> -all -silent -o <out>` |
| Bound runtime | add `-timeout <sec>` and `-max-time <min>` |
| List available sources | `subfinder -ls` |

---

## Common Commands

```bash
# Passive, all sources, results only
subfinder -d acme.com -all -silent -o subs.txt

# JSON-lines for parsing (host + source per line)
subfinder -d acme.com -all -silent -oJ acme.json

# Only subdomains that currently resolve, with their IPs
subfinder -d acme.com -all -active -ip -o live_subs.txt

# Many domains at once
subfinder -dL scope.txt -all -silent -o all_subs.txt

# List the sources subfinder will query
subfinder -ls

# Chain: subfinder -> live web hosts -> nuclei
subfinder -d acme.com -all -silent | httpx-toolkit -silent > live.txt
nuclei -l live.txt -o findings.txt
```

---

## Output Parsing

**JSON-lines (`-oJ`, preferred for agents):** one JSON object per host.

```python
import json
hosts = []
with open("acme.json") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        hosts.append(obj.get("host"))   # also: obj.get("source"), obj.get("ip")
```

**Plain text (`-o`):** one subdomain per line — trivial to pipe (`cat subs.txt | httpx-toolkit -silent`).

---

## Configuration (API keys)

Keys go in `$HOME/.config/subfinder/provider-config.yaml`:

```yaml
securitytrails: ["<API_KEY>"]
virustotal: ["<API_KEY>"]
censys: ["<ID>:<SECRET>"]
shodan: ["<API_KEY>"]
chaos: ["<API_KEY>"]
```

Run `subfinder -d <domain>` once to generate the default config skeleton, then add keys. List configured/available sources with `subfinder -ls`.

---

## Caveats

- **Unauthorized recon can be out of scope/illegal.** Only enumerate domains you own or are authorized to test. (Subfinder is passive, but the subdomains it surfaces are still recon you must be authorized to perform.)
- **Passive ≠ validated.** Default output is names from third parties that may be dead — resolve (`-active`/`-ip` or pipe to dnsx/httpx) before acting on them.
- **API keys are decisive.** Keyless coverage is a fraction of the full set; configure SecurityTrails/VirusTotal/Censys/Shodan/Chaos for real, DNSDumpster-comparable results.
- **`-all` is slower and hits rate limits.** Sources without keys (or with low limits) get throttled; for big sweeps spread runs and supply keys.
- **Wildcard DNS inflates results.** Targets with wildcard records yield many phantom names; validate suspicious bulk hits with resolution.
- **Stale data.** Passive sources lag reality — a listed host may be decommissioned, and a brand-new host may not appear yet.

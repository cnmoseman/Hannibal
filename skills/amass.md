---
name: amass
description: Use this skill whenever a task involves subdomain enumeration, attack surface mapping, asset discovery, DNS reconnaissance, finding subdomains, mapping an organization's external footprint, discovering hosts belonging to a domain, ASN/CIDR/netblock discovery, reverse WHOIS, or any use of amass. Trigger on phrases like "find subdomains", "enumerate the domain", "map the attack surface", "what hosts belong to", "discover assets for", "external recon", "DNS enumeration", "find everything owned by", or any mention of amass directly — even if the user doesn't name amass explicitly but the task is subdomain discovery or external asset enumeration.
---

# Amass

## What It Is

Amass (OWASP Amass) maps an organization's external attack surface by discovering subdomains, IP addresses, ASNs, and netblocks. It aggregates ~80 data sources (passive DNS, certificate transparency, search engines, threat-intel APIs, WHOIS) and can actively resolve, brute-force, and permute names to build the most complete view of a target's DNS footprint available in a single tool.

**Check installed:** `amass -version` (or `which amass`)
**No root required.** Amass runs unprivileged. Active mode and brute-forcing send real DNS traffic; passive mode never touches the target directly.

---

## How It Works

1. **Data-source collection** — queries passive sources (cert transparency, passive DNS, search engines, threat-intel APIs) for names tied to the domain. No packets to the target.
2. **DNS resolution** — in active mode, resolves discovered names against DNS to confirm they are live and collect IPs.
3. **Brute-forcing** — optionally guesses subdomains from a wordlist (`-brute`).
4. **Alterations / permutations** — mutates known names (e.g. `dev1`, `dev2`, `dev-api`) to find siblings.
5. **Recursion** — re-enumerates newly found subdomains for deeper names.
6. **Graph storage** — results are written to a local graph database (`-dir`) so later runs can be queried, diffed, and visualized.

**Default behavior** (`amass enum -d <domain>`): runs in normal mode — passive sources **plus** DNS resolution of what they return. Add `-passive` for zero target contact, or `-active` + `-brute` for maximum coverage.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `amass <subcommand> [options]`
- **Privileges:** none required. Runs as any user.
- **Passive vs active matters for stealth:** `-passive` = no DNS to target, safe for OSINT/recon phase. Default and `-active` send DNS queries visible in the target's DNS logs.
- **Always set** `-timeout <minutes>` on active/brute runs to prevent agent hang — amass will otherwise run until sources are exhausted.
- **Timeouts:** passive enum ~15s–2 min; active enum 2–15 min; active + brute + recursive on a large org 15 min–hours. Cap with `-timeout`.
- **Exit codes:** `0` = success (even if zero names found); non-zero = error (bad domain, config, or network).
- **Nothing found vs failure:** zero output lines with exit `0` = legitimately nothing discovered, not a failure. Use `-json` and check it parses. A config/API error prints to stderr with non-zero exit.
- **Output for parsing:** use `-json <file>` (structured, preferred) or `-o <file>` (newline-delimited subdomains, easiest to pipe).
- **API keys hugely increase results** — without keys amass still works but finds far less. Keys go in the config file (see Configuration).
- **Cleanup:** amass writes a graph DB to `-dir` (default `~/.config/amass/`). No target-side state. Delete the output dir if a clean slate is needed.
- **Chain output to:** nmap (scan the resolved IPs), httpx/httprobe (find live web hosts), nuclei (vuln scan the subdomains), gobuster/ffuf (content discovery), dnsx.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Subdomains, zero target contact | `amass enum -passive -d <domain>` |
| Standard subdomain enum (passive + resolve) | `amass enum -d <domain>` |
| Maximum coverage | `amass enum -active -brute -d <domain>` |
| Subdomains with their IPs | add `-ip` |
| Show which source found each name | add `-src` |
| Brute-force with custom wordlist | `-brute -w <wordlist>` |
| Find an org's domains/ASNs/netblocks | `amass intel -org "<Name>"` |
| Reverse-WHOIS related domains | `amass intel -whois -d <domain>` |
| Subdomains within an ASN | `amass intel -asn <number>` |
| Query previously stored results | `amass db -d <domain> -names` |
| Visualize the graph | `amass viz -d3 -d <domain>` |
| Machine-readable output | add `-json out.json` |
| Limit run time | add `-timeout <minutes>` |
| Use specific resolvers | `-rf resolvers.txt` |

---

## Subcommands

| Subcommand | Purpose |
|------------|---------|
| `enum` | Core subdomain / DNS enumeration. The one you use most. |
| `intel` | Pre-enum intelligence: discover root domains, ASNs, CIDRs, and orgs to feed into `enum`. |
| `db` | Query, list, and export results from the local graph database. |
| `viz` | Visualize stored results (D3 HTML, Graphviz DOT, Maltego). |
| `track` | Compare two enumerations of the same target to see what changed over time. |

> **Version note:** flags below target Amass v4.x. In v3 the config file is `config.ini`; v4 uses `config.yaml` + `datasources.yaml` (where keys live). Some sources/flags differ slightly between majors — confirm with `amass enum -h`.

---

## `enum` — Subdomain Enumeration

### Mode
| Flag | Description |
|------|-------------|
| (none) | Normal — passive sources **and** DNS resolution of results |
| `-passive` | Passive only — no DNS queries to the target (stealth/OSINT) |
| `-active` | Active — zone transfers + TLS cert grabbing on port 443 |
| `-brute` | Brute-force subdomains from a wordlist |
| `-norecursive` | Do not recurse into discovered subdomains |

### Target
| Flag | Description |
|------|-------------|
| `-d <domain>` | Target domain (comma-separated for multiple) |
| `-df <file>` | File of domains, one per line |
| `-nf <file>` | "Blacklist" — names in this file are excluded |
| `-exclude <sources>` | Comma-separated data sources to skip |
| `-include <sources>` | Only use these data sources |

### Brute-force & alterations
| Flag | Description |
|------|-------------|
| `-brute` | Enable brute-force |
| `-w <file>` | Brute-force wordlist |
| `-aw <file>` | Alterations wordlist (for permutations) |
| `-alts` | Enable name alterations/permutations |
| `-min-for-recursive <n>` | Only recurse after n names found in a subdomain |

### Resolution & rate
| Flag | Description |
|------|-------------|
| `-r <ips>` | Comma-separated custom DNS resolvers |
| `-rf <file>` | File of resolvers, one per line |
| `-trf <file>` | Trusted resolvers (for validation) |
| `-max-dns-queries <n>` | Cap DNS queries/sec (be polite / avoid rate limits) |
| `-timeout <minutes>` | Stop enumeration after N minutes |

### Output
| Flag | Description |
|------|-------------|
| `-o <file>` | Write discovered names to a text file (newline-delimited) |
| `-json <file>` | Structured JSON output — **agent parsing, preferred** |
| `-ip` | Show resolved IP addresses alongside names |
| `-ipv4` / `-ipv6` | Show only v4 / v6 addresses |
| `-src` | Show which data source produced each name |
| `-dir <path>` | Graph-database / output directory (default `~/.config/amass`) |
| `-config <file>` | Path to config file (API keys, scope, settings) |
| `-list` | List all available data sources and exit |
| `-v` | Verbose — show data-source activity |

---

## `intel` — Pre-Enumeration Intelligence

Find the root domains, ASNs, and netblocks belonging to an organization **before** you enumerate subdomains.

| Flag | Description |
|------|-------------|
| `-d <domain>` | Seed domain |
| `-org <name>` | Search for an organization by name (ASN/netblock lookup) |
| `-asn <n>` | Find domains within an ASN |
| `-cidr <CIDR>` | Find domains within a netblock |
| `-addr <IP/range>` | Find domains tied to IP addresses |
| `-whois` | Reverse-WHOIS: find domains sharing registration details |
| `-active` | Pull TLS certs from live hosts for more org domains |
| `-ip` / `-ipv4` / `-ipv6` | Include resolved addresses |
| `-o <file>` | Output file |

```bash
amass intel -org "Acme Corporation"          # ASNs/netblocks for the org
amass intel -asn 13335                         # domains in an ASN
amass intel -whois -d acme.com                 # reverse-WHOIS related domains
amass intel -cidr 192.0.2.0/24                 # domains in a netblock
```

---

## `db` — Query Stored Results

Every enumeration is saved to the graph DB; query it without re-scanning.

| Flag | Description |
|------|-------------|
| `-list` | List all stored enumerations |
| `-d <domain>` | Show results for a domain |
| `-names` | Print only discovered names |
| `-show` | Show full enumeration details |
| `-ip` / `-src` | Include IPs / sources in the output |
| `-dir <path>` | Graph-database directory to read from |

```bash
amass db -list                                 # what's been enumerated
amass db -d acme.com -names                    # dump stored subdomains
amass db -d acme.com -show -ip -src            # full detail with IPs + sources
```

---

## `viz` — Visualization

| Flag | Description |
|------|-------------|
| `-d3` | Interactive D3.js HTML graph |
| `-dot` | Graphviz DOT file |
| `-maltego` | Maltego CSV |
| `-d <domain>` | Domain to visualize |
| `-dir <path>` | Source graph database |
| `-o <file>` | Output file |

```bash
amass viz -d3 -d acme.com -o graph.html        # open in a browser
```

---

## Configuration & API Keys

API keys dramatically increase coverage. Without them amass works but finds far fewer assets.

- **v4 config:** `~/.config/amass/config.yaml` plus `~/.config/amass/datasources.yaml` (where keys live).
- **v3 config:** `~/.config/amass/config.ini`.
- Pass an explicit path with `-config <file>`.

**High-value sources to add keys for:** SecurityTrails, Shodan, Censys, VirusTotal, PassiveTotal, BinaryEdge, Spyse, FOFA, Hunter.

```yaml
# datasources.yaml (v4) — excerpt
datasources:
  - name: SecurityTrails
    creds:
      account:
        apikey: YOUR_KEY_HERE
```

List exactly which sources are active for a run:
```bash
amass enum -list                               # all known sources
amass enum -d acme.com -src                    # sources that produced each result
```

---

## Stealth & Rate Control

For authorized OSINT/recon where you must stay quiet or avoid source rate limits.

| Flag | Description |
|------|-------------|
| `-passive` | Never sends DNS to the target — purely third-party sources |
| `-max-dns-queries <n>` | Throttle outbound DNS to N/sec |
| `-r` / `-rf` | Route resolution through chosen resolvers (e.g. public DoH-backed) |
| `-exclude <sources>` | Drop noisy or attributable sources |
| `-timeout <minutes>` | Bound total runtime |

> `-passive` discovers names but does **not** confirm they resolve. Follow up with a resolver (active enum, `dnsx`, or `massdns`) to validate live hosts.

---

## Common Commands

```bash
# Passive — zero contact with target, fast OSINT
amass enum -passive -d acme.com -o subs.txt

# Standard enum with IPs and sources, JSON for parsing
amass enum -d acme.com -ip -src -json acme.json

# Maximum coverage — active, brute-force, custom wordlist
amass enum -active -brute -w /usr/share/wordlists/subdomains.txt -d acme.com -o subs.txt

# Bound the runtime and throttle DNS (polite)
amass enum -d acme.com -timeout 10 -max-dns-queries 50 -o subs.txt

# Multiple domains from a file
amass enum -df scope.txt -o all_subs.txt

# Org-level discovery, then feed roots into enum
amass intel -org "Acme Corporation" -o roots.txt
amass enum -df roots.txt -active -o subs.txt

# Reverse-WHOIS to expand scope
amass intel -whois -d acme.com

# Query results already stored — no rescan
amass db -d acme.com -names

# Visualize the discovered graph
amass viz -d3 -d acme.com -o acme_graph.html

# Chain: amass -> live web hosts -> nuclei
amass enum -passive -d acme.com -o subs.txt
cat subs.txt | httpx-toolkit -silent > live.txt
nuclei -l live.txt -o findings.txt

# Chain: resolve amass output and scan the IPs with nmap
amass enum -d acme.com -ip -o subs.txt
awk '{print $2}' subs.txt | sort -u > ips.txt
nmap -sV -iL ips.txt -oA amass_nmap
```

---

## Output Parsing

**JSON (preferred for agents):** with `-json`, each discovered name is a JSON object.

```python
import json
with open('acme.json') as f:
    data = f.read().strip()
# v4 emits a JSON array; older builds emit JSON-lines — handle both
records = json.loads(data) if data.startswith('[') else [json.loads(l) for l in data.splitlines() if l]
for r in records:
    name = r.get('name')
    addrs = [a.get('ip') for a in r.get('addresses', [])]
    print(name, addrs)
```

**Plain text (`-o`):** one subdomain per line — trivial to pipe:
```bash
amass enum -passive -d acme.com -o subs.txt
wc -l subs.txt                                 # count
cat subs.txt | httpx-toolkit -silent                   # which are live web hosts
```

---

## Misc Flags

| Flag | Description |
|------|-------------|
| `-config <file>` | Use a specific config file |
| `-dir <path>` | Set the graph-database / output directory |
| `-list` | List available data sources and exit |
| `-v` / `-vv` | Verbose / very verbose source activity |
| `-version` | Print amass version |
| `-h` / `-help` | Print help for a subcommand |

---

## Caveats

- **Unauthorized recon can be illegal / out of scope.** Only enumerate domains you own or are authorized to test. Active mode and brute-forcing generate DNS traffic attributable to you.
- **Passive ≠ validated.** `-passive` returns names from third parties without confirming they resolve — many may be dead. Resolve before acting on them.
- **API keys are decisive.** Without keys amass finds a fraction of the assets; configure SecurityTrails/Shodan/Censys/VirusTotal for real coverage.
- **It can be slow and heavy.** Active + brute + recursive on a large org runs for a long time and uses significant bandwidth/DNS — always bound with `-timeout` and `-max-dns-queries`.
- **Results are cached in the graph DB.** Re-running may surface stale entries; use `amass db` to inspect or point `-dir` at a fresh directory for a clean run.
- **Wildcard DNS inflates results.** Targets with wildcard records can yield many false subdomains; amass attempts wildcard detection but verify suspicious bulk hits.
- **Flag/config drift between v3 and v4.** Confirm syntax with `amass enum -h` on the installed version; config moved from `config.ini` to `config.yaml`/`datasources.yaml` in v4.
- **Rate limits.** Hammering data sources without keys (or with low limits) gets you throttled or temporarily blocked — throttle and spread runs.

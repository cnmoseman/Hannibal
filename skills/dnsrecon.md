---
name: dnsrecon
description: Use this skill whenever a task involves DNS enumeration, DNS reconnaissance, zone transfer attempts (AXFR), subdomain brute-forcing, resolving DNS records (A, AAAA, MX, NS, SOA, TXT, SRV), reverse DNS / PTR sweeps of an IP range, cache snooping, DNSSEC zone walking (NSEC/NSEC3), Google/Bing/Yandex subdomain harvesting, or any use of dnsrecon. Trigger on phrases like "enumerate DNS", "do a zone transfer", "find subdomains via brute force", "look up the DNS records for", "reverse lookup this subnet", "what name servers does X use", "DNS recon", or any mention of dnsrecon directly — even if the user doesn't name dnsrecon explicitly but the task is DNS record discovery or DNS-based asset enumeration.
---

# Dnsrecon

## What It Is

dnsrecon is a Python DNS enumeration tool that queries standard records, attempts zone transfers, brute-forces subdomains from a wordlist, walks DNSSEC-signed zones, performs reverse PTR sweeps over a CIDR, and harvests names from search engines. It is a fast, scriptable first step for mapping a target's DNS footprint.

**Check installed:** `dnsrecon --version` (or `which dnsrecon`)
**No root required.** dnsrecon only sends normal DNS queries from an unprivileged user. It contacts the target's (or a chosen) name servers — brute-force and AXFR are noticeable in DNS logs; passive engine harvesting (`goo`/`bing`/`yand`) does not touch the target.

---

## How It Works

1. **Resolver selection** — uses the system resolver by default, or a name server you pass with `-n`.
2. **Standard enumeration** (`-t std`) — pulls SOA, NS, A, AAAA, MX, TXT, SPF and SRV records for the domain.
3. **Zone transfer** (`-t axfr`) — tries an AXFR against every NS found; on success dumps the entire zone.
4. **Brute-force** (`-t brt -D <wordlist>`) — prepends each wordlist entry to the domain and resolves it.
5. **Reverse lookup** (`-r <CIDR>`) — issues PTR queries across an IP range/network.
6. **Other engines** — SRV service records (`-t srv`), DNSSEC zone walk (`-t zonewalk`), cache snoop (`-t snoop`), search-engine scraping (`-t goo`, `-t bing`, `-t yand`, `-t crt`).
7. **Output** — prints tab/columnar records to stdout; optionally writes CSV (`-c`), JSON (`-j`), XML (`-x`), or SQLite (`--db`).

**Default behavior** (`dnsrecon -d <domain>` with no `-t`): runs the **std** enumeration — SOA, NS, MX, A/AAAA, TXT/SPF and an automatic AXFR attempt against discovered name servers.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `dnsrecon -d <domain> [options]` or `dnsrecon -r <cidr>` for reverse sweeps.
- **Privileges:** none required. Runs as any user.
- **Timeouts:** std enum ~5–30s; AXFR a few seconds per NS; reverse `/24` ~10–60s; brute-force depends on wordlist size and `--threads` (a 5k list ≈ 1–3 min, a 1M list can run 10+ min — always bound it). DNSSEC zonewalk on a large zone can be slow.
- **Exit codes:** `0` on a completed run (even when nothing resolves); non-zero on argument/resolver errors. Don't treat "no records" as a crash.
- **Nothing-found vs failure:** an empty/short result set with exit `0` means the records simply don't exist or AXFR was refused — this is the normal case on hardened targets, not a tool failure. A real failure prints a traceback or resolver error to stderr.
- **Always set** `--lifetime` (per-query timeout) and a capped wordlist on brute runs so a slow resolver can't hang the agent.
- **Cleanup:** none. dnsrecon leaves no state on the target; locally it only writes the output file you asked for.
- **Chain output to:** amass / subfinder (cross-check subdomains), nmap (scan the resolved IPs), httpx (find live web hosts among discovered names), nikto/nuclei (probe the hosts), enum4linux (if internal SMB hosts surface via PTR).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Standard record dump (A, MX, NS, SOA, TXT) | `dnsrecon -d <domain>` |
| Attempt a zone transfer | `dnsrecon -d <domain> -t axfr` |
| Brute-force subdomains | `dnsrecon -d <domain> -t brt -D <wordlist>` |
| Reverse PTR sweep of a network | `dnsrecon -r <CIDR>` |
| SRV service records | `dnsrecon -d <domain> -t srv` |
| Walk a DNSSEC (NSEC) zone | `dnsrecon -d <domain> -t zonewalk` |
| Harvest names from search engines | `dnsrecon -d <domain> -t goo,bing,yand` |
| Crt.sh certificate transparency names | `dnsrecon -d <domain> -t crt` |
| Cache snoop a resolver | `dnsrecon -t snoop -n <ns> -D <wordlist>` |
| Run several engines at once | `dnsrecon -d <domain> -t std,axfr,brt,srv` |
| Query a specific name server | add `-n <nameserver>` |
| Save machine-readable output | add `-j out.json` or `-c out.csv` |

---

## Enumeration Types (`-t`)

Pass one or a comma-separated list.

| Type | What it does |
|------|--------------|
| `std` | SOA, NS, A, AAAA, MX, TXT/SPF, SRV — the default |
| `axfr` | Attempt zone transfer against every authoritative NS |
| `brt` | Brute-force subdomains from `-D <wordlist>` |
| `rvl` | Reverse lookup of IP range given with `-r` |
| `srv` | Common SRV service records (LDAP, Kerberos, SIP, etc.) |
| `zonewalk` | Enumerate a DNSSEC NSEC-signed zone by walking it |
| `snoop` | DNS cache snooping (needs `-n <ns>` and `-D <wordlist>`) |
| `goo` | Scrape Google for subdomains |
| `bing` | Scrape Bing for subdomains |
| `yand` | Scrape Yandex for subdomains |
| `crt` | Pull names from crt.sh certificate transparency |
| `tld` | TLD expansion — try the name across many TLDs |

> Confirm the exact set on your build with `dnsrecon --help` — engine names occasionally change between releases.

---

## Options Reference

| Flag | Description |
|------|-------------|
| `-d <domain>` | Target domain |
| `-t <types>` | Comma-separated enumeration type(s) (see table above) |
| `-D <wordlist>` | Wordlist for `brt` / `snoop` |
| `-r <CIDR>` | IP range for reverse lookups (e.g. `192.168.1.0/24` or `10.0.0.1-10.0.0.50`) — a **range/CIDR**, not a single IP, not a name server |
| `-n <nameserver>` | Use this name server for queries |
| `-a` | Perform AXFR with standard enumeration |
| `-s` | Reverse lookup of SPF range IPs during std enum |
| `-g` | Google enumeration with standard enum |
| `-b` | Bing enumeration with standard enum |
| `-y` | Yandex enumeration with standard enum |
| `-k` | crt.sh enumeration with standard enum |
| `-w` | Deep whois (more thorough reverse lookups) |
| `-z` | DNSSEC zone walk with standard enum |
| `--threads <n>` | Number of concurrent threads (brute/reverse) |
| `--lifetime <sec>` | Per-query timeout |
| `--iw` | Continue brute-forcing even on wildcard domains |
| `-f` | Filter out brute-force results that match a wildcard record |
| `-c <file>` | Write CSV output |
| `-j <file>` | Write JSON output |
| `-x <file>` | Write XML output |
| `--db <file>` | Write results to a SQLite database |
| `-V` | Verbose |

---

## Wordlists

dnsrecon ships no wordlist of its own for `brt` — point `-D` at one already on the box:

| Path | Notes |
|------|-------|
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` | Good default — fast, high hit rate |
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt` | Larger, slower, more coverage |
| `/usr/share/seclists/Discovery/DNS/dns-Jhaddix.txt` | Big comprehensive list |
| `/usr/share/dnsrecon/namelist.txt` | Small built-in list shipped with the package (path varies) |

Start small (top-5000), expand only if results justify it.

---

## Output Formats

| Flag | Format | Use |
|------|--------|-----|
| (stdout) | Columnar text | Quick human read |
| `-c <file>` | CSV | Spreadsheet / awk pipelines |
| `-j <file>` | JSON | **Agent parsing — preferred** |
| `-x <file>` | XML | Interop with other tooling |
| `--db <file>` | SQLite | Persist + query later |

**Parse JSON output (Python):**
```python
import json
with open('dns.json') as f:
    records = json.load(f)
for r in records:
    # records include a 'type' (A, MX, NS, PTR, ...) and name/address fields
    if r.get('type') == 'A':
        print(r.get('name'), r.get('address'))
```

---

## Common Commands

```bash
# Standard record enumeration (default engine)
dnsrecon -d target.com

# Zone transfer attempt against all name servers
dnsrecon -d target.com -t axfr

# Subdomain brute-force with a SecLists wordlist, JSON out
dnsrecon -d target.com -t brt \
  -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -j subs.json

# Reverse PTR sweep of an internal /24
dnsrecon -r 192.168.1.0/24

# SRV service-record discovery (LDAP, Kerberos, SIP)
dnsrecon -d target.com -t srv

# DNSSEC NSEC zone walk
dnsrecon -d target.com -t zonewalk

# Harvest names from search engines + crt.sh (no target contact)
dnsrecon -d target.com -t goo,bing,yand,crt -j passive.json

# Query a specific name server
dnsrecon -d target.com -t axfr -n ns1.target.com

# Several engines in one run, save CSV
dnsrecon -d target.com -t std,axfr,brt,srv \
  -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -c results.csv

# Bound a brute-force run (threads + per-query timeout)
dnsrecon -d target.com -t brt -D wordlist.txt --threads 20 --lifetime 3

# Chain: feed resolved A records into nmap
dnsrecon -d target.com -t std,brt -D wordlist.txt -j dns.json
# (parse dns.json for A-record addresses, then) nmap -sV -iL ips.txt -oA dns_scan
```

---

## Caveats

- **Unauthorized DNS enumeration may be out of scope or illegal.** Only enumerate domains and IP ranges you own or are authorized to test. Brute-force and AXFR attempts appear in the target's DNS query logs.
- **AXFR almost always fails** on properly configured servers — a refused transfer is expected, not a tool error. A success is a serious finding (full zone disclosure).
- **`-r` expects a CIDR/range, not a single IP and not a name server.** Use `-n` to choose the name server. Don't pass one host to `-r`.
- **Wildcard DNS inflates brute-force results** — every guess "resolves." Use `-f` to filter wildcard matches, or `--iw` only when you deliberately want to push through a wildcard.
- **No built-in brute wordlist** — `-t brt` requires `-D <wordlist>`; point it at SecLists or the packaged namelist.
- **Search-engine engines (`goo`/`bing`/`yand`) are rate-limited** and can return partial results or get throttled; treat them as supplementary.
- **Confirm engine/flag names with `dnsrecon --help`** on the installed build before relying on a less-common `-t` type.

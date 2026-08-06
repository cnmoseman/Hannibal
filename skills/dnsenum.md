---
name: dnsenum
description: Use this skill whenever a task involves DNS enumeration, attempting a DNS zone transfer (AXFR), retrieving NS/MX/A/records, brute-forcing subdomains from a wordlist, reverse-DNS lookups across a netblock, scraping Google for subdomains, mapping a domain's DNS, "enumerate DNS for", "try a zone transfer", "find subdomains via DNS", "dump the DNS zone", or any use of dnsenum. Trigger on phrases like "enumerate the DNS", "attempt a zone transfer on this domain", "brute force subdomains", "get the MX and NS records", "reverse lookup this range", or any mention of dnsenum directly — even without the name when the task is DNS reconnaissance, zone-transfer testing, or DNS-based subdomain discovery.
---

# dnsenum

## What It Is

dnsenum is a Perl-based DNS enumeration tool that gathers as much DNS information about a domain as possible: host/NS/MX/A records, attempts a zone transfer (AXFR) on each nameserver, brute-forces subdomains from a wordlist, optionally scrapes Google for additional names, and performs reverse lookups across discovered netblocks.

**Check installed:** `dnsenum --help` (or `which dnsenum`)
**No root required.** It issues normal DNS queries and (with `-r`) reverse lookups. The `--whois`/netblock features may need outbound WHOIS access; nothing needs privileged sockets.

---

## How It Works

1. **Host records** — resolves the domain's A record and looks up its NS and MX records.
2. **Zone transfer (AXFR)** — attempts a zone transfer against every authoritative nameserver found. Success dumps the entire zone.
3. **Google scraping** — optionally scrapes search results for additional subdomains (`-p`/`-s`).
4. **Brute-force** — guesses subdomains from a wordlist (`-f`) and resolves each.
5. **Netblock / reverse** — derives netranges (via WHOIS/`-w`) and performs reverse-DNS (`-r`) to find more hosts.
6. **Output** — prints a structured report; with `-o` writes an XML file (Grepable/`-o` format).

**Default behavior** (`dnsenum <domain>`): retrieves host/NS/MX records and attempts a zone transfer on each nameserver. Brute-forcing, Google scraping, and reverse lookups only run when their flags (or `--enum`) are supplied.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `dnsenum [options] <domain>`. Use `--nocolor` for clean, parseable logs in automation.
- **Privileges:** none.
- **Timeouts:** record lookups + AXFR attempt ~10–60s; subdomain brute-force depends on wordlist size and `--threads` (a 5k list ~1–5 min; a million-line list far longer). Google scraping can stall/get rate-limited. Bound runtime by limiting wordlist size, raising `--threads`, and setting `--timeout <sec>` (per-query). Use `-p 0 -s 0` to skip Google entirely.
- **Exit codes:** not a reliable success/failure signal — **parse the output / XML** instead.
- **Nothing-found vs failure:** "AXFR record query failed" / "Transfer failed" on every NS is the **normal, secure** result, not a tool error. `zone transfer was successful` is the critical finding. Zero brute-force hits = clean. DNS resolution errors (no NS, NXDOMAIN for the apex) = failure — verify the domain and `--dnsserver`.
- **Critical finding to flag:** a successful AXFR ("zone transfer was successful") exposes the entire internal DNS zone — report immediately and harvest every record.
- **Cleanup:** none beyond the `-o` XML file. Brute-force and reverse lookups generate visible DNS query volume against the resolver/target.
- **Chain output to:** nmap (scan discovered hosts/IPs), amass (deeper/cross-source subdomain enumeration), httpx/dirb (probe discovered web hosts), and `dig axfr @<ns> <domain>` for manual confirmation of a zone transfer.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Standard enum (records + AXFR) | `dnsenum <domain>` |
| Zone transfer attempt, no Google | `dnsenum --enum <domain> -p 0 -s 0` |
| Brute-force subdomains | `dnsenum -f <wordlist> <domain>` |
| Brute-force via a specific resolver | `dnsenum --dnsserver <ip> -f <wordlist> <domain>` |
| Fast, common defaults | `dnsenum --enum <domain>` |
| Reverse-DNS on found netblocks | add `-r` |
| Speed up brute-force | add `--threads <n>` |
| Limit Google scraping | `-p <pages> -s <subs>` (0 disables) |
| Save machine-readable output | add `-o out.xml` |
| Quiet/parseable logs | add `--nocolor` |
| Skip reverse / netblock WHOIS | omit `-r`/`-w` |
| Update brute-force progress | add `-v` (verbose) |

---

## Options Reference

### General
| Flag | Description |
|------|-------------|
| `--dnsserver <ip>` | Use this DNS server for A/NS/MX/AXFR queries |
| `--enum` | Shortcut: equivalent to `--threads 5 -s 15 -w` (common enumeration defaults) |
| `-v`, `--verbose` | Verbose progress |
| `--nocolor` | Disable ANSI color (use for parsing/logs) |
| `--timeout <sec>` | TCP/UDP per-query timeout (default 10s) |
| `--threads <n>` | Number of threads for parallel queries |
| `-o <file>`, `--output <file>` | Write results to an XML file |

### Records / zone transfer
| Flag | Description |
|------|-------------|
| (default) | Retrieves NS, MX, A, and attempts AXFR on each nameserver |
| `--noreverse` | Skip the reverse-lookup stage |
| `--private` | Show and save private (RFC1918) IPs in `<domain>_ips.txt` |
| `--subfile <file>` | Write all valid subdomains found to this file |

### Subdomain brute-force
| Flag | Description |
|------|-------------|
| `-f <file>`, `--file <file>` | Wordlist of subdomains to brute-force |
| `-u <type>`, `--update <type>` | Update the brute-force wordlist with found subdomains (`a`/`g`/`r`/`z`) |
| `-r`, `--recursion` | Recursively brute-force subdomains of found subdomains |

### Google scraping
| Flag | Description |
|------|-------------|
| `-p <n>`, `--pages <n>` | Number of Google search pages to scrape (0 = disable) |
| `-s <n>`, `--scrap <n>` | Max subdomains to scrape from Google (0 = disable) |

### Reverse lookup / WHOIS netblocks
| Flag | Description |
|------|-------------|
| `-w`, `--whois` | Perform WHOIS queries on class-C netranges (can be slow) |
| `-r`, `--recursion` | (with reverse stage) recurse on subdomains |
| `-e <range>`, `--exclude <range>` | Exclude PTR records matching this regex from reverse results |
| `-d <sec>`, `--delay <sec>` | Delay between WHOIS netrange requests |

> Some flag letters overlap between versions/builds — confirm with `dnsenum --help` on the installed version before relying on a less-common option.

---

## Wordlists

| Path | Use |
|------|-----|
| `/usr/share/dnsenum/dns.txt` | dnsenum's bundled default subdomain list (small) |
| `/usr/share/wordlists/dnsmap.txt` | dnsmap list, commonly present |
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` | SecLists top-5000 (good balance) |
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt` | SecLists large list (slower, deeper) |

Pick list size to fit your time budget; pair larger lists with more `--threads`.

---

## Common Commands

```bash
# Standard enumeration: records + zone-transfer attempt
dnsenum target.local

# Zone transfer attempt only, no Google scraping
dnsenum --enum target.local -p 0 -s 0

# Subdomain brute-force against a specific internal resolver
dnsenum --dnsserver 192.168.1.1 -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt target.local

# Fast brute-force with more threads, parseable output
dnsenum --nocolor --threads 20 -f /usr/share/dnsenum/dns.txt target.local

# Full run: brute-force + reverse lookups + XML output
dnsenum -f /usr/share/wordlists/dnsmap.txt -r -o dnsenum.xml target.local

# Common-defaults shortcut
dnsenum --enum target.local

# Skip reverse/netblock stages for speed
dnsenum -f wordlist.txt --noreverse target.local

# Manual confirmation of a zone transfer (chain after a positive AXFR)
dig axfr @ns1.target.local target.local

# Confirm exact flags on the installed build
dnsenum --help
```

---

## Caveats

- **Authorization is mandatory.** Brute-forcing subdomains and reverse-scanning netblocks generate DNS traffic attributable to you — only enumerate domains/ranges you own or are authorized to test.
- **A successful AXFR is a critical finding.** `zone transfer was successful` means the nameserver hands out the entire zone to anyone — report it; failures on all nameservers are the normal, secure outcome (not a tool error).
- **Google scraping is fragile.** It is frequently rate-limited or blocked and can stall a run — disable with `-p 0 -s 0` when you need deterministic, fast results.
- **WHOIS/reverse stages are slow.** `-w` and reverse lookups over class-C ranges add significant time; skip with `--noreverse` if you only need forward enumeration.
- **Exit code is unreliable** — parse stdout or the `-o` XML to decide what was found.
- **Coverage is narrower than amass.** dnsenum is great for zone transfers and quick brute-forcing; for broad multi-source subdomain discovery, also run **amass**. For more flexible scripting, `dnsrecon` is a common alternative.
- If an option behaves unexpectedly, confirm with `dnsenum --help` (flag letters vary slightly across versions).

---
name: dmitry
description: Use this skill whenever a task involves quick passive/active reconnaissance on a host or domain, WHOIS lookups, subdomain discovery, email harvesting, Netcraft host/uptime info, a basic TCP port scan, banner grabbing, "gather info on this domain", "whois this", "find subdomains and emails", "quick recon", initial footprinting, or any use of dmitry. Trigger on phrases like "do recon on example.com", "whois lookup", "harvest emails for this domain", "find subdomains", "quick port scan and info gathering", or any mention of dmitry directly — even without the name when the task is fast one-shot information gathering / footprinting of a target host or domain.
---

# DMitry

## What It Is

DMitry (Deep Magic Information Gathering Tool) is a compact CLI recon tool that gathers information about a host or domain in one pass: WHOIS (host and IP), Netcraft data, subdomain discovery, email harvesting, a basic TCP port scan, and optional banner grabbing.

**Check installed:** `dmitry` (run with no args to print usage/version)
**No root required.** Its port scan is a plain TCP connect scan, so it works as an unprivileged user. Network egress to the target and to public sources (WHOIS, Netcraft, search engines) is needed.

---

## How It Works

1. **Target** — you give a single host or domain (and a set of action flags).
2. **Passive lookups** — runs WHOIS and optional Netcraft queries; scrapes search results for subdomains and email addresses tied to the domain.
3. **Active probing** — if requested, performs a TCP connect port scan against the host and can read banners from open ports.
4. **Aggregation** — prints everything to stdout in the order the flags imply.
5. **Output** — with `-o <file>` the full report is also written to a text file.

**Default behavior** (`dmitry <host>` with no action flags): performs a basic host lookup. You must add flags (`-w -n -s -e -p` …) to enable the individual gathering modules — nothing heavy runs unless asked. Flags can be bundled (e.g. `-winsepo`).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `dmitry [flags] <host>`. Flags can be combined into one token; when using `-o`, the filename is the argument that follows the `o`.
- **Privileges:** none — TCP connect scan only.
- **Stealth note:** `-w/-i/-n/-s/-e` are largely passive (third-party sources); `-p/-b` send real packets to the target (active) and show in its logs.
- **Timeouts:** passive lookups ~5–30s each; the port scan is slow and serial (no parallelism) — a wide range can take many minutes. Budget 1–5 min typical; cap with `-t <seconds>` (per-port TCP timeout) and avoid scanning huge ranges (use nmap for that).
- **Exit codes:** not reliable for success/failure semantics — **parse stdout / the `-o` file** to determine what was found.
- **Nothing-found vs failure:** empty subdomain/email sections = nothing discovered from the sources (clean result). Network/DNS resolution errors print messages — treat those as failure and verify the host resolves.
- **Cleanup:** none beyond the `-o` output file. Active scan leaves connection entries in target logs.
- **Chain output to:** nmap (proper/faster/wider port + service scan of the host), amass/dnsenum (deeper subdomain enumeration), theHarvester (broader email/OSINT), whois/dig for follow-up, and any web tools (dirb/nikto) against discovered web hosts.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Everything, saved to file | `dmitry -winsepo out.txt <host>` |
| WHOIS on a domain | `dmitry -w <domain>` |
| WHOIS on an IP | `dmitry -i <ip>` |
| Netcraft info | `dmitry -n <host>` |
| Subdomain search | `dmitry -s <domain>` |
| Email harvesting | `dmitry -e <domain>` |
| Basic TCP port scan | `dmitry -p <host>` |
| Port scan + banners | `dmitry -pb <host>` |
| Subdomains + port scan | `dmitry -sp <host>` |
| Limit displayed open ports | add `-f` (show filtered/all reported) |
| Set per-port timeout | add `-t <seconds>` |
| Save any run to a file | add `-o <file>` |

---

## Flags Reference

| Flag | Description |
|------|-------------|
| `-o <file>` | Write the report to a text file (otherwise stdout only) |
| `-i` | Perform a WHOIS lookup on the **IP** address of the host |
| `-w` | Perform a WHOIS lookup on the **domain** name |
| `-n` | Retrieve Netcraft.com data (hosting history, uptime, server) |
| `-s` | Search for possible **subdomains** |
| `-e` | Search for possible **email** addresses |
| `-p` | Perform a TCP **port scan** on the host |
| `-f` | Read TCP ports filter — report all ports (incl. filtered) reported during scan (`-p` required) |
| `-b` | Read **banners** received from scanned ports (`-p` required) |
| `-t <0-9>` | TTL / per-port socket **timeout** in seconds for the port scan (default ~2) |

> Flags are commonly bundled, e.g. `-winsepo out.txt` = WHOIS + IP-WHOIS + Netcraft + subdomains + emails + port scan + output. Confirm exact letters with `dmitry` (no args).

---

## Module Notes

| Module | Active? | Notes |
|--------|---------|-------|
| WHOIS domain (`-w`) | Passive | Registrar, registrant, nameservers |
| WHOIS IP (`-i`) | Passive | Netblock/owner of the resolved IP |
| Netcraft (`-n`) | Passive | Third-party hosting history and server fingerprint |
| Subdomains (`-s`) | Passive | Scraped from search engines — coverage is limited vs amass/dnsenum |
| Emails (`-e`) | Passive | Scraped addresses — limited vs theHarvester |
| Port scan (`-p`) | Active | Serial TCP connect scan — basic and slow; use nmap for real scanning |
| Banners (`-b`) | Active | Reads service banners from open ports found by `-p` |

---

## Common Commands

```bash
# Full one-shot recon, saved to a file
dmitry -winsepo out.txt example.com

# WHOIS on the domain only
dmitry -w example.com

# WHOIS on an IP address
dmitry -i 192.168.1.10

# Netcraft hosting/server history
dmitry -n example.com

# Subdomain discovery only
dmitry -s example.com

# Email harvesting only
dmitry -e example.com

# Basic TCP port scan with banner grabbing
dmitry -pb example.com

# Subdomains + emails + port scan, longer per-port timeout, to file
dmitry -sep -t 5 -o recon.txt example.com

# Confirm exact flags on the installed build
dmitry
```

---

## Caveats

- **Authorization.** Passive lookups are generally low-risk, but the port scan (`-p`/`-b`) is active traffic to the target — only scan hosts you own or are authorized to test.
- **Shallow by design.** Subdomain and email modules scrape limited public sources and miss a lot — for serious enumeration use **amass**/**dnsenum** (subdomains) and **theHarvester** (emails).
- **Slow, basic port scan.** It's a serial TCP connect scan with no service/version detection — use **nmap** for anything beyond a quick check, and don't point it at large ranges.
- **Output is plain text** with no structured/JSON format — parse stdout or the `-o` file; don't rely on exit codes.
- **Source-dependent results.** Subdomain/email/Netcraft coverage depends on third-party availability and can be rate-limited or empty.
- If a flag bundle behaves unexpectedly, run `dmitry` with no arguments to print the exact supported options.

---
name: sublist3r
description: Use this skill whenever a task involves quick subdomain enumeration, finding subdomains for a domain via search engines and certificate sources, fast passive subdomain discovery, OSINT subdomain harvesting, optional DNS brute-forcing of subdomains, or any use of sublist3r. Trigger on phrases like "find subdomains", "enumerate subdomains for", "what subdomains does X have", "quick subdomain scan", "list hostnames under this domain", "passive subdomain recon", or any mention of sublist3r directly — even if the user doesn't name it, when the task is fast subdomain discovery. For deeper, source-rich, configurable enumeration prefer amass; sublist3r is the fast first pass.
---

# Sublist3r

## What It Is

Sublist3r is a fast, lightweight Python subdomain enumerator. It harvests subdomains for a domain by querying public search engines and certificate/passive-DNS sources (Google, Bing, Yahoo, Baidu, Ask, Netcraft, DNSdumpster, VirusTotal, ThreatCrowd, crt.sh/SSL, PassiveDNS), and can optionally DNS-brute-force more via its bundled subbrute engine.

**Check installed:** `sublist3r -h` (or `which sublist3r`)
**No root required, no API key.** Runs unprivileged. Passive mode never touches the target's DNS directly (only third-party sources); brute-force (`-b`) and port-check (`-p`) generate traffic to the target.

---

## How It Works

1. **Source queries** — sublist3r asks each enabled engine/source for hostnames containing the target domain. No packets to the target in this phase.
2. **Aggregate & dedupe** — results from all sources are merged and de-duplicated into a unique subdomain list.
3. **Brute-force (optional)** — with `-b`, the subbrute module guesses subdomains from its wordlist and resolves them against DNS (this *does* query DNS for the target).
4. **Port check (optional)** — with `-p`, discovered subdomains are probed on the given TCP port(s).
5. **Output** — prints the unique list to stdout; `-o` also writes it to a file (one host per line).

**Default behavior** (`sublist3r -d <domain>`): passive enumeration across all built-in engines, no brute-force, results printed to the terminal. Add `-b` for brute-force, `-e` to restrict engines, `-o` to save.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `sublist3r -d <domain> [options]`. For parsing, always add `-o <file>` and `-n` (no color) so output is clean, newline-delimited hostnames.
- **Privileges:** none. No API keys needed.
- **Passive vs active:** default + `-e` are passive (third-party sources only). `-b` (brute-force) and `-p` (port scan) send traffic attributable to you — gate them in the recon phase accordingly.
- **Timeouts:** passive run ~30s–3 min depending on source responsiveness/rate-limits; `-b` brute-force adds minutes (scales with threads/wordlist). Search engines may stall or rate-limit, inflating runtime — bound with an external timeout if needed.
- **Exit codes:** generally `0` on completion; do not rely on exit code to signal "found something" — parse the output file (line count) instead.
- **Nothing-found vs failure:** an empty result set with a clean run = no subdomains surfaced (small/obscure domain or sources throttled), not a crash. A failure is a Python traceback / network error on stderr. Rate-limited engines may silently return fewer results.
- **Cleanup:** writes only the `-o` output file. No target-side state in passive mode. Delete the output file when done.
- **Use `-n` when piping** so ANSI color codes don't corrupt downstream parsing.
- **Chain output to:** amass (deeper follow-up enum), httpx/httprobe (find live web hosts), nmap (`-iL` the resolved hosts), nuclei (vuln scan), gobuster/ffuf (content discovery). Often run sublist3r first for a fast list, then amass for completeness.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Fast passive subdomain list | `sublist3r -d example.com` |
| Save results to a file | `sublist3r -d example.com -o subs.txt` |
| Add DNS brute-force | `sublist3r -d example.com -b` |
| Brute-force with more threads | `sublist3r -d example.com -b -t 50` |
| Restrict to specific engines | `sublist3r -d example.com -e google,bing,virustotal` |
| Port-check discovered hosts | `sublist3r -d example.com -p 80,443` |
| Clean output for parsing | add `-n -o subs.txt` |
| Verbose (watch sources live) | add `-v` |

---

## Options

| Flag | Long form | Description |
|------|-----------|-------------|
| `-d` | `--domain` | Target domain to enumerate (**required**) |
| `-b` | `--bruteforce` | Enable the subbrute DNS brute-force module |
| `-t` | `--threads` | Threads for brute-force (default 30) |
| `-e` | `--engines` | Comma-separated subset of search engines to use |
| `-p` | `--ports` | TCP port(s) to check discovered subdomains against (e.g. `80,443`) |
| `-o` | `--output` | Write results to a file (one host per line) |
| `-v` | `--verbose` | Verbose — show results in real time per source |
| `-n` | `--no-color` | Disable colored output (**use when piping/parsing**) |
| `-h` | `--help` | Help |

---

## Data Sources / Engines

Names accepted by `-e` (comma-separated). Omit `-e` to use them all.

| Engine | Type |
|--------|------|
| `google`, `bing`, `yahoo`, `baidu`, `ask` | Search engines |
| `netcraft` | Netcraft host index |
| `dnsdumpster` | DNSdumpster passive data |
| `virustotal` | VirusTotal passive DNS |
| `threatcrowd` | ThreatCrowd |
| `ssl` | crt.sh / SSL certificate transparency |
| `passivedns` | Passive DNS |

> Available source names can vary by sublist3r version; confirm with `sublist3r -h`. Engines may rate-limit or temporarily block automated queries.

---

## Common Commands

```bash
# Fast passive enumeration to the terminal
sublist3r -d example.com

# Save a clean, parseable list
sublist3r -d example.com -n -o subs.txt

# Passive + DNS brute-force, more threads
sublist3r -d example.com -b -t 50 -o subs.txt

# Restrict to a few reliable sources
sublist3r -d example.com -e google,bing,virustotal,ssl -o subs.txt

# Discover subdomains and flag which answer on web ports
sublist3r -d example.com -p 80,443

# Chain: sublist3r -> live web hosts -> nuclei
sublist3r -d example.com -n -o subs.txt
cat subs.txt | httpx-toolkit -silent > live.txt
nuclei -l live.txt -o findings.txt

# Chain: resolve and port-scan the discovered hosts with nmap
sublist3r -d example.com -n -o subs.txt
nmap -iL subs.txt -sV -oA sublist3r_nmap

# Fast first pass, then deep follow-up with amass
sublist3r -d example.com -n -o quick.txt
amass enum -d example.com -o deep.txt
```

---

## Caveats

- **Authorization / scope.** Passive enumeration is low-risk, but acting on the results, and especially `-b` (brute-force DNS) and `-p` (port checks), generates traffic attributable to you — only run against domains you own or are authorized to test.
- **Completeness is limited vs amass.** Sublist3r is fast but shallower; for thorough attack-surface mapping (ASN/CIDR, recursion, alterations, many keyed sources) use amass. Run both and merge for best coverage.
- **Search engines rate-limit.** Heavy or repeated runs get throttled or temporarily blocked, silently reducing results — spread runs and don't assume an empty list means no subdomains.
- **Brute-force ≠ exhaustive.** `-b` only finds names in its wordlist; absence is not proof a subdomain doesn't exist.
- **Results may include stale/dead hosts.** Passive sources report historical names; resolve/probe (httpx, nmap, `-p`) before treating a host as live.
- **No validation in passive mode.** Default output is not resolution-checked — confirm hosts resolve before chaining to active tools.

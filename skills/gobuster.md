---
name: gobuster
description: Use this skill whenever a task involves directory/file brute-forcing, web content discovery, DNS subdomain enumeration, virtual-host (vhost) discovery, S3/GCS bucket enumeration, TFTP file discovery, or any use of gobuster. Trigger on phrases like "brute-force directories", "find hidden paths", "directory busting", "enumerate subdomains", "find vhosts", "discover web content", "bucket enumeration", "dirb the site", or any mention of gobuster directly — even if the user doesn't name gobuster explicitly but the task is web path or subdomain brute-forcing.
---

# Gobuster

## What It Is

Gobuster is a fast, Go-based brute-forcing tool that discovers hidden resources by testing every entry in a wordlist against a target. It has distinct modes for web directories/files (`dir`), DNS subdomains (`dns`), virtual hosts (`vhost`), generic request fuzzing (`fuzz`), and cloud buckets (`s3`, `gcs`, `tftp`).

**Check installed:** `gobuster version`
**No root required.** Gobuster runs as a normal user; `dir`/`vhost` make HTTP(S) requests, `dns` makes DNS queries.

---

## How It Works

1. **Mode selection** — the first argument picks the engine: `dir`, `dns`, `vhost`, `fuzz`, `s3`, `gcs`, or `tftp`.
2. **Wordlist iteration** — each line of `-w` is turned into a candidate (a path, a subdomain label, a Host header, or a bucket name).
3. **Request/probe** — gobuster sends the request and reads the response (HTTP status/size, or DNS resolution result).
4. **Matching** — `dir` keeps configured positive status codes; `dns` keeps names that resolve; `vhost` keeps Host values whose response differs from the base.
5. **Output** — hits printed live; optionally written to a file with `-o`.

**Default behavior**: 10 concurrent threads (`-t 10`). In `dir` mode, gobuster historically used positive status codes; modern versions default to a status **blacklist** of `404` (use `-b ""` to disable, or `-s` with `-b ""` for an explicit whitelist).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `gobuster <mode> [flags]`. Mode is mandatory and comes first.
- **Privileges:** none. Runs as any user.
- **Always set** `-o <file>` to capture results and `--no-progress` (or `-q`) for clean machine-readable output.
- **Timeouts:** small wordlist (~5k) ~10–60s; medium (`common.txt`, ~4.6k) ~10–90s; large (`directory-list-2.3-medium`, 220k) several minutes to tens of minutes. Raise `-t` to speed up; bound the call from the agent side.
- **Exit codes:** `0` on a completed run (even with zero hits); non-zero on usage/connection error (unreachable host, missing wordlist, TLS error without `-k`).
- **Nothing found vs failure:** a completed run with no `Found:` lines = legitimately nothing matched. A TLS or connection error (non-zero exit, error on stderr) is a failure — for HTTPS with self-signed certs add `-k`.
- **Wildcard DNS:** in `dns` mode a wildcard record makes everything "resolve"; gobuster warns and needs `--wildcard` to continue — treat bulk hits as suspect.
- **Cleanup:** no local state beyond the `-o` file. No target-side cleanup.
- **Chain output to:** ffuf (parameter fuzzing on discovered endpoints), nikto/nuclei (scan found paths), amass (cross-check subdomains), curl/Burp (manual follow-up).

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Find directories/files | `gobuster dir -u http://t/ -w <list>` |
| Find files by extension | add `-x php,html,txt,bak` |
| HTTPS with bad/self-signed cert | add `-k` |
| Enumerate subdomains (DNS) | `gobuster dns --domain <domain> -w <list>` |
| Show resolved IPs | add `-i` (dns mode) |
| Virtual-host discovery | `gobuster vhost -u http://t/ -w <list> --append-domain` |
| Generic request fuzzing (FUZZ keyword) | `gobuster fuzz -u http://t/FUZZ -w <list>` |
| Enumerate open S3 buckets | `gobuster s3 -w <list>` |
| Enumerate open GCS buckets | `gobuster gcs -w <list>` |
| Filter by status code | `-s 200,301,302 -b ""` |
| Add Host/auth header / cookie | `-H 'Header: val'` / `-c 'cookie=val'` |
| Faster | raise `-t` (e.g. `-t 50`) |
| Machine-readable | add `-o out.txt -q --no-progress` |

---

## Modes

| Mode | Purpose | Key required flags |
|------|---------|--------------------|
| `dir` | Directory & file brute-forcing over HTTP(S) | `-u <url>`, `-w <wordlist>` |
| `dns` | Subdomain enumeration via DNS resolution | `--domain <domain>`, `-w <wordlist>` |
| `vhost` | Virtual-host discovery (Host-header brute) | `-u <url>`, `-w <wordlist>` |
| `fuzz` | Generic fuzzing with the `FUZZ` keyword in the URL | `-u <url-with-FUZZ>`, `-w <wordlist>` |
| `s3` | Enumerate/validate AWS S3 bucket names | `-w <wordlist>` |
| `gcs` | Enumerate Google Cloud Storage buckets | `-w <wordlist>` |
| `tftp` | Brute-force files on a TFTP server | `-s <server>`, `-w <wordlist>` |

---

## Global Flags (most modes)

| Flag | Description |
|------|-------------|
| `-w <file>` | Wordlist path (`-` reads from stdin) |
| `-t <n>` | Concurrent threads (default 10) |
| `-o <file>` | Write output to file |
| `-q` | Quiet — suppress banner/config |
| `--no-progress` | Hide the live progress counter (clean output) |
| `--no-error` | Don't print connection errors |
| `-z` | (older builds) suppress progress; prefer `--no-progress` |
| `-v` | Verbose |
| `--delay <dur>` | Delay between requests (e.g. `100ms`) |
| `-p <proxy>` | Proxy (`http://127.0.0.1:8080`) |

---

## `dir` Mode Flags

| Flag | Description |
|------|-------------|
| `-u <url>` | Target URL |
| `-x <exts>` | File extensions to append (`php,html,txt,bak`) |
| `-s <codes>` | Positive status codes (whitelist) — pair with `-b ""` |
| `-b <codes>` | Negative status codes (blacklist; default `404`) |
| `-k` | Skip TLS certificate verification |
| `-c <cookies>` | Cookies to send (`name=val`) |
| `-H <header>` | Custom header, repeatable |
| `-a <ua>` | Custom User-Agent string |
| `-r` | Follow redirects |
| `-d` | Also discover/treat directory backups (list dir wordlist hits) |
| `--exclude-length <lens>` | Exclude responses of given content lengths (noise removal) |
| `-n` | "No status" — don't print status codes |
| `-e` | Print full URLs (expanded) |
| `-P <pass>` / `-U <user>` | HTTP Basic auth password / username |

---

## `dns` Mode Flags

| Flag | Description |
|------|-------------|
| `--domain <domain>` | Target domain (note: `-d` in gobuster is `--delay`, not the domain flag) |
| `-r <resolver>` | Custom DNS resolver (`8.8.8.8` or `8.8.8.8:53`) |
| `-i` | Show resolved IP addresses |
| `-c` | Show CNAME records |
| `--wildcard` | Continue even if a wildcard DNS record is detected |
| `--timeout <dur>` | DNS query timeout (e.g. `1s`) |

---

## `vhost` Mode Flags

| Flag | Description |
|------|-------------|
| `-u <url>` | Base URL whose Host header is fuzzed |
| `--append-domain` | Append the base domain to each wordlist entry (needed for real FQDNs) |
| `--exclude-length <lens>` | Filter out responses of given lengths (drops the base-page noise) |
| `-k` | Skip TLS verification |
| `--domain <domain>` | Domain to append (alternative form) |

> In `vhost` mode gobuster flags entries whose response **differs** from the base host. Use `--exclude-length` to suppress the default/identical pages.

---

## `fuzz`, `s3`, `gcs`, `tftp` Mode Flags

| Flag | Mode | Description |
|------|------|-------------|
| `-u <url-with-FUZZ>` | fuzz | URL containing the `FUZZ` keyword to replace |
| `--exclude-statuscodes <codes>` | fuzz | Status codes to hide |
| `--exclude-length <lens>` | fuzz | Response lengths to hide |
| `-m <n>` | s3/gcs | Maximum files to list per bucket |
| `-s <server>` | tftp | TFTP server host |

---

## Wordlists (Kali defaults)

| Path | Mode | Use |
|------|------|-----|
| `/usr/share/wordlists/dirb/common.txt` | dir | Quick directory sweep (~4.6k) |
| `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt` | dir | Thorough directory list |
| `/usr/share/seclists/Discovery/Web-Content/big.txt` | dir | Large content list |
| `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt` | dir | Very large (~220k) |
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` | dns/vhost | Common subdomains |
| `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt` | dns/vhost | Deep subdomain list |

---

## Common Commands

```bash
# Directory brute-force, save output
gobuster dir -u http://target.local/ -w /usr/share/wordlists/dirb/common.txt -t 50 -o gobuster_dir.txt

# With file extensions, over HTTPS, ignore bad cert
gobuster dir -u https://target.local/ -w common.txt -x php,html,txt,bak -k -t 50

# Explicit status-code whitelist (disable the 404 blacklist first)
gobuster dir -u http://target.local/ -w common.txt -s 200,301,302,401,403 -b ""

# Strip a noisy fixed-length soft-404 page
gobuster dir -u http://target.local/ -w common.txt --exclude-length 1234

# DNS subdomain enumeration with resolved IPs
gobuster dns --domain target.local -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t 30 -i

# DNS against a specific resolver
gobuster dns --domain target.local -w subs.txt -r 8.8.8.8

# Virtual-host discovery (append the base domain to each word)
gobuster vhost -u http://target.local/ -w subs.txt --append-domain --exclude-length 4242

# Generic fuzzing with the FUZZ keyword
gobuster fuzz -u 'http://target.local/FUZZ' -w common.txt --exclude-statuscodes 404

# Open S3 bucket enumeration
gobuster s3 -w bucket-names.txt -o open_buckets.txt

# Clean, machine-readable output for the agent
gobuster dir -u http://target.local/ -w common.txt -q --no-progress -o results.txt
```

---

## Caveats

- **Unauthorized brute-forcing is illegal / out of scope.** Only run against hosts and domains you own or are authorized to test; `dir`/`vhost` generate large attributable HTTP volumes.
- **Soft-404 / catch-all pages** inflate `dir` results — use `--exclude-length` or an explicit `-s/-b` policy; gobuster has no auto-calibration like ffuf's `-ac`.
- **Wildcard DNS** makes every subdomain "resolve" in `dns` mode; gobuster requires `--wildcard` to proceed and the results are unreliable — verify.
- **High `-t`** can DoS fragile apps and trip WAF/rate-limiting; lower threads and add `--delay` on sensitive targets.
- **`vhost` needs `--append-domain`** in modern versions to build full FQDNs from a bare-label wordlist, or it tests the wrong Host values.
- **Status-code defaults changed across versions** (positive whitelist vs `404` blacklist). Confirm behavior with `gobuster dir --help` on the installed build.
- **HTTPS with self-signed certs fails** without `-k`.

---

## User-Agent

gobuster sends a User-Agent on every request; set it with `-a "<ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Nothing auto-injects a UA for gobuster, so set it explicitly — the chat is grounded on a current UA, so a suggested gobuster command already includes the flag. Never invent or hard-code an old one.

```bash
gobuster dir -u https://t -w list.txt -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

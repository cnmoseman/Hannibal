---
name: ffuf
description: Use this skill whenever a task involves web content discovery, directory/file brute-forcing, parameter fuzzing, virtual-host fuzzing, subdomain brute-forcing over HTTP, header/cookie injection fuzzing, or any use of ffuf. Trigger on phrases like "fuzz this URL", "find hidden directories", "brute-force web paths", "discover endpoints", "find GET/POST parameters", "fuzz parameters", "content discovery", "directory busting", "vhost fuzzing", or any mention of ffuf directly — even if the user doesn't name ffuf explicitly but the task is HTTP fuzzing or web content discovery.
---

# Ffuf

## What It Is

Ffuf (Fuzz Faster U Fool) is a fast, Go-based web fuzzer that replaces the `FUZZ` keyword in a request with each line of a wordlist and reports the responses. It is used for directory/file discovery, parameter-name and value fuzzing, virtual-host discovery, and brute-forcing any part of an HTTP request (path, query, body, headers, cookies).

**Check installed:** `ffuf -V`
**No root required.** Ffuf only makes outbound HTTP(S) requests as a normal user.

---

## How It Works

1. **Keyword substitution** — `FUZZ` (or a named keyword) marks the injection point in the URL, body, or a header.
2. **Wordlist iteration** — each line of `-w` is substituted into the keyword position and a request is sent.
3. **Response classification** — every response is captured (status, size, words, lines, duration).
4. **Matching** — responses matching `-mc`/`-ms`/`-mw`/`-ml`/`-mr` are kept as hits.
5. **Filtering** — responses matching `-fc`/`-fs`/`-fw`/`-fl`/`-fr` are discarded as noise.
6. **Output** — hits printed to terminal and optionally written to a structured file (`-o` + `-of`).

**Default behavior** (`ffuf -u <url>/FUZZ -w <list>`): 40 threads, follows no redirects, matches HTTP status codes `200,204,301,302,307,401,403,405,500` by default, and applies no size/word filters until you set them.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `ffuf -u <url> -w <wordlist> [options]`. The URL (or body/header) MUST contain the `FUZZ` keyword.
- **Privileges:** none. Runs as any user.
- **Always set** output (`-o out.json -of json`) for parsing and consider `-maxtime <sec>` to bound runtime.
- **Timeouts:** small wordlist (~5k) ~5–30s; medium (`common.txt`, ~4.6k) ~10–60s; large (`raft-large`, 60k+) several minutes. Bound with `-maxtime` or `-maxtime-job`.
- **Exit codes:** `0` on a completed run (even with zero hits); non-zero on usage/connection error (bad URL, missing wordlist, unreachable host).
- **Nothing found vs failure:** a clean run with an empty results array = legitimately nothing matched. If EVERY wordlist entry "matches" with identical size, the target returns a soft-404/catch-all — add a size/word filter (`-fs`/`-fw`) and re-run; that is tuning, not failure.
- **Auto-calibration:** use `-ac` to let ffuf learn the baseline response and auto-filter wildcard/soft-404 noise.
- **Cleanup:** ffuf leaves no local state beyond the output file you specify. No target-side cleanup.
- **Chain output to:** gobuster (cross-check dirs), nikto/nuclei (scan discovered endpoints), sqlmap (test discovered parameters), Burp/curl (manual follow-up on interesting hits).

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Discover directories/files | `ffuf -u http://t/FUZZ -w <list>` |
| Find files with extensions | add `-e .php,.bak,.txt` |
| Soft-404 / catch-all noise | add `-ac` (auto-calibrate) or `-fs <size>` |
| GET parameter names | `ffuf -u 'http://t/page?FUZZ=val' -w <params> -fs <baseline>` |
| GET parameter values | `ffuf -u 'http://t/page?id=FUZZ' -w <vals>` |
| POST parameter fuzzing | `ffuf -u http://t/login -X POST -d 'FUZZ=val' -H 'Content-Type: application/x-www-form-urlencoded' -w <list>` |
| Virtual host discovery | `ffuf -u http://t/ -H 'Host: FUZZ.t' -w <subs> -fs <baseline>` |
| Subdomain brute (DNS-style over HTTP) | `ffuf -u 'http://FUZZ.t/' -w <subs>` |
| Header / auth fuzzing | `ffuf -u http://t/ -H 'X-Api-Key: FUZZ' -w <list>` |
| Two-keyword (creds) | `ffuf -u http://t/ -w u.txt:U -w p.txt:P -d 'user=U&pass=P'` |
| Recurse into found dirs | add `-recursion -recursion-depth 2` |
| Machine-readable output | add `-o out.json -of json` |
| Throttle / rate-limit | add `-rate <reqs/sec>` or `-p <delay>` |

---

## Modes by Keyword Placement

Ffuf has no named subcommands — the "mode" is determined by where you put `FUZZ`:

| Placement | Result |
|-----------|--------|
| `-u .../FUZZ` | Path / directory / file discovery |
| `-u '...?FUZZ=value'` | Parameter-name fuzzing |
| `-u '...?param=FUZZ'` | Parameter-value fuzzing |
| `-d 'FUZZ=value'` (`-X POST`) | POST body fuzzing |
| `-H 'Host: FUZZ.domain'` | Virtual-host discovery |
| `-H 'Header: FUZZ'` | Header-value fuzzing |
| `-u 'http://FUZZ.domain/'` | Subdomain fuzzing |
| `-b 'session=FUZZ'` | Cookie fuzzing |

---

## Match Options (keep these responses)

| Flag | Description |
|------|-------------|
| `-mc <codes>` | Match HTTP status codes (e.g. `200,301,302,403`; `all` for any) |
| `-ms <bytes>` | Match by response size |
| `-mw <n>` | Match by word count |
| `-ml <n>` | Match by line count |
| `-mr <regex>` | Match responses whose body matches a regex |
| `-mt <ms>` | Match by response time |

## Filter Options (discard these responses)

| Flag | Description |
|------|-------------|
| `-fc <codes>` | Filter out status codes (e.g. `404`) |
| `-fs <bytes>` | Filter out responses of this size |
| `-fw <n>` | Filter out by word count |
| `-fl <n>` | Filter out by line count |
| `-fr <regex>` | Filter out responses matching a regex |
| `-ft <ms>` | Filter out by response time |
| `-ac` | Auto-calibrate filters from baseline (kills soft-404 noise) |
| `-acc <string>` | Add a custom auto-calibration probe string |

> Soft-404 tuning: send a request for a path that cannot exist, note its size/words, then `-fs`/`-fw` that value — or just use `-ac`.

---

## Input / Wordlist Options

| Flag | Description |
|------|-------------|
| `-w <file>` | Wordlist. Append `:KEYWORD` to name it (e.g. `-w users.txt:USER`) |
| `-w f1:U -w f2:P` | Multiple wordlists, each with its own keyword |
| `-mode <mode>` | Multi-wordlist mode: `clusterbomb` (default, all combos) or `pitchfork` (parallel pairs) |
| `-e <exts>` | Extensions appended to each word (e.g. `.php,.html,.bak`) |
| `-request <file>` | Use a raw HTTP request file (with `FUZZ` placed in it) |
| `-request-proto <proto>` | Protocol for `-request` (`http`/`https`) |

---

## Request Options

| Flag | Description |
|------|-------------|
| `-X <method>` | HTTP method (GET default) |
| `-d <data>` | Request body (place `FUZZ` here for POST fuzzing) |
| `-H <header>` | Custom header, repeatable (place `FUZZ` for header fuzzing) |
| `-b <cookies>` | Cookie header (`name=val; name2=val2`) |
| `-u <url>` | Target URL |
| `-r` | Follow redirects |
| `-x <proxy>` | Proxy through `http://127.0.0.1:8080` (e.g. Burp) |
| `-replay-proxy <proxy>` | Send only matched requests to a proxy for review |
| `-timeout <sec>` | Per-request HTTP timeout |

---

## Performance & General Options

| Flag | Description |
|------|-------------|
| `-t <n>` | Concurrent threads (default 40) |
| `-rate <n>` | Cap total requests/sec (0 = unlimited) |
| `-p <delay>` | Delay between requests (`0.1` or range `0.1-2.0`) |
| `-maxtime <sec>` | Stop the entire run after N seconds |
| `-maxtime-job <sec>` | Max seconds per job (per recursion branch) |
| `-recursion` | Recurse into discovered directories |
| `-recursion-depth <n>` | Max recursion depth |
| `-recursion-strategy <s>` | `default` or `greedy` |
| `-s` | Silent mode (results only) |
| `-v` | Verbose (full URLs + redirect locations) |
| `-c` | Colorized output |
| `-ic` | Ignore wordlist comments (`#`) |

---

## Output Formats

| `-of` value | Format |
|-------------|--------|
| `json` | JSON — **agent parsing, preferred** |
| `ejson` | JSON with each result on its own line |
| `csv` | Comma-separated |
| `ecsv` | CSV with encoded values |
| `html` | HTML report |
| `md` | Markdown |
| `all` | Write every format (use `-o BASENAME`) |

```bash
ffuf -u http://t/FUZZ -w list.txt -o out.json -of json   # structured
```
JSON output contains a `results` array; each entry has `input`, `url`, `status`, `length`, `words`, `lines`, `content-type`.

---

## Common Commands

```bash
# Directory / file discovery, JSON output
ffuf -u http://target.local/FUZZ -w /usr/share/wordlists/dirb/common.txt -t 50 -mc 200,301,302,403 -o ffuf_dir.json -of json

# Same, but append common file extensions
ffuf -u http://target.local/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .php,.html,.bak,.txt

# Auto-calibrate to kill soft-404 / catch-all noise
ffuf -u http://target.local/FUZZ -w common.txt -ac

# GET parameter NAME discovery (filter the baseline size first)
ffuf -u 'http://target.local/page?FUZZ=value' -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -fs 4242

# GET parameter VALUE fuzzing
ffuf -u 'http://target.local/page?id=FUZZ' -w ids.txt -mc 200

# POST body fuzzing
ffuf -u http://target.local/login -X POST -d 'FUZZ=value' -H 'Content-Type: application/x-www-form-urlencoded' -w params.txt -mc 200

# Virtual-host discovery via Host header
ffuf -u http://target.local/ -H 'Host: FUZZ.target.local' -w subdomains.txt -fs 0

# Subdomain brute-force (HTTP)
ffuf -u 'http://FUZZ.target.local/' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -mc 200,301,302

# Two-wordlist credential spray (clusterbomb)
ffuf -u http://target.local/login -X POST -d 'user=USER&pass=PASS' -w users.txt:USER -w pass.txt:PASS -fc 401

# Recurse into found directories
ffuf -u http://target.local/FUZZ -w common.txt -recursion -recursion-depth 2 -e .php

# Route through Burp for inspection of matches only
ffuf -u http://target.local/FUZZ -w common.txt -replay-proxy http://127.0.0.1:8080

# Bound runtime and throttle (polite)
ffuf -u http://target.local/FUZZ -w big.txt -maxtime 300 -rate 50
```

---

## Caveats

- **Unauthorized fuzzing is illegal / out of scope.** Only fuzz hosts you own or are authorized to test. Fuzzing generates large volumes of attributable HTTP traffic.
- **Soft-404 / catch-all pages** make every entry "match" — always calibrate with `-ac` or a manual `-fs`/`-fw` filter, or results are meaningless.
- **High thread counts (`-t`) and rate** can DoS fragile apps or trip WAF/rate-limiting and IP bans. Drop `-t` and add `-rate`/`-p` against sensitive targets.
- **Wordlist choice dominates results.** SecLists `Discovery/Web-Content` and `Discovery/DNS` are the standard sources; a small list finds little.
- **HTTPS with self-signed certs:** ffuf ignores certificate errors by default; verify you are hitting the intended host.
- **Confirm uncommon flags** with `ffuf -h` on the installed version — flag set varies slightly across releases.

---

## User-Agent

ffuf sends a User-Agent on every request; set it with `-H "User-Agent: <ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal injects a rotated UA from that pool automatically — the funnel/Surus run of ffuf sets one, and the executor adds one to any operator/chat run of ffuf that lacks it — and the chat is grounded on a current one. Use exactly the UA Hannibal provides; never invent one.

```bash
ffuf -u http://t/FUZZ -w list.txt -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

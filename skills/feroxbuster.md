---
name: feroxbuster
description: Use this skill whenever a task involves web content discovery, directory/file brute-forcing, recursive path enumeration over HTTP(S), forced browsing, or any use of feroxbuster. Trigger on phrases like "find hidden directories", "brute-force web paths", "recursive content discovery", "forced browsing", "enumerate endpoints", "directory busting", "crawl for files", or any mention of feroxbuster directly — even if the user doesn't name feroxbuster explicitly but the task is recursive HTTP content discovery.
---

# Feroxbuster

## What It Is

Feroxbuster is a fast, Rust-based web content discovery tool that brute-forces directories and files by requesting each line of a wordlist against a target URL. Its defining feature is **automatic recursion**: when it finds a directory, it descends into it and continues discovery, mapping a site tree in a single run. It fills the same role as ffuf/gobuster/dirb but leans on recursion by default.

**Check installed:** `feroxbuster -V`
**No root required.** Feroxbuster only makes outbound HTTP(S) requests as a normal user.

---

## How It Works

1. **Wordlist iteration** — each line of `-w` (long form `--wordlist`) is appended to the base `-u` URL and a request is sent.
2. **Response classification** — every response is captured (status, content length, line/word count).
3. **Recursion** — any discovered directory is automatically queued and scanned to depth `-d` (default 4).
4. **Filtering** — responses matching `-C`/`-S`/`-N`/`-W` filters are discarded as noise; `-s` restricts to specific status codes.
5. **Output** — hits stream to the terminal live and optionally to a file (`-o`, plus `--json` for structured NDJSON).

**Default behavior** (`feroxbuster -u <url> -w <list>`): 50 threads, recursion enabled to depth 4, reports status codes `200,204,301,302,307,308,401,403,405`, follows no redirects, and applies no size filters until you set them.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `feroxbuster -u <url> -w <wordlist> [options]`. Unlike ffuf there is no `FUZZ` keyword; the wordlist is appended to the URL path.
- **Privileges:** none. Runs as any user.
- **Always set** a browser UA (`-a "<UA>"`), output (`-o out.json --json`) for parsing, and a run bound (`--time-limit 10m`).
- **Recursion is the whole point but also the risk** — an unbounded recursive scan against a large or dynamic site can explode. Set `-d <depth>` and `--scan-limit` to keep it in check, or `--no-recursion` for a flat single-level pass.
- **Timeouts:** small wordlist (~5k) ~10–60s flat; recursive runs on medium lists (`raft-medium`, ~30k) can run many minutes as the tree grows. Always bound with `--time-limit`.
- **Exit codes:** `0` on a completed run (even with zero hits); non-zero on usage/connection error (bad URL, missing wordlist, unreachable host).
- **Nothing found vs failure:** a clean run with no `response` lines = legitimately nothing matched. If EVERY path "matches" with identical size, the target returns a soft-404/catch-all — add `-S <size>` or `-N <lines>` (or `--filter-similar-to`) and re-run; that is tuning, not failure.
- **Cleanup:** feroxbuster leaves no local state beyond the output file you specify. No target-side cleanup.
- **Chain output to:** ffuf/gobuster (cross-check dirs), nikto/nuclei (scan discovered endpoints), sqlmap (test discovered parameters), Burp/curl (manual follow-up on interesting hits).

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Recursively map directories/files | `feroxbuster -u http://t -w <list>` |
| Find files with extensions | add `-x php,txt,html,bak` |
| Flat, single-level scan (no recursion) | add `--no-recursion` |
| Limit recursion depth | add `-d 2` (0 = infinite) |
| Extract links from responses for deeper discovery | add `--extract-links` (or `-e`) |
| Soft-404 / catch-all noise | add `-S <size>`, `-N <lines>`, or `--filter-similar-to <url>` |
| Only keep specific status codes | add `-s 200,301,302` |
| Drop specific status codes | add `-C 404,403` |
| Follow redirects | add `-r` |
| Machine-readable output | add `-o out.json --json` |
| Throttle / rate-limit | add `--rate-limit <rps>` |
| Cap concurrent recursive scans | add `--scan-limit <n>` |
| Bound total runtime | add `--time-limit 10m` |

---

## Match / Status Options (keep these responses)

| Flag | Description |
|------|-------------|
| `-s <codes>` | Only report these HTTP status codes (e.g. `200,301,302`) |
| `-x <exts>` | Append extensions to each word (e.g. `php,txt,html,bak`) |

## Filter Options (discard these responses)

| Flag | Description |
|------|-------------|
| `-C <codes>` | Filter out status codes (e.g. `404,403`) |
| `-S <bytes>` | Filter out responses of this content length |
| `-N <n>` | Filter out responses by line count |
| `-W <n>` | Filter out responses by word count |
| `--filter-regex <re>` | Filter out responses whose body matches a regex |
| `--filter-similar-to <url>` | Filter out responses similar to a known soft-404 page |

> Soft-404 tuning: point `--filter-similar-to` at a path that cannot exist, or note its size/lines and `-S`/`-N` that value.

---

## Recursion & Scope Options

| Flag | Description |
|------|-------------|
| `-d <n>` | Max recursion depth (default 4; `0` = infinite) |
| `--no-recursion` | Disable recursion — single flat pass |
| `--scan-limit <n>` | Max number of concurrent directory scans |
| `--extract-links` / `-e` | Extract links from response bodies to discover additional content |
| `--dont-scan <url>` | URLs / paths to exclude from scanning |
| `--depth <n>` | Alias for `-d` |

---

## Input / Wordlist Options

| Flag | Description |
|------|-------------|
| `-w <file>` | Wordlist (one path per line, appended to the base URL) |
| `-x <exts>` | Extensions appended to each word (e.g. `php,html,bak`) |
| `--stdin` | Read the wordlist from stdin |

---

## Request Options

| Flag | Description |
|------|-------------|
| `-u <url>` | Target URL (base for path discovery) |
| `-a <ua>` | Set the User-Agent string |
| `-H <header>` | Custom header, repeatable |
| `-b <cookies>` | Cookie header (`name=val; name2=val2`) |
| `-Q <query>` | Query-string parameters to add to each request |
| `-X <method>` | HTTP method (GET default) |
| `-r` | Follow redirects |
| `-k` | Ignore TLS certificate errors |
| `-p <proxy>` | Proxy through `http://127.0.0.1:8080` (e.g. Burp) |
| `--replay-proxy <proxy>` | Send only matched requests to a proxy for review |
| `--timeout <sec>` | Per-request HTTP timeout |

---

## Performance & General Options

| Flag | Description |
|------|-------------|
| `-t <n>` | Concurrent threads (default 50) |
| `--rate-limit <n>` | Cap requests/sec per second |
| `--time-limit <t>` | Stop the whole run after a duration (e.g. `30s`, `10m`) |
| `--auto-bail` | Automatically abort the scan when too many errors / WAF blocks are seen (spurious-403/429 storm) |
| `--thorough` / `-e` too | Thorough mode — turns on link extraction + heuristics for a deeper (louder) scan |
| `-q` / `--quiet` | Quiet mode (results only, no banner/progress) |
| `--silent` | Even quieter — only URLs, ideal for piping |
| `-o <file>` | Write output to a file |
| `--json` | Emit NDJSON (one JSON object per line) — **agent parsing, preferred** |
| `-v` | Increase verbosity (repeatable) |
| `--no-state` | Do not write a `.state` resume file |

---

## Output Format

Feroxbuster streams NDJSON with `--json` (one JSON object per line):

```bash
feroxbuster -u http://t -w list.txt -o out.json --json   # structured
```
Each `type: "response"` line has `url`, `status`, `content_length`, `line_count`, `word_count`, `method`; a trailing `type: "statistics"` line summarizes totals. Parse line-by-line (it is NDJSON, not a single JSON document).

---

## Common Commands

```bash
# Recursive directory / file discovery, JSON output
feroxbuster -u http://target.local -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -t 50 -d 4 --time-limit 10m -o ferox_dir.json --json

# Append common file extensions
feroxbuster -u http://target.local -w /usr/share/seclists/Discovery/Web-Content/common.txt -x php,html,bak,txt

# Flat single-level scan, drop 404/403 noise
feroxbuster -u http://target.local -w /usr/share/dirb/wordlists/common.txt --no-recursion -C 404,403

# Filter soft-404 / catch-all by similarity to a known-bad path
feroxbuster -u http://target.local -w common.txt --filter-similar-to http://target.local/doesnotexist12345

# Only keep interesting status codes
feroxbuster -u http://target.local -w common.txt -s 200,301,302,401,403

# Bound runtime, throttle, and cap concurrent recursion (polite)
feroxbuster -u http://target.local -w big.txt --time-limit 5m --rate-limit 50 --scan-limit 2

# Route through Burp for inspection of matches only
feroxbuster -u http://target.local -w common.txt --replay-proxy http://127.0.0.1:8080

# Custom UA + follow redirects + ignore TLS errors
feroxbuster -u https://target.local -w common.txt -a "Mozilla/5.0" -r -k
```

---

## Caveats

- **Unauthorized content discovery is illegal / out of scope.** Only scan hosts you own or are authorized to test. Feroxbuster generates large volumes of attributable HTTP traffic.
- **Recursion can explode.** On large, dynamic, or catch-all sites, unbounded recursion multiplies requests fast. Cap with `-d`, `--scan-limit`, and `--time-limit`, or use `--no-recursion`.
- **Soft-404 / catch-all pages** make every path "match" — always filter with `-S`/`-N` or `--filter-similar-to`, or results are meaningless.
- **High thread counts (`-t`) and rate** can DoS fragile apps or trip WAF/rate-limiting and IP bans. Drop `-t` and add `--rate-limit` against sensitive targets.
- **Wordlist choice dominates results.** SecLists `Discovery/Web-Content` is the standard source; a small list finds little. Note there is no `FUZZ` keyword — the list is appended to the URL path.
- **Resume state:** feroxbuster writes a `.state` file on Ctrl-C for resume; use `--no-state` to suppress it in automated runs.
- **Confirm uncommon flags** with `feroxbuster --help` on the installed version — flag set varies across releases.

---

## User-Agent

feroxbuster sends a User-Agent on every request; set it with `-a "<ua>"` (or `--user-agent`). Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal's executor auto-injects a rotated UA from that pool into any run of feroxbuster that doesn't already set one (an operator-supplied UA is always respected), and the chat is grounded on a current one. Never hard-code a stale UA.

```bash
feroxbuster -u https://t -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

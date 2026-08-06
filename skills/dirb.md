---
name: dirb
description: Use this skill whenever a task involves web content discovery, directory/file brute-forcing, finding hidden paths on a web server, enumerating directories, discovering admin panels/backups/config files, "dir busting", "find hidden directories", "brute-force web paths", "what's under this URL", content enumeration on HTTP/HTTPS, or any use of dirb. Trigger on phrases like "find hidden directories", "brute force the web root", "discover admin pages", "enumerate paths on this site", "look for backup files on the server", or any mention of dirb directly — even without the name when the task is brute-forcing URLs/paths on a web server (note: gobuster/ffuf/feroxbuster are faster alternatives in our kit).
---

# Dirb

## What It Is

Dirb is a web content scanner that brute-forces URLs from a wordlist to discover hidden directories and files (admin panels, backups, configs, dev artifacts) on a web server. It launches a dictionary attack against the target and reports paths that return non-404 responses.

**Check installed:** `dirb` (prints usage/version when run with no args)
**No root required.** Dirb is an ordinary HTTP client. It needs only network access to the target.

---

## How It Works

1. **Base URL + wordlist** — you give a target URL and (optionally) a wordlist; dirb appends each word to the URL.
2. **Requests** — it issues an HTTP request per candidate path and inspects the response code/size.
3. **Found detection** — non-404 responses (200, 301/302, 401, 403, etc.) are reported as discovered resources.
4. **Recursion** — by default, when it finds a directory it recurses into it and repeats the wordlist there.
5. **Extensions** — with `-X`/`-x` it appends extensions (e.g. `.php`, `.bak`) to each word to find files, not just directories.
6. **Output** — results stream to the terminal and, with `-o`, to a file.

**Default behavior** (`dirb <url>`): uses the built-in `common.txt` wordlist, recurses into discovered directories, follows the default code handling, and reports found paths with their status codes. Recursion can generate a large request volume.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `dirb <url> [wordlist] [options]`. The URL should include scheme and trailing slash (e.g. `http://target/`).
- **Non-interactive control:** dirb prompts to continue on certain conditions; pass `-w` (don't stop on warning messages) and consider `-S` (silent) / `-z <ms>` to keep automated runs flowing. For fully deterministic runs prefer ffuf/gobuster.
- **Privileges:** none.
- **Timeouts:** small wordlist on one host ~30s–2 min; `big.txt` with recursion and extensions can run 10–60+ min. Recursion multiplies requests — disable with `-r` for predictable scope.
- **Exit codes:** dirb is not strict about exit codes — **parse the output / `-o` file**, don't rely on the return value to decide "found vs not."
- **Nothing-found vs failure:** zero `+ ...`/`==> DIRECTORY:` lines = nothing in the wordlist matched (clean result). Connection errors, TLS failures, or "FATAL" messages = failure — check the URL, scheme, and proxy.
- **Soft-404 hazard:** apps that return 200 for missing paths produce false positives. Watch for uniform response sizes; cross-check finds manually.
- **Cleanup:** none on disk beyond the `-o` output file. Generates noticeable traffic/log entries on the target.
- **Chain output to:** feed discovered paths into nikto (scan the app), commix/sqlmap (test parameters on found endpoints), curl/burp (manual inspection), or nuclei. For speed/filtering beyond dirb, switch to ffuf or gobuster.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Quick default scan | `dirb http://target/` |
| Scan with a specific wordlist | `dirb http://target/ /usr/share/wordlists/dirb/big.txt` |
| Save output to file | add `-o dirb.txt` |
| Single level (no recursion) | add `-r` |
| Find files by extension | add `-X .php,.bak,.txt` |
| Append extensions from a file | add `-x exts.txt` |
| Authenticated scan (cookie) | add `-c 'SESSION=...'` |
| HTTP basic auth | add `-u user:pass` |
| Custom User-Agent | add `-a '<UA>'` |
| Add a header | add `-H 'X-Forwarded-For: 127.0.0.1'` |
| Through a proxy (Burp) | add `-p http://127.0.0.1:8080` |
| Throttle requests | add `-z 100` (ms delay) |
| Only report specific cases | use `-N <code>` to ignore a status code |
| Don't stop on warnings | add `-w` |
| HTTPS with bad cert | dirb follows `https://` URLs directly |

---

## Wordlists

| Path | Use |
|------|-----|
| `/usr/share/dirb/wordlists/common.txt` | Default — small, fast, broad coverage |
| `/usr/share/dirb/wordlists/big.txt` | Large general list |
| `/usr/share/dirb/wordlists/small.txt` | Minimal/quick |
| `/usr/share/dirb/wordlists/catala.txt` | Language-specific |
| `/usr/share/dirb/wordlists/vulns/` | Vuln-/app-specific lists (e.g. `apache.txt`, `iis.txt`, `cgis.txt`) |
| `/usr/share/dirb/wordlists/others/` | Best-of and specialized lists |
| `/usr/share/wordlists/` (SecLists, etc.) | Larger community wordlists also work |

If no wordlist is given, dirb uses `common.txt`.

---

## Options Reference

| Flag | Description |
|------|-------------|
| `-o <file>` | Save output to a file |
| `-r` | Do **not** recurse (single-level scan) |
| `-R` | Interactive recursion (ask which dirs to recurse) |
| `-X <exts>` | Append these extensions to each word (e.g. `.php,.html`) |
| `-x <file>` | Append extensions listed in a file |
| `-a <agent>` | Set the User-Agent string |
| `-c <cookie>` | Send a cookie |
| `-H <header>` | Add a custom HTTP header (repeatable) |
| `-u <user:pass>` | HTTP basic authentication |
| `-p <proxy[:port]>` | Use an HTTP proxy |
| `-P <pw>` | Proxy authentication |
| `-z <ms>` | Delay (milliseconds) between requests — throttle |
| `-S` | Silent mode — don't show tested words, only results |
| `-w` | Don't stop on `WARNING` messages |
| `-N <code>` | Ignore responses with this HTTP status code |
| `-i` | Case-insensitive search |
| `-f` | Fine-tune NOT_FOUND (404) detection (helps with soft-404s) |
| `-l` | Print the `Location` header when a redirect is found |
| `-v` | Verbose — show NOT_FOUND pages too |

---

## Common Commands

```bash
# Default scan with the built-in common.txt
dirb http://example.com/

# Explicit wordlist + save output
dirb http://example.com/ /usr/share/wordlists/dirb/big.txt -o dirb_output.txt

# Single level only (no recursion) — predictable scope
dirb http://example.com/ -r

# Look for PHP and backup files specifically
dirb http://example.com/ -X .php,.bak,.old,.txt

# Authenticated scan with a session cookie
dirb http://example.com/ -c 'PHPSESSID=abcdef1234'

# HTTP basic auth
dirb http://example.com/ -u admin:password

# Route through Burp and throttle to be gentle
dirb http://example.com/ -p http://127.0.0.1:8080 -z 100

# Silent, ignore 403s, don't stop on warnings (automation-friendly)
dirb http://example.com/ -S -N 403 -w -o dirb.txt

# Custom UA + header to bypass naive filtering
dirb http://example.com/ -a 'Mozilla/5.0' -H 'X-Forwarded-For: 127.0.0.1'

# Confirm exact flags on the installed build
dirb
```

---

## Caveats

- **Authorization is mandatory.** Brute-forcing paths is active scanning that generates substantial traffic and log noise — only run against web apps you own or are authorized to test.
- **Recursion explodes request count.** Each discovered directory restarts the wordlist; use `-r` for a single level, or expect long runtimes with `big.txt`.
- **Soft-404 false positives.** Apps that return 200 for missing pages fool dirb; use `-f` to tune NOT_FOUND detection and verify finds by hand (watch for identical response sizes).
- **Slower and less flexible than modern tools.** dirb lacks fine status-code/size/word filtering — prefer **ffuf** or **gobuster** when available; dirb is the fallback that's almost always installed.
- **Exit code is unreliable** — parse output / the `-o` file to determine results.
- **HTTPS cert issues** can stop a scan; route via proxy or switch tools if certs block you.
- If a flag behaves unexpectedly, confirm with `dirb` (run with no args to print full usage).

---

## User-Agent

dirb sends a User-Agent on every request; set it with `-a "<ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Nothing auto-injects a UA for dirb, so set it explicitly — the chat is grounded on a current UA, so a suggested dirb command already includes the flag. Never invent or hard-code an old one.

```bash
dirb https://t list.txt -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

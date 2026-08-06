---
name: wfuzz
description: Use this skill whenever a task involves web fuzzing, brute-forcing directories or files on a web server, discovering hidden endpoints/paths, enumerating GET/POST parameters, fuzzing form fields or HTTP headers or cookies, brute-forcing login forms, testing for injection points, enumerating values with a wordlist against a web app, or any use of Wfuzz. Trigger on phrases like "fuzz the web app", "brute-force directories", "find hidden endpoints", "enumerate parameters", "fuzz this parameter", "brute-force the login", "content discovery", "wordlist attack on the URL", or any mention of wfuzz directly — even if the user doesn't name wfuzz explicitly but the task is wordlist-driven fuzzing of a web application.

---

# Wfuzz

## What It Is

Wfuzz is a web-application fuzzer that replaces the `FUZZ` keyword anywhere in a request (URL path, query string, POST body, headers, cookies) with each entry from a wordlist or payload generator, then filters the responses so only interesting results show. It is used for content discovery, parameter enumeration, and brute-forcing web inputs.

**Check installed:** `wfuzz --version` (or `wfuzz -h`)
**No root required.** Runs as a normal user — it only makes HTTP(S) requests.

> Note: Wfuzz is older and less actively maintained than **ffuf**, which is generally faster with richer filtering. Wfuzz remains capable, especially for multi-payload and header/cookie fuzzing. If Wfuzz is missing, ffuf is the usual substitute.

---

## How It Works

1. **Keyword placement** — you put the literal token `FUZZ` where the payload should be injected (e.g. `http://target/FUZZ`). Additional positions use `FUZ2Z`, `FUZ3Z`, …
2. **Payload generation** — `-z <type>,<params>` (or `-w <wordlist>` shorthand) supplies values: a file, a numeric range, or an inline list.
3. **Request loop** — Wfuzz sends one request per payload value, substituting it into every matching keyword.
4. **Filtering** — responses are filtered by status code, line/word/char count, or regex, so only meaningful hits print (`--hc`/`--sc`, etc.).
5. **Output** — results print as a table (code, lines, words, chars, payload), or to a file via a chosen printer (`-f file,<printer>`).

**Default behavior:** with no filters, Wfuzz prints **every** response (including 404s) — noisy. You almost always add `--hc 404` or another filter to suppress the baseline.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `wfuzz [options] -z <payload> <url-with-FUZZ>`. Always include a filter (`--hc`/`--hl`/`--hw`/`--hh`) so output is parseable, not thousands of 404 lines.
- **Privileges:** none required.
- **Use `-c`** for colored output when a human reads it; omit `-c` (or use a printer) for clean machine parsing.
- **Timeouts:** small wordlist (~1k) on a fast host ~5–30s; large wordlists (100k+) minutes — control with `-t <threads>` (concurrency) and bound with an external timeout. Throttle with `-s <delay>` to be polite / avoid WAF bans.
- **Exit codes:** `0` = run completed; non-zero = error (bad URL, unreadable wordlist, no `FUZZ` keyword present). Wfuzz errors clearly if the request has no `FUZZ` token.
- **Nothing found vs failure:** zero rows after filtering with exit `0` = nothing matched your filter (everything was the baseline), not a failure. Re-check the baseline response and loosen filters. A connection/DNS error exits non-zero.
- **Calibrate filters first:** request a known-bad path once to learn the 404 size (lines/words/chars), then hide it with `--hl`/`--hw`/`--hh` — far more reliable than `--hc` alone when the app returns 200 for missing pages.
- **Cleanup:** no target-side artifacts beyond log entries; local output only if `-f` is used.
- **Chain output to:** discovered paths → nikto/whatweb/gobuster (deeper enum), discovered parameters → sqlmap/manual injection testing, found logins → hydra; live URLs → nuclei.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Directory/file discovery | `wfuzz -c -w <wl> --hc 404 http://t/FUZZ` |
| Discovery on a 200-for-missing app | `wfuzz -c -w <wl> --hl <baseline> http://t/FUZZ` |
| Fuzz a GET parameter **name** | `wfuzz -c -w <wl> --hc 404 'http://t/?FUZZ=value'` |
| Fuzz a GET parameter **value** | `wfuzz -c -w <wl> 'http://t/page?id=FUZZ'` |
| Fuzz a POST body field | `wfuzz -c -w <wl> -d 'user=FUZZ&pass=x' http://t/login` |
| Brute-force a login (two payloads) | `wfuzz -c -w users.txt -w pass.txt -d 'user=FUZZ&pass=FUZ2Z' http://t/login` |
| Fuzz an HTTP header | `wfuzz -c -w <wl> -H 'User-Agent: FUZZ' http://t/` |
| Fuzz a cookie value | `wfuzz -c -w <wl> -b 'session=FUZZ' http://t/` |
| Numeric ID enumeration | `wfuzz -c -z range,1-1000 http://t/item?id=FUZZ` |
| Recurse into found dirs | add `-R <depth>` |
| Follow redirects | add `-L` |
| Show only specific codes | `--sc 200,301,302` |
| Throttle / fewer threads | `-s <delay>` and/or `-t <threads>` |

---

## Payloads (`-z` / `-w`)

`-w <file>` is shorthand for `-z file,<file>`. The full `-z <type>,<params>` form supports several generators:

| `-z` form | Generates |
|-----------|-----------|
| `-z file,<path>` (or `-w <path>`) | One value per line from a wordlist file |
| `-z range,1-1000` | Numeric range |
| `-z list,a-b-c` | Inline list (values separated by `-`) |
| `-z hex_range,00-ff` | Hex range |
| `-z hex_rand,<n>` | Random hex of length n |
| `-z stdin` | Read values from standard input (pipe in) |

**Multiple payloads / positions:** supply `-z`/`-w` more than once; positions are `FUZZ`, `FUZ2Z`, `FUZ3Z`, … in order.
**Encoders/processors** can be appended (e.g. `-z file,wl.txt,urlencode` or `,md5`, `,base64`) — confirm available encoders with `wfuzz -e encoders`.

```bash
wfuzz -e encoders     # list encoders/processors
wfuzz -e iterators    # list iterators (zip, chain, product) for combining payloads
wfuzz -e payloads     # list payload generators
wfuzz -e printers     # list output printers
```

---

## Response Filters

Filters decide which responses are shown or hidden. Hide (`--h*`) the baseline; show (`--s*`) only what you want.

| Hide | Show | Filters on |
|------|------|-----------|
| `--hc <codes>` | `--sc <codes>` | HTTP status code(s) |
| `--hl <n>` | `--sl <n>` | Number of lines in the response |
| `--hw <n>` | `--sw <n>` | Number of words |
| `--hh <n>` | `--sh <n>` | Number of characters (bytes) |
| `--hs <regex>` | `--ss <regex>` | Response body matches regex |

Advanced: `--filter "<expr>"` builds boolean expressions over `c` (code), `l` (lines), `w` (words), `h` (chars), e.g. `--filter "c=200 and w>50"`. Comma-separated lists are allowed in code filters (e.g. `--hc 404,403`).

---

## Request Options

| Flag | Description |
|------|-------------|
| `-d <data>` | POST body data (use `FUZZ` inside it) |
| `-X <method>` | HTTP method (GET, POST, PUT, …) |
| `-H <header>` | Add/replace a header (repeatable; `FUZZ` allowed) |
| `-b <cookie>` | Set a cookie (repeatable; `FUZZ` allowed) |
| `-p <ip:port[:type]>` | Use a proxy (e.g. `127.0.0.1:8080`, type `SOCKS5`) |
| `-t <n>` | Concurrent threads/connections (default 10) |
| `-s <seconds>` | Delay between requests (throttle) |
| `-R <depth>` | Recursively fuzz discovered directories to depth |
| `-L` / `--follow` | Follow HTTP redirects |
| `--basic <user:pass>` | HTTP Basic auth (`FUZZ` allowed) |
| `-m <iterator>` | Combine multiple payloads (e.g. `zip`, `chain`, `product`) |
| `-c` | Colorized output |
| `-f <file>,<printer>` | Write results to a file with a printer (e.g. `out.json,json`) |
| `-o <printer>` | Select stdout printer (e.g. `json`, `csv`, `html`) |

> Confirm any uncommon flag, encoder, iterator, or printer name with `wfuzz -h` and `wfuzz -e <category>` on the installed build.

---

## Common Commands

```bash
# Directory/file discovery, hide 404s
wfuzz -c -w /usr/share/wordlists/dirb/common.txt --hc 404 http://target/FUZZ

# Discovery where missing pages return 200 — hide by line count baseline
wfuzz -c -w /usr/share/wordlists/dirb/common.txt --hl 9 http://target/FUZZ

# Enumerate GET parameter NAMES
wfuzz -c -w params.txt --hc 404 'http://target/?FUZZ=value'

# Fuzz a parameter VALUE (e.g. IDOR / numeric IDs)
wfuzz -c -z range,1-5000 'http://target/item?id=FUZZ'

# POST body field fuzzing
wfuzz -c -w values.txt --hc 404 -d 'search=FUZZ' http://target/find

# Login brute-force with two payloads (user x pass)
wfuzz -c -w users.txt -w passwords.txt \
  -d 'username=FUZZ&password=FUZ2Z' \
  --hs 'Invalid' http://target/login

# Header fuzzing (e.g. test for header-based bypass)
wfuzz -c -w headers.txt -H 'X-Forwarded-For: FUZZ' http://target/

# Cookie value fuzzing
wfuzz -c -w sessions.txt -b 'PHPSESSID=FUZZ' http://target/dashboard

# Route through Burp and slow down to dodge WAF rate limits
wfuzz -c -w wl.txt --hc 404 -p 127.0.0.1:8080 -t 5 -s 0.2 http://target/FUZZ

# Recurse into discovered directories
wfuzz -c -w wl.txt --hc 404 -R 2 http://target/FUZZ

# Save machine-readable output
wfuzz -c -w wl.txt --hc 404 -f results.json,json http://target/FUZZ
```

---

## Caveats

- **Authorization is mandatory.** Fuzzing generates large volumes of requests and is unmistakably active scanning (T1595). Only fuzz applications you own or are explicitly authorized to test.
- **No filter = unusable noise.** Without `--hc`/`--hl`/`--hw`/`--hh`, Wfuzz prints every response including 404s. Always calibrate against a known-bad request and hide the baseline.
- **`--hc` is not enough for soft-404 apps.** Apps that return 200 (or a redirect) for missing pages defeat code filters — filter by size (`--hl`/`--hw`/`--hh`) or content (`--hs`).
- **Mind concurrency and rate.** High `-t` can DoS fragile apps or trip WAF/IPS bans; throttle with `-t` low and `-s <delay>` on sensitive targets.
- **Every request needs a `FUZZ` keyword** (or `FUZ2Z`…) — Wfuzz errors if none is present. Multiple payloads must match the number of keyword positions.
- **ffuf may be the better/available tool** for speed and filtering; if Wfuzz is absent, substitute ffuf with equivalent options.

---

## User-Agent

wfuzz sends a User-Agent on every request; set it with `-H "User-Agent: <ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Nothing auto-injects a UA for wfuzz, so set it explicitly — the chat is grounded on a current UA, so a suggested wfuzz command already includes the flag. Never invent or hard-code an old one.

```bash
wfuzz -c -w list.txt -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36" http://t/FUZZ
```

---
name: whatweb
description: Use this skill whenever a task involves web technology fingerprinting, identifying a CMS (WordPress/Joomla/Drupal), detecting the web server / framework / language, enumerating JavaScript libraries, analytics, or plugin versions, profiling what software powers a website, grabbing version banners to pair with CVEs, batch-fingerprinting many URLs, or any use of WhatWeb. Trigger on phrases like "fingerprint this website", "what is this site running", "identify the CMS", "detect the web server and framework", "what technologies power this URL", "tech stack of the site", "version of the web software", or any mention of whatweb directly — even if the user doesn't name whatweb explicitly but the task is identifying the software/stack behind a web target.

---

# WhatWeb

## What It Is

WhatWeb is a web-technology fingerprinting tool that identifies the CMS, web server, framework, programming language, JavaScript libraries, analytics, and other software behind a website by matching HTTP responses (headers, cookies, body, HTML, favicons) against 1,800+ plugins — often extracting version numbers. It is a fast first-pass recon tool for profiling a web target.

**Check installed:** `whatweb --version`
**No root required.** Runs as a normal user — it only makes HTTP(S) requests.

---

## How It Works

1. **Request** — WhatWeb fetches the target URL(s).
2. **Plugin matching** — each of its plugins inspects the response (headers, `Set-Cookie`, body text, meta tags, script paths, favicon hashes) for signatures.
3. **Aggression escalation** — at higher aggression levels, an initial match triggers follow-up requests to confirm and version-pin the technology.
4. **Version extraction** — many plugins parse exact versions (e.g. `WordPress[6.4.2]`, `Apache[2.4.41]`).
5. **Output** — one summary line per URL, or structured logs (JSON/XML/etc.) for parsing.

**Default behavior** (`whatweb <url>`): a single-request, stealthy (aggression level 1) fingerprint that prints one line: `URL [STATUS] Plugin[version], Plugin[version], ...`.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `whatweb [options] <url>`. For machine use, add `--log-json <file>` (or `--log-json-verbose`) and parse that rather than the colored summary line.
- **Privileges:** none required.
- **Aggression controls noise/depth:** level 1 (default) = one request, stealthy; level 3 = aggressive, follow-up requests; level 4 = heavy, many requests. Use level 1 for passive recon, 3 to pin versions, 4 only when authorized and noise is acceptable.
- **Timeouts:** single URL at `-a 1` ~1–5s; `-a 3` a bit more; large `--input-file` batches scale with target count and `--max-threads` — bound with an external timeout. Tune `--open-timeout`/`--read-timeout` for slow hosts.
- **Exit codes:** `0` = ran (even if a target was unreachable); non-zero can indicate a usage/runtime error. Unreachable targets print an error line; use `--no-errors` to suppress connection noise in batch runs.
- **Nothing found vs failure:** a line with `[200 OK]` but few/no plugins means the stack is generic or hidden, not a failure. A `[0]`/timeout/connection-refused line means the target didn't respond — distinct from "fingerprinted, nothing notable."
- **Cleanup:** no target-side artifacts beyond log entries; only the local `--log-*` files persist.
- **Chain output to:** detected versions → searchsploit/nuclei/CVE lookup, CMS hits → wpscan/joomscan/droopescan, server/app paths → gobuster/wfuzz/nikto, live hosts feed → from amass/subfinder output piped via `--input-file`.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Quick stealthy fingerprint | `whatweb http://target/` |
| Aggressive scan, pin versions | `whatweb -a 3 http://target/` |
| Heavy / exhaustive plugin run | `whatweb -a 4 http://target/` |
| Machine-readable output | add `--log-json out.json` |
| Batch-scan many URLs | `whatweb -i targets.txt -a 3 --log-json out.json` |
| Follow redirects to the real app | add `--follow-redirect=always` |
| Suppress connection errors (batch) | add `--no-errors` |
| Quiet — minimal terminal output | add `-q` / `--quiet` |
| Through Burp / a proxy | `--proxy 127.0.0.1:8080` |
| Custom header / cookie / UA | `-H`, `-c`, `-U` |
| List/inspect plugins | `whatweb -l` / `whatweb --info-plugins` |

---

## Aggression Levels (`-a` / `--aggression`)

| Level | Name | Behavior |
|-------|------|----------|
| `1` | Stealthy | One HTTP request per target. Default. Quietest. |
| `2` | Unused | Reserved — not used. |
| `3` | Aggressive | Level-1 plugin matches trigger a few additional requests to confirm and version-pin. |
| `4` | Heavy | Makes many requests, throwing every plugin at every URL. Noisiest and slowest. |

> Level 3+ generates clearly active traffic (T1595.002) — only use on authorized targets.

---

## Key Options

| Flag | Description |
|------|-------------|
| `<url>` | Target URL(s); also accepts hostnames, IPs, and ranges/CIDR for some inputs |
| `-i <file>` / `--input-file=<file>` | Read targets from a file, one per line |
| `-a <1-4>` / `--aggression=<n>` | Aggression level (see table above) |
| `--log-brief=<file>` | One-line-per-target log |
| `--log-verbose=<file>` | Verbose human-readable log |
| `--log-json=<file>` | JSON log — **preferred for agent parsing** |
| `--log-xml=<file>` | XML log |
| `--log-magictree=<file>` | MagicTree-format log |
| `-v` / `--verbose` | Verbose output (plugin detail, certainty) |
| `-q` / `--quiet` | Quiet — less terminal output |
| `--no-errors` | Suppress connection/error messages |
| `--color=<when>` | `never` / `always` / `auto` (use `never` for clean parsing) |
| `-l` / `--list-plugins` | List all plugins |
| `--info-plugins[=SEARCH]` | Show plugin details (optionally filtered) |
| `-p <list>` / `--plugins=<list>` | Run only these plugins (`+`/`-` to add/remove) |
| `-U <agent>` / `--user-agent=<agent>` | Set the User-Agent |
| `-H <h>` / `--header=<h>` | Add/replace an HTTP header |
| `-c <cookie>` / `--cookie=<cookie>` | Send a cookie |
| `--user=<user:pass>` | HTTP Basic auth |
| `--follow-redirect=<when>` | `never` / `http-only` / `meta-only` / `same-site` / `always` |
| `--max-redirects=<n>` | Cap redirects followed |
| `-t <n>` / `--max-threads=<n>` | Concurrency for batch scans |
| `--proxy <ip:port>` | Route through an HTTP proxy |
| `--proxy-user <user:pass>` | Proxy authentication |
| `--open-timeout=<s>` / `--read-timeout=<s>` | Connection / read timeouts |
| `--wait=<s>` | Delay between requests (politeness / rate control) |

> Confirm any uncommon flag with `whatweb --help` on the installed build.

---

## Output & Parsing

Default line format:

```
http://target/ [200 OK] Apache[2.4.41], Country[UNITED STATES][US], HTTPServer[Apache/2.4.41], PHP[7.4.3], WordPress[6.4.2], X-Powered-By[PHP/7.4.3]
```

Each token is `Plugin[detail]`; version-pinned plugins (e.g. `WordPress[6.4.2]`) are the high-value hits for CVE matching.

**JSON for agents** (`--log-json`): an array of per-target objects; each has a `plugins` map keyed by plugin name with fields like `version`, `string`, `module`, `account`.

```python
import json
with open('whatweb.json') as f:
    targets = json.load(f)
for t in targets:
    url = t.get('target')
    for name, info in t.get('plugins', {}).items():
        ver = info.get('version')
        print(url, name, ver or '')
```

---

## Common Commands

```bash
# Quick, stealthy single-target fingerprint
whatweb http://target.local/

# Aggressive scan with versions, JSON output for parsing
whatweb -a 3 http://target.local/ --log-json whatweb_results.json

# Batch scan a list of hosts (e.g. from amass/subfinder)
whatweb -i targets.txt -a 3 --no-errors --log-json whatweb_all.json

# Heavy run, follow redirects to the real application
whatweb -a 4 --follow-redirect=always http://target.local/

# Route through Burp/ZAP and set a custom UA
whatweb -a 3 --proxy 127.0.0.1:8080 -U "Mozilla/5.0 (recon)" http://target.local/

# Authenticated fingerprint behind Basic auth
whatweb --user admin:admin http://target.local/secure/

# Run only specific plugins
whatweb -p WordPress,HTTPServer,PHP http://target.local/

# Inspect available plugins
whatweb -l
whatweb --info-plugins=wordpress

# Chain: feed live web hosts into WhatWeb, then CVE-hunt the versions
cat live_hosts.txt | xargs -I{} whatweb -a 3 {} --log-json out.json
```

---

## Caveats

- **Authorization and legality.** Level 1 is light, but aggression 3–4 is active scanning (T1595.002) that hits the target with many requests. Only fingerprint sites you own or are authorized to test.
- **Reported versions can be wrong or spoofed.** Servers hide, fake, or strip version banners; WhatWeb reports what it sees. Confirm critical version findings before acting (e.g. before firing an exploit).
- **Default is stealthy but shallow.** Aggression 1 may miss technologies that only surface with follow-up requests — escalate to `-a 3` when you need versions, accepting the extra noise.
- **Redirects can hide the real app.** A bare domain may 301 to `www`/HTTPS or a CDN; use `--follow-redirect=always` to fingerprint the actual application.
- **CDN/WAF in front skews results.** Cloudflare/Akamai and similar can mask the origin stack — what you fingerprint may be the edge, not the backend.
- **Throttle batch scans.** High `--max-threads` against many targets is loud and can trip rate limits; use `--wait` and modest threads on sensitive engagements.
- **Pair with a vuln scanner.** WhatWeb identifies software; confirm exploitability with nikto/nuclei/searchsploit against the detected versions.

---

## User-Agent

whatweb sends a User-Agent on every request; set it with `-U "<ua>"` (or `--user-agent`). Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Nothing auto-injects a UA for whatweb, so set it explicitly — the chat is grounded on a current UA, so a suggested whatweb command already includes the flag. Never invent or hard-code an old one.

```bash
whatweb -U "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36" https://t
```

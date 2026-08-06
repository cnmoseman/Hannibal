---
name: wpscan
description: Use this skill whenever a task involves WordPress security testing, scanning a WordPress site, enumerating WordPress plugins/themes/users, finding vulnerable WordPress plugins or themes with known CVEs, detecting the WordPress core version, brute-forcing WordPress logins (xmlrpc/wp-login), finding config backups or DB exports, or any use of wpscan. Trigger on phrases like "scan this WordPress site", "is this WordPress vulnerable", "enumerate WordPress users", "find vulnerable plugins", "WordPress version", "brute force the WP login", "check wp-admin", or any mention of wpscan directly — even if the user doesn't name wpscan explicitly but the target is identified as WordPress and the task is web app enumeration or credential attack against it.
---

# WPScan

## What It Is

WPScan is a WordPress-focused black-box security scanner that fingerprints the WordPress core version, enumerates installed plugins, themes, and users, finds config backups/DB exports, and (with an API token) maps everything to known CVEs from the WPScan vulnerability database. It also runs password attacks against WordPress login endpoints.

**Check installed:** `wpscan --version`
**No root required.** WPScan is a Ruby HTTP client that talks to the target over HTTP(S) like a browser. It runs as any user. (If installed via the Docker image, invoke through `docker run`.)

---

## How It Works

1. **Target probe** — confirms the URL is WordPress and detects the core version from meta tags, readme, feeds, and asset hashes.
2. **Enumeration** — depending on `--enumerate`, requests known plugin/theme paths, parses the homepage/source for slugs, and probes user-enumeration vectors (author archives, REST API, login error messages).
3. **Vulnerability mapping** — with `--api-token`, found versions are checked against the WPScan vuln DB; without a token, version detection still works but no CVE data is returned.
4. **Password attack** — if `-U`/`-P` (or `-passwords`) are given, it brute-forces via `xmlrpc` (default, fast) or `wp-login`.
5. **Output** — human CLI or structured JSON.

**Default behavior** (`wpscan --url <url>`): passive + light active checks — detects core version, the active theme, and config backups, and runs the "vulnerable plugins" (`vp`) enumeration. It does **not** brute-force or do aggressive `ap` plugin enumeration unless asked.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `wpscan --url <target> [options]`. Always quote the URL.
- **Privileges:** none. No sudo.
- **API token:** pass `--api-token <token>` to get CVE data; without it you get versions but no vulnerability matching. Free tokens allow a limited number of API calls/day — token exhaustion degrades to no-CVE mode, not a crash.
- **Timeouts:** a default scan is ~10–60s; aggressive `--enumerate ap,at` (all plugins/themes brute-forced by path) can take many minutes on large sites; password attacks are open-ended — bound them with `--max-threads` and a wordlist size. Set a generous subprocess timeout and prefer `--enumerate vp` over `ap` for speed.
- **Exit codes:** WPScan uses a non-zero exit to signal findings/conditions, not just errors — e.g. it can exit non-zero when vulnerabilities are found or the target is not WordPress. Do **not** treat non-zero as failure; parse the JSON/`scan_aborted` field instead.
- **Nothing-found vs failure:** a completed scan with empty `vulnerabilities` arrays is a valid clean result. A real failure shows in JSON `scan_aborted` or as a connection/WAF block (403/429). `Scan Aborted: The remote website is up, but does not seem to be running WordPress` means wrong target type.
- **Throttling / WAF:** WordPress sites behind Cloudflare/WAF may rate-limit or block. Use `--throttle`, `--random-user-agent`, and lower `--max-threads`.
- **Cleanup:** none server-side beyond log entries; locally WPScan caches the vuln DB under `~/.wpscan/`. No target state to clean.
- **Chain output to:** searchsploit/Metasploit (exploit the matched CVEs), hydra (alternate credential attack), nuclei (broader web templates), nmap (host/service context), or manual exploitation of the identified plugin/theme.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Quick default scan | `wpscan --url https://target` |
| With CVE data | add `--api-token <token>` |
| Only vulnerable plugins (fast) | `--enumerate vp` |
| All installed plugins (aggressive) | `--enumerate ap` |
| Vulnerable themes / all themes | `--enumerate vt` / `--enumerate at` |
| Enumerate usernames | `--enumerate u` |
| Config backups + DB exports | `--enumerate cb,dbe` |
| Full enumeration sweep | `--enumerate ap,at,cb,dbe,u` |
| Password brute-force | `-U <userlist> -P <passlist>` |
| Brute-force found users | `--enumerate u -P rockyou.txt -U <user>` |
| Machine-readable output | `-f json -o out.json` |
| Evade WAF / be polite | `--random-user-agent --throttle 500 --max-threads 5` |
| Skip TLS cert errors | `--disable-tls-checks` |

---

## `--enumerate` Components

Comma-separate multiple (e.g. `--enumerate ap,at,u`).

| Code | Enumerates |
|------|------------|
| `vp` | Vulnerable plugins only (needs API token for CVEs) |
| `ap` | All plugins (aggressive — many path requests) |
| `p` | Popular plugins |
| `vt` | Vulnerable themes only |
| `at` | All themes |
| `t` | Popular themes |
| `u` | User IDs / usernames (e.g. `u1-20` to bound the range) |
| `cb` | Config backups (`wp-config.php` backups) |
| `dbe` | Database exports |
| `tt` | Timthumbs (TimThumb vulnerability files) |
| `m` | Media IDs (e.g. `m1-100`) |

> Combine like `--enumerate u1-50` to bound a user-ID range. Confirm exact codes with `wpscan --enumerate --help`.

---

## Detection / Aggressiveness

| Flag | Description |
|------|-------------|
| `--detection-mode <mode>` | `mixed` (default), `passive`, or `aggressive` — how hard it probes |
| `--plugins-detection <mode>` | Override detection mode for plugins (`passive`/`mixed`/`aggressive`) |
| `--plugins-version-detection <mode>` | How aggressively to fingerprint plugin versions |
| `--exclude-content-based <regex>` | Skip responses matching a regex (reduce false positives) |

---

## Password Attack Options

| Flag | Description |
|------|-------------|
| `-U <file|user>` / `--usernames` | Username(s) or a file of usernames |
| `-P <file>` / `--passwords` | Password wordlist file |
| `--password-attack <type>` | Force attack vector: `wp-login`, `xmlrpc`, or `xmlrpc-multicall` |
| `--max-threads <n>` | Concurrency cap (lower to avoid lockout/WAF) |
| `--login-uri <uri>` | Custom login path if not `/wp-login.php` |

> `xmlrpc-multicall` is the fastest (many guesses per request) but is often disabled or blocked. If `/xmlrpc.php` is closed, switch to `--password-attack wp-login`.

---

## Connection / Evasion

| Flag | Description |
|------|-------------|
| `--api-token <token>` | WPScan vuln DB token (CVE data) |
| `--random-user-agent` / `--rua` | Randomize User-Agent each request |
| `--user-agent <ua>` | Fixed custom User-Agent |
| `--throttle <ms>` | Milliseconds between requests (politeness / WAF) |
| `--max-threads <n>` | Max concurrent requests |
| `--request-timeout <sec>` | Per-request timeout |
| `--http-auth <user:pass>` | Basic/Digest HTTP auth |
| `--cookie-string <cookies>` | Send session cookies (authenticated scan) |
| `--proxy <proto://ip:port>` | Route through a proxy |
| `--disable-tls-checks` | Ignore TLS certificate errors |
| `--force` | Continue even if the target doesn't look like WordPress |

---

## Redirect / Scope / Behavior

| Flag | Description |
|------|-------------|
| `--ignore-main-redirect` | Scan the URL you gave even if the root responds with a main redirect (301/302) to another location — useful when a site bounces `/` to a CDN, login, or `https://` |
| `--stealthy` | Shortcut for `--random-user-agent --detection-mode passive --plugins-version-detection passive` |
| `--scope <domains>` | Comma-separated in-scope domains/URLs the scanner may follow |
| `--server <apache\|iis\|nginx>` | Force the server type instead of detecting it |
| `--connect-timeout <sec>` | TCP connect timeout (distinct from `--request-timeout`) |
| `--proxy-auth <user:pass>` | Credentials for `--proxy` |
| `--headers <headers>` | Additional HTTP request headers |
| `--wp-content-dir <dir>` / `--wp-plugins-dir <dir>` | Custom wp-content / plugins paths |
| `--update` / `--no-update` | Refresh / skip refreshing the local vuln DB before scanning |
| `--cache-dir <dir>` / `--cache-ttl <sec>` | Local HTTP cache location / lifetime |
| `--user-agents-list <file>` | UA list file used by `--random-user-agent` |
| `--multicall-max-passwords <n>` | Passwords per `xmlrpc-multicall` request |
| `-h` / `--help` / `--hh` | Short / full help |

> When the target root redirects (e.g. `http://site/` → a CDN or `https://`), a plain scan can abort with *"The remote website is up, but does not seem to be running WordPress"*. Point `--url` at the real WordPress path and add `--ignore-main-redirect --force`.

---

## Output

| Flag | Description |
|------|-------------|
| `-o <file>` / `--output` | Write results to a file |
| `-f <format>` / `--format` | `cli` (default), `cli-no-color`, `cli-no-colour`, `json` |
| `--no-banner` | Suppress the ASCII banner |
| `-v` / `--verbose` | Verbose output |

**Parse JSON (Python):**
```python
import json
data = json.load(open('out.json'))
for slug, p in (data.get('plugins') or {}).items():
    vulns = p.get('vulnerabilities', [])
    if vulns:
        print(slug, p.get('version', {}).get('number'), [v['title'] for v in vulns])
```

---

## Common Commands

```bash
# Default scan (version, theme, vp, config backups)
wpscan --url https://target.com

# With CVE data from the vuln DB
wpscan --url https://target.com --api-token YOUR_TOKEN

# Full enumeration sweep with CVE mapping, JSON out
wpscan --url https://target.com --api-token YOUR_TOKEN \
  --enumerate ap,at,cb,dbe,u -f json -o wp.json

# Vulnerable plugins only (fast, low noise)
wpscan --url https://target.com --api-token YOUR_TOKEN --enumerate vp

# Enumerate usernames (bounded ID range)
wpscan --url https://target.com --enumerate u1-30

# Password attack: known user against a wordlist via xmlrpc
wpscan --url https://target.com -U admin -P /usr/share/wordlists/rockyou.txt \
  --password-attack xmlrpc-multicall --max-threads 10

# When xmlrpc is blocked, fall back to wp-login
wpscan --url https://target.com -U admin -P rockyou.txt --password-attack wp-login

# Stealthier: passive detection, throttled, random UA, ignore TLS errors
wpscan --url https://target.com --detection-mode passive \
  --random-user-agent --throttle 800 --max-threads 5 --disable-tls-checks

# Authenticated scan with a session cookie
wpscan --url https://target.com --cookie-string "wordpress_logged_in=...; "

# Force scan of a target that hides it's WordPress
wpscan --url https://target.com --force
```

---

## Caveats

- **Authorization.** Only scan WordPress sites you own or are explicitly authorized to test. `ap` enumeration and password attacks generate heavy, attributable traffic.
- **API token is decisive for CVEs.** Without `--api-token` you get versions but no vulnerability matching; the free tier caps daily API calls, after which CVE data silently stops.
- **Non-zero exit ≠ failure.** WPScan signals findings via exit code; rely on the JSON output (`scan_aborted`, `vulnerabilities`) to distinguish a successful scan-with-findings from an actual error.
- **`ap`/`at` are aggressive and slow.** Brute-forcing every plugin/theme path floods the server and trips WAFs. Prefer `vp`/`vt` unless completeness is required.
- **xmlrpc may be disabled.** Many hardened sites block `/xmlrpc.php`; password attacks then need `--password-attack wp-login`, which is slower and more likely to lock accounts.
- **WAF / rate limiting.** Cloudflare and security plugins (Wordfence) block or throttle WPScan; use `--throttle`, `--random-user-agent`, lower `--max-threads`, or a proxy — and accept reduced coverage.
- **Account lockout risk.** Brute-forcing can lock out real users and create audit-log noise. Confirm this is in scope.
- **False positives.** Version-based vuln matching can flag back-ported/patched versions as vulnerable; verify before reporting.

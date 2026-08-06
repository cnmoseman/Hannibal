---
name: web-enumeration
description: 'Enumerates and fingerprints web applications during recon — sensitive-file
  and config discovery (.env, .git, wp-config, Dockerfile, composer/package manifests,
  Spring actuator, swagger/api-docs), technology-stack and server fingerprinting
  (whatweb, wappalyzer, httpx, Server/X-Powered-By headers), content and directory
  discovery (ffuf, feroxbuster, gobuster), virtual-host enumeration, path-traversal
  and encoding bypasses for blocked files, exposed-log mining (emails, JWTs, SQL,
  stack-trace paths), and CDN/cache detection (Varnish, CloudFront, Cloudflare). Use
  when mapping a web target''s attack surface, fingerprinting its stack, hunting
  exposed files/config/secrets, enumerating vhosts, or confirming a leak is real
  versus an SPA catch-all. Activates for /.env /.git /actuator /swagger probes,
  whatweb/httpx/ffuf runs, Host-header vhost fuzzing, and X-Cache/Via header checks.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- web-enumeration
- fingerprinting
- tech-stack
- whatweb
- wappalyzer
- httpx-toolkit
- ffuf
- sensitive-files
- vhost-enumeration
- path-traversal
- recon
- ATT&CK-T1595.002
- ATT&CK-T1592.002
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1595.002
- T1592.002
owasp:
- A05:2021-Security-Misconfiguration
related_skills:
- js-secrets-extraction
- hunt-idor
- hunt-sqli
---
# Web Application Enumeration

## When to Use

Run this skill on every web target immediately after port discovery. It maps the attack
surface — what stack the app runs, which files and config it exposes, what virtual hosts share
the IP, and what an exposed log leaks. Success rate is high on neglected infrastructure, and a
single hit (`.env`, `.git`, an open actuator) frequently cascades into full credential access.

This is the recon foundation that feeds every later vuln-class hunt: the tech-stack fingerprint
decides which SQLi/XSS payloads apply, discovered endpoints become IDOR/SSRF candidates, and
leaked config becomes direct access.

**Authorization:** only enumerate targets inside an explicit, written engagement scope. Much of
this is **active** (it sends requests and can trip WAFs, rate limits, and IDS), unlike purely
passive OSINT — confirm the host, its ports, and any sibling vhosts/IPs are in scope before
fuzzing. Throttle to avoid degrading the target, and never download or exfiltrate real customer
data found in an exposed file beyond what proves the exposure.

## Prerequisites

- `httpx` / `whatweb` / a Wappalyzer source for fingerprinting; `ffuf` + SecLists for content
  discovery.
- `curl` for header inspection and manual file probes.
- Python 3 with `requests` for the batch probe scripts below.
- `git-dumper` (https://github.com/arthaud/git-dumper) for reconstructing an exposed `.git`.

## The Catch-All Verification Gate (read first — non-negotiable)

**A 200 OK is not a finding. SPAs, commerce platforms, and some CDNs return 200 with the
homepage for *any* path.** Confirm a real exposure before reporting it.

**NOT a leak:**
- A 200 whose body is the HTML homepage (`<!doctype html>`/`<html>`) for `/.env` — that's a
  catch-all, not an env file.
- A 200 for a random control path like `/nonexistent-test-path-xyz` — proves the host answers
  everything 200; treat all 200s as suspect until keyword-verified.

**IS a leak:**
- `/.env` whose body contains `DB_`, `APP_`, `_KEY`, or `_SECRET` lines.
- `/.git/config` containing `[core]`; `/.git/HEAD` containing `ref:`.
- `phpinfo()` output containing `PHP Version`; an actuator returning real bean/env JSON.

**Workflow:** probe a known-bad control path first to detect catch-all behavior → for each hit,
require a content keyword specific to the file type → only then flag it. A 401/403 means the
file *exists but is blocked* (worth noting and bypass-testing), which is different from a 200
catch-all.

## Workflow

### Step 1 — Fingerprint the stack
```bash
whatweb -a 3 https://target.com
httpx-toolkit -u https://target.com -title -tech-detect -server -status-code -web-server
curl -sI https://target.com | grep -iE "server|x-powered-by|set-cookie|x-aspnet|x-generator"
```
The fingerprint (PHP/Laravel, Node/Express, Spring, WordPress, Vite/React) drives which
sensitive paths and which later payloads matter.

### Step 2 — Scan for sensitive files (keyword-verified)
```python
import requests
base = "https://target.com"
files = [
    "/.env", "/.env.production", "/.env.local", "/.env.bak", "/config/.env",
    "/.git/config", "/.git/HEAD", "/.git/index", "/.git/logs/HEAD", "/.git/packed-refs",
    "/storage/oauth-private.key", "/storage/logs/laravel.log",
    "/Dockerfile", "/docker-compose.yml", "/composer.json", "/composer.lock",
    "/package.json", "/package-lock.json", "/yarn.lock", "/requirements.txt",
    "/wp-config.php", "/wp-config.php.bak", "/wp-content/debug.log",
    "/phpinfo.php", "/info.php", "/web.config", "/.htaccess",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/heapdump", "/actuator/mappings",
    "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs", "/graphql", "/graphiql",
    "/server-status", "/server-info", "/.well-known/security.txt",
]
# Detect catch-all first
control = requests.get(base + "/nonexistent-test-path-xyz", timeout=10, allow_redirects=False)
catchall = control.status_code == 200 and ("<html" in control.text.lower() or "<!doctype" in control.text.lower())
for f in files:
    try:
        r = requests.get(base + f, timeout=10, allow_redirects=False)
        body = r.text[:300].lower()
        is_html = "<!doctype" in body or "<html" in body
        if r.status_code == 200 and len(r.text) > 20:
            if catchall and is_html and not any(k in body for k in
                ["db_", "app_", "_key", "_secret", "password", "token", "php version", "[core]"]):
                print(f"CATCHALL {f} ({len(r.text)}b) — homepage, not a leak")
            else:
                print(f"HIT {f} ({len(r.text)}b): {r.text[:150]!r}")
        elif r.status_code in (401, 403):
            print(f"LOCK {f} -> {r.status_code} (exists, blocked — try bypass)")
        elif r.status_code in (301, 302):
            print(f"REDIR {f} -> {r.status_code}")
    except Exception:
        pass
```

### Step 3 — Content / directory discovery
```bash
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -u "https://target.com/FUZZ" -mc 200,301,401,403 -ac -of csv -o ffuf.csv
```
`-ac` (auto-calibrate) filters catch-all noise; review 401/403 as "exists, blocked".

### Step 4 — Path-traversal / encoding bypass for blocked files
```python
paths = [
    "/../.env", "/%2e%2e/.env", "/..%2f.env",
    "/public/../.env", "/storage/../.env", "/app/../.env",
    "/.env%00.html", "/.env%23",
]
for p in paths:
    try:
        r = requests.get(base + p, timeout=10, allow_redirects=False)
        if r.status_code == 200 and ("DB_PASSWORD" in r.text or "APP_KEY" in r.text):
            print(f"BYPASS {p}")
    except Exception:
        pass
```

### Step 5 — Virtual-host enumeration
Hit the raw IP with varied `Host:` headers — internal/dev vhosts often expose what the public
name hides:
```python
for host in ["target.com","admin.target.com","api.target.com","dev.target.com","internal","localhost"]:
    try:
        r = requests.get("http://SERVER_IP/.env", headers={"Host": host}, timeout=5)
        if "APP_KEY" in r.text or "DB_PASSWORD" in r.text:
            print(f"VHOST .env exposed via Host: {host}")
    except Exception:
        pass
```
Or fuzz with ffuf: `ffuf -w vhosts.txt -u http://SERVER_IP/ -H "Host: FUZZ.target.com" -ac`.

### Step 6 — Mine an exposed log
```python
import re
log = requests.get(base + "/storage/logs/laravel.log", timeout=30).text
for e in sorted(set(re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', log))):
    if not e.endswith(('.png','.jpg','.svg','.css','.js','.ico','.woff')):
        print("EMAIL", e)
for j in set(re.findall(r'eyJ[\w\-]{20,}\.[\w\-]{20,}\.[\w\-]{20,}', log)):
    print("JWT", j[:80] + "...")
for s in set(re.findall(r'(?:SQL:|query:)\s*(.+?)(?:\\|$)', log)):
    if len(s) > 10: print("QUERY", s[:200])
```

### Step 7 — CDN / cache fingerprint
```bash
curl -sI "https://target.com/" | grep -iE "age:|x-cache|via:|cf-cache-status|server:"
# Via: 1.1 varnish → Varnish    X-Cache: Hit from cloudfront → CloudFront
# Cf-Cache-Status: HIT → Cloudflare
```
Cache behavior matters later (cache-poisoning, WAF-edge bypass via direct-IP/alt-ports).

## Probe & Bypass Reference

```
# Sensitive files      /.env /.git/config /wp-config.php.bak /storage/oauth-private.key
# Framework leaks       /actuator/env /actuator/heapdump  /v3/api-docs  /_profiler  /debug
# Traversal/encoding    /..%2f.env  /%2e%2e/.env  /public/../.env  /.env%00.html
# vHost pivots          Host: admin|api|dev|internal|localhost  → raw IP
# WAF edge bypass       alt ports 8443/8080, direct IP, vhost split
```
Rate-limit politeness: add 2–6s jitter; rotate egress (Tor circuit) only if scope permits.

## Verification Gate (before reporting)

Confirm all three — the recon grounding check:

1. **Is the finding real, not a catch-all?** The body contains a file-type-specific keyword
   (`DB_`/`APP_KEY` for `.env`, `[core]` for `.git/config`, `PHP Version` for phpinfo) — not the
   homepage returned for every path. Re-run against `/nonexistent-test-path-xyz` to be sure.
2. **What does it expose, concretely?** Name the credential/secret/endpoint and what it unlocks
   (DB login, mail/API key, source via `.git`). "A file returned 200" is not impact.
3. **Reproducible in 10 minutes from scratch?** A single `curl` reproduces the exposed content,
   the path is still live, and a second person can follow the steps without your session state.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Catch-all 200** | Host returns 200 + homepage for any path — the top web-enum false positive |
| **vHost enumeration** | Varying the `Host:` header against one IP to reach name-based virtual hosts |
| **Spring actuator** | Spring Boot management endpoints (`/actuator/env`, `/heapdump`) that leak config/secrets |
| **Source-control leak** | Exposed `/.git` reconstructable into full source via git-dumper |
| **Path-traversal bypass** | Encoding/`../` tricks that reach a file the server blocks by literal path |

## Tools & Systems

- **whatweb / httpx / Wappalyzer** — tech-stack and server fingerprinting
- **ffuf / feroxbuster** — content and vhost discovery with auto-calibration against catch-alls
- **curl** — header inspection, manual file probes, CDN/cache detection
- **git-dumper** — reconstruct source from an exposed `.git` directory

## Common Pitfalls

- **Trusting a 200.** SPA/commerce/CDN catch-alls return 200 + homepage for everything —
  keyword-verify every hit (see the Catch-All Gate).
- **Following redirects on probes.** `-L` can mask a real response (e.g. an XMLRPC 200 POST) —
  probe with `allow_redirects=False` / without `-L`.
- **Ignoring 401/403.** "Exists but blocked" is a lead — try traversal/encoding bypasses and
  alternate ports/vhosts.
- **Hammering the target.** No jitter trips rate limits and pollutes results — add 2–6s delays.
- **Reporting the file, not the impact.** Tie the exposure to a concrete credential/endpoint.

## Related Skills & Chains

- **js-secrets-extraction** — the natural next step: once you've fingerprinted a modern SPA,
  pull its JS bundles/source maps for keys and internal endpoints.
- **hunt-idor** — endpoints discovered here (swagger/api-docs, actuator mappings) become the
  object-reference targets for IDOR/BOLA testing.
- **hunt-sqli** — the stack fingerprint (PHP/MySQL vs Node/Mongo) selects which injection
  payloads to try against discovered parameters.
- This is primarily route/surface-mapping recon — drive vuln hunts from its output rather than
  from search-engine dorks.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from field recon notes; see
the source repo for the original case write-ups.*

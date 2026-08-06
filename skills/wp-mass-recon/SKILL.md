---
name: wp-mass-recon
description: 'Mass WordPress reconnaissance across many domains in parallel — detects WordPress
  presence and triages it for common exposures in a single pass: REST-API user enumeration
  (/wp-json/wp/v2/users, ?author=N redirect, author sitemaps), plugin/theme enumeration and
  version→CVE mapping (readme.txt, style.css, /wp-content/plugins/ paths), XML-RPC presence and
  system.multicall / pingback amplification (xmlrpc.php), CORS credential reflection on wp-json
  (Access-Control-Allow-Credentials: true with reflected Origin), open user registration
  (wp-login.php?action=register), and sensitive config/backup leaks (.env, wp-config.php.bak,
  wp-config.php~, .git/config, debug.log, backup.sql) with content-based false-positive filtering.
  Includes a verification/false-positive discipline (confirm a real enumerated fact, not a 200 or
  a redirect) and scoring to rank deep-dive targets. Use when starting recon on a batch of 10+
  domains, doing sector-wide WordPress triage, or after subfinder/crt.sh produces a target list.
  Activates for WordPress, wp-json, wp/v2/users, xmlrpc.php, ?author=, readme.txt, wp-login
  register, httpx, and nuclei.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- wordpress
- mass-recon
- user-enumeration
- plugin-enumeration
- xmlrpc
- cors
- source-leak
- recon
- bug-bounty
- ATT&CK-T1595
- ATT&CK-T1590
- OWASP-A05
- CWE-200
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1595
- T1590
- T1592
owasp:
- A05:2021-Security-Misconfiguration
related_skills:
- source-leak-hunt
- api-noauth-hunt
- hunt-auth-bypass
---
# WordPress Mass Reconnaissance

## When to Use

Use this skill when you have a batch of domains (10+) and want maximum confirmed findings per
minute against WordPress targets. In a single parallel pass it detects WordPress presence, then
triages each site for REST-API user enumeration, plugin/theme versions (→ CVE), XML-RPC exposure,
CORS credential reflection, open registration, and sensitive file leaks. WordPress is a large
share of SMB and sector sites, so a sector list (law firms, HVAC, roofing, dental, etc.) from
`subfinder`/`crt.sh` is the ideal input.

This is a recon sweep, not an exploit step — its job is to surface and **confirm** exposures and
rank deep-dive candidates:

- **User enumeration** — `wp-json/wp/v2/users`, `?author=N`, author sitemaps → valid usernames for
  later password attacks.
- **Plugin/theme version → CVE** — `readme.txt`/`style.css` versions matched to known CVEs.
- **XML-RPC** — `system.multicall` (brute amplification) and `pingback` (SSRF/DDoS) surface.
- **CORS credential reflection**, **open registration**, **config/backup leaks**.

**Authorization:** only scan hosts covered by an explicit, written engagement scope. Mass scanning
generates substantial traffic and hits auth surfaces — throttle (WP Engine/Hostinger rate-limit
after ~50 requests), use jitter, and never use enumerated usernames or recovered files outside what
the scope permits.

## Prerequisites

- `curl`, `httpx`, `python3` (+ `jq`); optionally `nuclei` (`http/wordpress`, `exposures`) and
  `wpscan` for deeper per-target work.
- A target list (e.g. `domain|company|sector` per line) from `subfinder`/`crt.sh`.
- A scratch output directory; `concurrent.futures.ThreadPoolExecutor` (Python) for speed.
- A real browser User-Agent (Chrome/125 has ~0% block rate; `curl`/Python UAs get blocked more).

## Verification Gate (read first — non-negotiable)

A 200 or a redirect is **not** a finding. SPAs return 200 for any path, login forms render on
`?action=register` without allowing it, and `?author=1` redirects even when enumeration is closed.
The grounding discipline: record an **enumerated fact you confirmed**, not one you inferred.

**NOT confirmation:**
- HTTP 200 alone on `wp-login.php` or a source path — presence/SPA catch-all, not an exposure.
- A login form appearing on `wp-login.php?action=register` — most sites show it without open reg.
- `?author=1` returning a 301 — could redirect regardless of whether the username leaks.
- An `xmlrpc.php` 200 — the file may exist but methods can be disabled.

**IS confirmation:**
- **Users:** `wp-json/wp/v2/users` returns a JSON list with real `slug`/`name`, or `?author=N`
  redirects to `/author/<realusername>/`.
- **CORS:** the response header literally shows `Access-Control-Allow-Credentials: true` **and**
  reflects your `Origin`.
- **XML-RPC:** a `system.listMethods` POST returns `<string>` method names including
  `system.multicall`.
- **Open reg:** the page contains all of `register` + `user_login` + `wp-submit` (the 3-string check).
- **Source leak:** the body matches the file type (`DB_`/`_KEY`/`[core]`/`CREATE TABLE`), not SPA HTML.

**Workflow:** probe → verify the body/header matches the claim → record only confirmed facts →
score and rank. An unverified 200/redirect is dropped.

## Workflow

### Step 1 — Target prep and live-host discovery
```bash
# Build a list from crt.sh sector keywords, then find live hosts + tech
for s in landscaping roofing hvac pools plumbing; do
  curl -sk "https://crt.sh/?q=%25.${s}%25&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g'
done | sed 's/^www\.//' | sort -u > unique_domains.txt
httpx-toolkit -silent -l unique_domains.txt -threads 50 -tech-detect -status-code -title -o alive.txt
awk '{print $1}' alive.txt | grep -E '^https?://' > urls.txt
```

### Step 2 — Parallel triage (Python ThreadPoolExecutor, ~20 workers)
Each worker confirms (not just 200) every check and scores the target. Save as `wp_mass.py`:
```python
import concurrent.futures, subprocess, json
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0 Safari/537.36"
def raw(url, method="GET", data=None, headers=None, t=8):
    cmd = ["curl","-sk","-m",str(t),"-A",UA,"-X",method,url]
    for h in (headers or []): cmd += ["-H",h]
    if data: cmd += ["--data",data]
    return subprocess.run(cmd, capture_output=True, timeout=t+5).stdout.decode("utf-8","ignore")
def test(domain):
    proto = next((p for p in ("https","http") if raw(f"{p}://{domain}/",t=6)), None)
    if not proto: return None
    base = f"{proto}://{domain}"
    if "wp-json" not in raw(f"{base}/wp-json/") and "wordpress" not in raw(f"{base}/wp-login.php").lower():
        return {"domain":domain,"is_wp":False}
    score, found = 1, ["wordpress"]
    try:
        d = json.loads(raw(f"{base}/wp-json/wp/v2/users"))
        if isinstance(d,list) and d and d[0].get("slug"): found.append(f"users_{len(d)}"); score += 2
    except Exception: pass
    h = raw(f"{base}/wp-json/wp/v2/users", headers=["Origin: https://evil.com"])  # body+headers via -i below
    cors = raw(f"{base}/wp-json/wp/v2/users", method="GET",
               headers=["Origin: https://evil.com"], t=8)
    hdr = subprocess.run(["curl","-skI","-A",UA,"-H","Origin: https://evil.com",
                          f"{base}/wp-json/wp/v2/users"], capture_output=True, timeout=12).stdout.decode().lower()
    if "access-control-allow-credentials: true" in hdr and "evil.com" in hdr:
        found.append("cors_credentialed"); score += 3
    xml = raw(f"{base}/xmlrpc.php", method="POST",
              data='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>')
    if "system.multicall" in xml: found.append("xmlrpc_multicall"); score += 3
    elif "<string>" in xml and "methodName" not in xml[:50]: found.append("xmlrpc_active")
    reg = raw(f"{base}/wp-login.php?action=register").lower()
    if all(s in reg for s in ("register","user_login","wp-submit")): found.append("reg_open"); score += 2
    sev = "CRITICAL" if score>=8 else "HIGH" if score>=5 else "MEDIUM" if score>=3 else "LOW"
    return {"domain":domain,"severity":sev,"score":score,"findings":found}
targets = [l.split("|")[0].strip() for l in open("urls.txt") if l.strip()]
with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
    for f in concurrent.futures.as_completed({ex.submit(test,t):t for t in targets}):
        r = f.result()
        if r and r.get("score",0) > 0:
            print(f"[{r['severity']:>8}] {r['domain']:40s} | {r['score']:2d} | {', '.join(r['findings'])}")
```

### Step 3 — User enumeration (cross-check the REST result)
```bash
curl -sk "$URL/wp-json/wp/v2/users" | jq -r '.[].slug'        # real usernames
curl -skI "$URL/?author=1" | grep -i "^location:"             # → /author/<username>/ confirms
curl -sk "$URL/wp-sitemap-users-1.xml"                        # author sitemap (newer cores)
```

### Step 4 — Plugin/theme version → CVE
```bash
# Versions from readme/style, then map to known CVEs
curl -sk "$URL/wp-content/plugins/<plugin>/readme.txt" | grep -i "stable tag"
curl -sk "$URL/wp-content/themes/<theme>/style.css"   | grep -i "version"
# Optional deeper pass:
wpscan --url "$URL" --enumerate vp,vt,u --no-update --random-user-agent
nuclei -u "$URL" -tags wordpress,cve -severity medium,high,critical
```

### Step 5 — XML-RPC method confirmation
```bash
curl -sk -X POST "$URL/xmlrpc.php" \
  -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>' \
  | grep -o "system.multicall\|pingback.ping"   # multicall = brute amplification; pingback = SSRF/DDoS
```

### Step 6 — Source/backup leaks (content-verified)
```bash
for p in .env wp-config.php.bak "wp-config.php~" .git/config debug.log backup.sql info.php phpinfo.php; do
  body=$(curl -sk --max-time 5 "$URL/$p" | head -c 500)
  echo "$body" | grep -qiE 'DB_|APP_|_KEY|_SECRET|password|mysql|\[core\]|PHP Version|CREATE TABLE' \
    && echo "VERIFIED leak: /$p"
done
```

### Step 7 — Consolidate and rank
Sort confirmed findings by score; treat score ≥ 6 (e.g. WP + users + XML-RPC multicall, or a
verified leak) as a deep-dive candidate. Hand usernames to password testing, plugin CVEs to
exploitation, and verified leaks to source-leak-hunt.

## Check / Signal Reference

| Check | Command | Confirmed signal (not just 200) |
|-------|---------|---------------------------------|
| WP detection | `curl -skI "$URL/wp-login.php"` ; `/wp-json/` | login form / `wp-json` routes present |
| User enum (REST) | `curl -sk "$URL/wp-json/wp/v2/users"` | JSON list with real `slug`/`name` |
| User enum (author) | `curl -skI "$URL/?author=1"` | 301 → `/author/<username>/` |
| CORS | `curl -skI "$URL/wp-json/wp/v2/users" -H "Origin: https://evil.com"` | `ACAC: true` + reflected Origin |
| XML-RPC | `POST xmlrpc.php system.listMethods` | `<string>system.multicall</string>` |
| Open reg | `curl -sk "$URL/wp-login.php?action=register"` | `register`+`user_login`+`wp-submit` all present |
| Plugin version | `readme.txt` "Stable tag" / `style.css` "Version" | version string → matched CVE |
| Source leak | per-path curl + body grep | body matches file type, not SPA HTML |

Scoring: WP +1, users +2, CORS +3, XML-RPC multicall +3, open reg +2 → ≥8 CRITICAL, ≥5 HIGH,
≥3 MEDIUM, ≥1 LOW.

## Validation Gate (before reporting)

Confirm all three — the grounding gate that separates a finding from a 200:

1. **What can the attacker do now?** Show a confirmed fact: real usernames returned/redirected, a
   `ACAC: true`+reflected-Origin header, a `system.multicall` method list, an open-registration
   3-string match, or a content-verified leak — not a bare 200 or a redirect.
2. **What does the victim lose?** Username disclosure → targeted brute (Medium); CORS credential
   reflection → cross-origin data theft (High); XML-RPC multicall → brute amplification / pingback
   SSRF (Medium/High); verified config leak → credentials (Critical). Grade by the confirmed fact.
3. **Reproducible in 10 minutes from scratch?** One curl per check reproduces the confirmed signal,
   and a second person follows the steps to the same usernames/header/methods/file.

## Key Concepts

| Term | Definition |
|------|-----------|
| **REST user enum** | `/wp-json/wp/v2/users` returning real usernames — feeds password attacks |
| **CORS credential reflection** | `ACAC: true` with a reflected `Origin` → authenticated cross-origin reads |
| **XML-RPC multicall** | `system.multicall` batches login attempts — brute-force amplification |
| **Pingback** | `pingback.ping` makes the server fetch a URL — SSRF / reflective DDoS |
| **Content verification** | Confirming a leak body matches the file type, not trusting HTTP 200 |
| **Score-and-rank** | Weighting confirmed findings to prioritize deep-dive targets |

## Tools & Systems

- **httpx** — fast live-host discovery + tech detection across the batch
- **curl + python ThreadPoolExecutor** — the parallel confirm-not-200 triage engine
- **wpscan** — deeper per-target plugin/theme/user enumeration and CVE mapping
- **nuclei** — `wordpress`/`cve`/`exposures` templates as a cross-check
- **jq** — parse the REST user JSON to extract real slugs

## Common Pitfalls

- **Trusting HTTP 200.** SPAs and parking pages return 200 for everything — verify the body/header
  matches each claim (see the Verification Gate).
- **Registration false positives.** A login form on `?action=register` is not open reg — require the
  3-string match.
- **`?author=1` redirect assumptions.** A 301 only confirms enumeration if it lands on
  `/author/<username>/` — read the Location.
- **XML-RPC 200 ≠ active.** Confirm with `system.listMethods` returning `<string>` methods, not the
  bare status.
- **WAF/rate-limit blindness.** WP behind Cloudflare may hide; throttle, jitter, and use a browser
  UA — and check `/blog/`, `/wp/` subpaths, not just root.

## Related Skills & Chains

- **source-leak-hunt** — the config/backup-leak phase here is a focused subset; hand verified
  `.env`/`wp-config.php.bak` hits to it for full credential harvesting.
- **api-noauth-hunt** — `wp-json` REST exposure (user enum, CORS, unauthenticated routes) is a
  WordPress instance of unauthenticated-API access; the real-data-not-200 discipline is shared.
- **hunt-auth-bypass** — enumerated usernames + XML-RPC `system.multicall` feed credential attacks
  and login-rate-limit bypass.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from large-scale WordPress recon
experience; see the source repo for the original notes.*

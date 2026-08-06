---
name: js-secrets-extraction
description: 'Extracts secrets and hidden attack surface from JavaScript bundles and
  source maps during recon — hardcoded API keys, tokens, and credentials (AWS AKIA,
  Google/Firebase AIza, Stripe sk_live/pk_live, Auth0, Supabase anon keys, JWTs),
  build-time env vars (VITE_*, REACT_APP_*, NEXT_PUBLIC_*), internal API base URLs
  and endpoints, and undisclosed routes from Webpack/Vite/esbuild bundles. Covers
  bundle download and grep, .map source-map reconstruction of original sourcesContent,
  per-port admin-bundle analysis, secret regex catalogs, and live key validation
  (don''t report a key without confirming it works). Use when a target runs a modern
  SPA (React/Angular/Vue), uses Firebase/Supabase/Auth0, or after web enumeration to
  mine client-side code for keys and endpoints. Activates for .js / .js.map fetches,
  apiKey/AIza/AKIA/eyJ pattern hunts, LinkFinder/SecretFinder runs, and source-map
  reconstruction. Pairs with web-enumeration.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- js-secrets
- API-keys
- JWT
- source-maps
- secret-extraction
- LinkFinder
- SecretFinder
- endpoints
- SPA-recon
- supabase
- firebase
- recon
- ATT&CK-T1592.002
- ATT&CK-T1552.001
- CWE-540
- CWE-200
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1592.002
- T1552.001
owasp:
- A05:2021-Security-Misconfiguration
related_skills:
- web-enumeration
- hunt-idor
- hunt-ssrf
---
# JavaScript Secret & Endpoint Extraction

## When to Use

Run this skill after initial web enumeration, especially when the target is a modern SPA
(React, Angular, Vue) or uses Firebase, Supabase, or Auth0. Bundlers (Webpack, Vite, esbuild)
routinely ship hardcoded API keys, internal API URLs, build-time env vars (`VITE_*`,
`REACT_APP_*`, `NEXT_PUBLIC_*`), and undisclosed routes inside the client JavaScript — and on
many targets this yields more than directory brute-forcing.

The two prizes are **secrets** (keys/tokens that grant direct access) and **hidden attack
surface** (internal endpoints and routes that become IDOR/SSRF/auth targets). Source maps,
when present, hand you the original un-minified source — often with comments and config intact.

**Authorization:** only analyze JS from in-scope targets under a written engagement. Fetching
and grepping public bundles is low-impact recon, but **validating** a discovered key sends a
request to (and may create state in) a live third-party service — only validate keys belonging
to the in-scope org, do not exfiltrate data the key unlocks, and never use a found credential
to pivot beyond what proves the exposure.

## Prerequisites

- `curl` to fetch HTML and JS; Python 3 (`requests`, `re`, `json`) for batch grep and
  source-map parsing.
- A secret-regex catalog (below) or tools like `SecretFinder` / `LinkFinder` / `trufflehog`.
- A source-map reconstructor (`sourcemapper`, or the `sourcesContent` parser below).
- Knowledge of all open ports/hosts from web-enumeration — admin bundles often live on a
  separate port (8080/8081/8084) with different secrets.

## The Live-Key Verification Gate (read first — non-negotiable)

**A string that matches a key regex is a candidate, not a finding.** Many "keys" are
placeholders, expired, public-by-design (e.g. some Firebase web API keys), or false-positive
hex/UUID matches.

**NOT confirmation:**
- A regex match alone (`AIza...`, `eyJ...`) with no test — could be a public/sample/rotated key.
- A "secret" that's a documented public identifier (a Firebase web `apiKey` is meant to be
  client-side; it's only a finding if it unlocks something it shouldn't, e.g. open Firestore).
- A minified single-char variable that merely *looks* like a token.

**IS confirmation:**
- A live test returns authenticated data or a success response (see Step 6).
- A Supabase anon key returns rows from a table it shouldn't, or a Stripe `sk_live` authenticates.
- An internal API base URL resolves and answers requests (becomes attack surface, not a secret).

**Workflow:** extract candidate → classify (secret vs public identifier vs endpoint) →
validate the secret live against its service, in scope → report only confirmed-live keys and
genuinely reachable internal endpoints. Retract any candidate that fails its live test.

## Workflow

### Step 1 — Enumerate and download bundles
```bash
curl -s "https://target.com" > index.html
grep -oP 'src="[^"]*\.js"' index.html | cut -d'"' -f2 | while read js; do
  case "$js" in /*) url="https://target.com$js";; *) url="$js";; esac
  curl -s "$url" -o "$(basename "$js")"
done
```

### Step 2 — Grep bundles for secrets
```bash
grep -rPn "(apiKey|api_key|API_KEY|token|secret|password|clientId|client_id|auth0|firebase|supabase)[\"']?\s*[:=]\s*[\"'][^\"']{8,}" *.js
```

### Step 3 — Check for source maps (the jackpot)
```bash
curl -sI "https://target.com/assets/index-abc123.js.map"
curl -sI "https://target.com/static/js/main.12345.js.map"
```
A 200 means the original source is reconstructable — pull it and parse `sourcesContent`.

### Step 4 — Reconstruct and mine source-map content
```python
import json, re
data = json.loads(open("bundle.js.map").read())
all_source = " ".join(data.get("sourcesContent", []) or [])
patterns = {
    "password": r'[\"\']([^\"\']*(?:password|passwd|pwd)[^\"\']*)[\"\']\s*[:=]\s*[\"\']([^\"\']+)[\"\']',
    "token":    r'[\"\']([^\"\']*(?:token|jwt|api_key|apikey|secret)[^\"\']*)[\"\']\s*[:=]\s*[\"\']([^\"\']+)[\"\']',
}
for name, pat in patterns.items():
    for m in re.findall(pat, all_source, re.IGNORECASE)[:10]:
        print(f"[{name}] {m}")
print("source files:", len(data.get("sources", [])))
```

### Step 5 — Analyze every port (admin bundles differ)
Modern deployments serve the public SPA on 443 and admin/API on a side port. Admin bundles
carry different (often more sensitive) secrets and reveal the backend they talk to:
```bash
for port in 443 8080 8081 8084; do
  curl -sI "https://target.com:$port/static/js/main.js.map" 2>/dev/null
  curl -sI "https://target.com:$port/assets/index.js.map" 2>/dev/null
done
```
Then pull API URLs and routes from the admin bundle:
```python
import re, requests
js = requests.get("https://target.com:8080/static/js/main.js").text
api_urls = sorted(set(re.findall(r'https?://[^"\'\s\n,)>\]]+', js)))
routes = sorted(set(re.findall(
    r'[\"\'](/[a-zA-Z0-9_/.-]*(?:admin|auth|login|token|user|config|payment|dashboard)[a-zA-Z0-9_/.-]*)[\"\']',
    js, re.IGNORECASE)))
print("API URLs:", api_urls[:20]); print("routes:", routes[:30])
```

### Step 6 — Validate live (the gate, in practice)
```bash
# Firebase web API key — only a finding if it unlocks open Firestore/Auth it shouldn't
curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIza..."
# Supabase anon key — finding if RLS is off and it returns rows
curl -s "https://PROJECT.supabase.co/rest/v1/users?limit=1" \
  -H "apikey: ANON_KEY" -H "Authorization: Bearer ANON_KEY"
# Stripe secret key
curl -s https://api.stripe.com/v1/charges -u "sk_live_...:"
```

## Secret Regex Catalog

```python
patterns = {
    "AWS Key":          r'(?:AKIA|ASIA)[A-Z0-9]{16}',
    "Google/Firebase":  r'AIza[0-9A-Za-z\-_]{35}',
    "JWT":              r'eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}',
    "Stripe":           r'(?:sk_live|pk_live)_[A-Za-z0-9]{24,}',
    "Mercado Pago":     r'APP_USR-[a-f0-9]{8,}',
    "Auth0 Domain":     r'(?:domain|auth0_domain):\s*[\"\']([^\"\']+\.auth0\.com)',
    "Auth0 Client ID":  r'(?:client_id|clientId|AUTH0_CLIENT_ID):\s*[\"\']([^\"\']{20,})',
    "Supabase URL":     r'(?:supabaseUrl|SUPABASE_URL):\s*[\"\'](https://[^\"\']+\.supabase\.co)',
    "Supabase Key":     r'(?:supabaseKey|anonKey|SUPABASE_ANON_KEY):\s*[\"\'](eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)',
    "UUID/Heroku":      r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
    "Generic Secret":   r'(?:secret|password|token|key):\s*[\"\']([^\"\']{8,})',
}
```
Batch-apply across all downloaded bundles, dedupe, then send every match through the Live-Key
Gate before reporting.

## Verification Gate (before reporting)

Confirm all three — the recon grounding check:

1. **Is the key live and not public-by-design?** A live test succeeded (Step 6), and the key
   grants access it shouldn't (a client-side Firebase `apiKey` over locked-down rules is not a
   finding; the same key over open Firestore is). A bare regex match is never enough.
2. **What does it expose, concretely?** Name what the validated key/endpoint unlocks — a
   database, a mail/payment API, an internal admin backend. For an internal API URL, confirm it
   actually resolves and answers.
3. **Reproducible in 10 minutes from scratch?** The bundle/source-map is still served, the
   extraction command reproduces the candidate, and the live test reproduces the access — no
   reliance on a cached download or expired state.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Source map (.map)** | Bundler debug file with `sourcesContent` — reconstructs original un-minified source |
| **Build-time env var** | `VITE_*`/`REACT_APP_*`/`NEXT_PUBLIC_*` inlined into the bundle at build, often secret by mistake |
| **Public-by-design key** | A client key meant to be exposed (Firebase web `apiKey`) — only a finding if backing rules are open |
| **Anon key (Supabase)** | Client key that's safe *only* with Row-Level Security on; a finding when RLS is off |
| **Endpoint harvesting** | Pulling internal API URLs/routes from JS — converts client code into server attack surface |

## Tools & Systems

- **SecretFinder / trufflehog** — regex + entropy secret detection across bundles
- **LinkFinder** — endpoint/route extraction from JS for downstream hunting
- **sourcemapper / sourcesContent parser** — reconstruct original source from `.map` files
- **curl** — bundle/map download, per-port checks, and live-key validation

## Common Pitfalls

- **Reporting an unvalidated regex match.** Placeholders, rotated, and public-by-design keys
  fail the Live-Key Gate — always test before claiming.
- **Treating a Firebase web `apiKey` as a secret.** It's client-side by design; the finding is
  open Firestore/Auth rules behind it, not the key string itself.
- **Only checking port 443.** Admin/API bundles on side ports (8080/8081) hold the real secrets
  and the backend URL — enumerate every open port.
- **Skipping source maps.** A 200 on `.js.map` hands you commented original source — far higher
  yield than grepping minified code.
- **Pivoting with a found key.** Validation proves exposure; using the key to extract real data
  exceeds recon scope.

## Related Skills & Chains

- **web-enumeration** — the upstream step that fingerprints the SPA and finds the bundle/port
  layout this skill mines; run it first.
- **hunt-idor** — internal endpoints/routes harvested from JS become the id-referencing targets
  for IDOR/BOLA testing.
- **hunt-ssrf** — internal API base URLs discovered in bundles map the internal surface an SSRF
  could reach, and seed url-parameter candidates.
- Drive these chains from extracted endpoints rather than search-engine dorks — the JS itself is
  the discovery source.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from field recon notes; see
the source repo for the original case write-ups.*

---
name: hunt-subdomain
description: 'Hunts subdomain takeover on an organization''s DNS — dangling CNAME/ALIAS/NS
  records that point at unclaimed third-party infrastructure an attacker can register and then
  serve content from. Covers enumeration (subfinder, amass, assetfinder, crt.sh certificate
  transparency), dangling-record detection (dig CNAME + NXDOMAIN on the target, NS delegation
  to inactive zones), service fingerprinting against can-i-take-over-xyz signatures (S3
  NoSuchBucket, GitHub Pages "There isn''t a GitHub Pages site here", Azure 404 Web Site not
  found, Heroku "No such app", Fastly "unknown domain", Shopify, UserVoice, Zendesk, Vercel),
  automated scanners (subjack, subzy, nuclei takeover templates), and claimability proof —
  registering the resource and serving a unique marker. Escalates a takeover into real impact:
  OAuth redirect_uri allowlist → account takeover, parent-scoped cookie (Domain=.target.com) →
  session fixation, CSP script-src allowlist → persistent XSS, CORS regex match → credentialed
  API read, DKIM/SPF host → brand phishing. Use when checking a subdomain for takeover, triaging
  a dangling CNAME, fingerprinting an unclaimed service, or proving a takeover is claimable.
  Activates for NXDOMAIN CNAME targets, *.s3.amazonaws.com / *.github.io / *.herokudns.com /
  *.vercel-dns.com / *.azurewebsites.net pointers, and takeover fingerprint strings.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- subdomain-takeover
- dangling-CNAME
- NXDOMAIN
- DNS
- fingerprint
- can-i-take-over-xyz
- S3
- Azure
- GitHub-Pages
- Fastly
- Heroku
- bug-bounty
- ATT&CK-T1190
- ATT&CK-T1584.001
- OWASP-A05
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
- T1584.001
- T1583.001
owasp:
- A05:2021-Security-Misconfiguration
related_skills:
- hunt-cors
- hunt-auth-bypass
- hunt-cloud-misconfig
- hunt-xss
---
# Hunt: Subdomain Takeover

## When to Use

Use this skill when the target owns DNS records that point at third-party infrastructure —
cloud storage, PaaS apps, CDNs, help-desk/feedback SaaS, static-site hosts. A subdomain
takeover exists when a record (usually a CNAME) still points at a provider resource that has
been **deleted or never claimed**, so an attacker can register that resource on the provider
and serve their own content from a hostname the organization trusts.

Every CNAME to a SaaS/PaaS/CDN host is a candidate; value comes from what the hostname is
trusted for. Priority targets:

- Subdomains in an **OAuth `redirect_uri` allowlist** (`auth.`, `login.`, `sso.`) — takeover → ATO
- Hosts referenced in the main app's **CSP `script-src`** or **CORS allowlist**
- Subdomains under a **parent-scoped cookie** (`Domain=.target.com`) — session fixation
- **DKIM/SPF** hosts — takeover enables authenticated brand phishing
- Abandoned `staging.`/`preview.`/`beta.`/`legacy.`/`course.` campaign infrastructure
- Post-acquisition DNS debris (CNAMEs to services the acquired brand no longer runs)

**Authorization:** only test targets covered by an explicit, written engagement scope. Claiming
a provider resource registers infrastructure under a hostname you do not own — do it only when
in scope, serve a benign unique marker (your handle + timestamp), and **release the claimed
resource** at engagement end so it cannot be abused later. Note the claim in your report.

## Prerequisites

- DNS tooling: `dig` (or `dnsx`) for CNAME/A/NS resolution.
- Enumeration: `subfinder`, `amass`, `assetfinder`, and crt.sh for certificate transparency.
- Takeover scanners: `subjack` / `subzy` and `nuclei` (the `http/takeovers` templates).
- The **can-i-take-over-xyz** fingerprint matrix (github.com/EdOverflow/can-i-take-over-xyz) —
  the authoritative "is this provider claimable" reference.
- A provider account for whichever service the dangling record points at (to prove claimability).

## The Claimability Gate (read first — non-negotiable)

**A fingerprint is not a takeover. Proving you can claim the resource and serve content is.**
This is the grounding discipline: a matching error string only says the resource *looks*
unclaimed — assert takeover only after you control what the hostname serves.

**NOT confirmation:**
- A provider error string (`NoSuchBucket`, "There isn't a GitHub Pages site here") alone — many
  providers (e.g. GitHub, Bitbucket) verify domain ownership and are **not** claimable despite
  the error; check can-i-take-over-xyz before claiming.
- A CNAME pointing at a cloud host — the resource may still be actively owned.
- A 404 from the subdomain — could be routing, not a dangling record.

**IS confirmation:**
- You **registered/claimed** the underlying resource on the provider (bucket, app, Pages repo,
  Vercel/Heroku/Zendesk project) for that exact hostname.
- Requesting `https://subdomain.target.com` returns **your** unique marker content (handle +
  timestamp), captured in a screenshot.

**Workflow:** enumerate → flag dangling CNAME (NXDOMAIN target) → fingerprint → **verify the
provider is claimable** (can-i-take-over-xyz) → claim → serve marker → screenshot. Claim
takeover only after the marker loads. A fingerprint with no successful claim ⇒ retract.

## Workflow

### Step 1 — Enumerate subdomains
```bash
subfinder -d target.com -all -silent | tee subs.txt
amass enum -passive -d target.com | tee -a subs.txt
assetfinder --subs-only target.com | tee -a subs.txt
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | tee -a subs.txt
sort -u subs.txt -o subs.txt
```

### Step 2 — Resolve CNAMEs and flag dangling records
Resolve each name, keep the CNAME chain, and flag any whose target does not resolve (NXDOMAIN)
while the parent record still exists:
```bash
cat subs.txt | dnsx -a -cname -resp -o resolved.txt
```
Bulk dangling-CNAME finder (NXDOMAIN target = prime candidate):
```bash
while read sub; do
  cname=$(dig +short CNAME "$sub" | head -1)
  if [ -n "$cname" ]; then
    a=$(dig +short A "$cname")
    [ -z "$a" ] && echo "[POTENTIAL] $sub -> $cname (NXDOMAIN)"
  fi
done < subs.txt
```
Also watch for CNAMEs to claimable provider zones: `*.s3.amazonaws.com`, `*.github.io`,
`*.herokudns.com`, `*.vercel-dns.com`, `*.azurewebsites.net`, `*.fastly.net`, `*.zendesk.com`,
and for NS delegation to an inactive/unregistered zone.

### Step 3 — Fingerprint the provider
Pull the page and match the service signature:
```bash
curl -sk "https://$sub" | grep -iE \
  "there isn't a github pages|no such bucket|the specified bucket does not exist|fastly error|this uservoice subdomain is available|no such app|sorry, this shop is currently unavailable|404 web site not found"
```

| Provider | Fingerprint string | Claimable? |
|----------|--------------------|-----------|
| Amazon S3 | `NoSuchBucket` / `The specified bucket does not exist` | Yes — claim the bucket name |
| GitHub Pages | `There isn't a GitHub Pages site here` | **Verify** — GitHub verifies domains; often not claimable |
| Azure App Service | `404 Web Site not found` | Yes — claim the `*.azurewebsites.net` name |
| Heroku | `No such app` | Yes — claim the app name |
| Fastly | `Fastly error: unknown domain` | Yes — attach the domain to a new service |
| Shopify | `Sorry, this shop is currently unavailable` | **Verify** — usually needs ownership |
| UserVoice | `This UserVoice subdomain is available` | Yes |
| Zendesk | host-not-mapped / trial-available page | Yes — register a trial, map the host |
| Vercel | deleted-project / `vercel-dns.com` dangling | Yes — add domain to a new project |

Always cross-check against **can-i-take-over-xyz** — the error string is necessary, not
sufficient; some providers verify ownership and cannot be taken over.

### Step 4 — Automate the sweep
```bash
subjack -w subs.txt -t 100 -timeout 30 -ssl -c /root/go/src/github.com/haccer/subjack/fingerprints.json -v
subzy run --targets subs.txt
nuclei -l subs.txt -t ~/nuclei-templates/http/takeovers/
```

### Step 5 — Manual confirmation per flagged host
```bash
dig CNAME subdomain.target.com +short
dig A <cname-target> +short        # empty => dangling
curl -sk https://subdomain.target.com
```

### Step 6 — Prove claimability (the Gate)
Register/claim the underlying resource on the provider for that exact hostname (S3 bucket,
GitHub Pages repo, Heroku/Vercel/Azure app, Zendesk trial), deploy a minimal page containing
your handle + timestamp, then load `https://subdomain.target.com` and screenshot your marker.
For CDN/PaaS that auto-issue TLS (Vercel, Fastly), confirm the cert is served for the target
hostname.

### Step 7 — Escalate to impact (do not stop at "claimed")
A standalone takeover triages as Informational/Low. Run the operator checklist:

1. **OAuth `redirect_uri` allowlist** contains the host → claim it, host a callback receiver,
   send the victim to `/oauth/authorize?redirect_uri=https://claimed-host/cb`, intercept the
   auth code → exchange for a session → **1-click ATO** (Critical).
2. **Parent cookie** `Set-Cookie: Domain=.target.com` → plant
   `Set-Cookie: SESSIONID=<attacker>; Domain=.target.com` from the claimed sibling → victim
   inherits the attacker session → **session fixation ATO** (High).
3. **CSP `script-src 'self' <host>`** → host JS on the claimed subdomain; it runs with the main
   app's origin, bypassing sanitizers → **persistent XSS** (Critical).
4. **CORS `Access-Control-Allow-Origin` regex** matches the host → `fetch('https://api.target.com/
   account',{credentials:'include'})` from the claimed origin → **credentialed API read** (High).
5. **DKIM/SPF** includes the host → publish attacker-authorized records → send
   `From: support@target.com` passing SPF/DKIM → **brand phishing / BEC** (High).

If none apply, file at Low/Informational and say so explicitly.

## Fingerprint / Detection Reference

```
# Dangling signal      dig +short CNAME sub  → target ;  dig +short A target → empty (NXDOMAIN)
# S3                   NoSuchBucket | The specified bucket does not exist        (claim bucket)
# GitHub Pages         There isn't a GitHub Pages site here        (verify — often NOT claimable)
# Azure App Service    404 Web Site not found                                    (claim azurewebsites name)
# Heroku               No such app                                               (claim app)
# Fastly               Fastly error: unknown domain                              (attach to new service)
# Shopify              Sorry, this shop is currently unavailable                 (verify)
# UserVoice            This UserVoice subdomain is available                     (claim)
# Vercel               deleted project / cname.vercel-dns.com dangling           (add domain to project)
# Reference            github.com/EdOverflow/can-i-take-over-xyz  (authoritative claimable matrix)
```

## Validation Gate (before reporting)

Confirm all five — this is the grounding gate that separates a finding from a guess:

1. The subdomain resolves to the **provider's** infrastructure (not an attacker-controlled NS).
2. The provider returns an error/state indicating the resource is **unclaimed**, and
   can-i-take-over-xyz confirms the provider is **claimable**.
3. You **successfully claimed** the resource on the provider for that hostname.
4. You **serve unique content** from the claimed host (handle + timestamp) — screenshot attached.
5. The **impact chain** (one of the five above) is demonstrated, or explicitly assessed as
   Low/Informational when none applies.

Reproducibility threshold: a second person completes the chain in under 10 minutes from the
flagged CNAME.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Dangling record** | A DNS record (CNAME/ALIAS/NS) pointing at a provider resource that no longer exists |
| **NXDOMAIN** | The CNAME target itself does not resolve — the strongest dangling signal |
| **Fingerprint** | A provider-specific error string that flags an unclaimed resource (necessary, not sufficient) |
| **can-i-take-over-xyz** | The community matrix of which providers are actually claimable vs ownership-verified |
| **Claimability proof** | Registering the resource and serving your own marker — the only real takeover proof |
| **Impact chain** | What the trusted hostname unlocks: OAuth ATO, cookie fixation, CSP XSS, CORS read, email spoof |

## Tools & Systems

- **subfinder / amass / assetfinder / crt.sh** — subdomain enumeration and certificate transparency
- **dig / dnsx** — CNAME/A/NS resolution and dangling detection
- **subjack / subzy / nuclei** — automated takeover fingerprinting at scale
- **can-i-take-over-xyz** — the authoritative claimable-vs-not reference; check before claiming
- **Provider consoles** (AWS S3, Azure, Heroku, Vercel, Zendesk) — to prove claimability

## Common Pitfalls

- **Reporting a fingerprint as a takeover.** The error string only suggests "unclaimed" — many
  providers verify domain ownership and are not claimable. Claim and serve a marker first.
- **Skipping can-i-take-over-xyz.** GitHub Pages and several others show takeover-like errors but
  are ownership-verified; chasing them wastes time and can look like a false report.
- **Stopping at "claimed."** A standalone takeover is Low — run the five-chain checklist to find
  the OAuth/cookie/CSP/CORS/email impact that justifies a High/Critical.
- **Missing NS-delegation takeovers.** Dangling NS records (delegation to an unregistered zone)
  are a separate, often higher-impact class than dangling CNAMEs.
- **Leaving claimed resources live.** Release the bucket/app/project at engagement end and note
  it — an unreleased claim is itself an exposure you created.
- **Treating a resolving CNAME as safe.** Wildcard `*.target.com` into a cloud provider means
  arbitrary unclaimed subdomains may still resolve to claimable infrastructure.

## Related Skills & Chains

- **hunt-cors** — a claimed subdomain that matches a permissive CORS regex yields credentialed
  cross-origin API reads (Chain 4).
- **hunt-auth-bypass** — takeover of an OAuth `redirect_uri`-allowlisted or parent-cookie-scoped
  host turns into full account takeover / session fixation (Chains 1 and 2).
- **hunt-cloud-misconfig** — a deleted S3 bucket behind a CNAME is both a cloud misconfig and a
  subdomain takeover; the two skills share the dangling-bucket sink.
- **hunt-xss** — a claimed host in the main app's CSP `script-src` executes JS in the app origin,
  bypassing sanitizers (Chain 3).
- Feeds phishing: a DKIM/SPF-host takeover authorizes mail `From: @target.com`, giving brand-
  trusted credential harvesting (Chain 5).
- Pairs with Hannibal's recon/enumeration outputs that surface the subdomain inventory this skill
  triages.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*

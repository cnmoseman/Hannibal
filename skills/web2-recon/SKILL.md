---
name: web2-recon
description: 'Orchestrates end-to-end web-application reconnaissance — the layer that ties the
  individual recon skills into one attack-surface map, distinct from single-host fingerprinting.
  Runs the full pipeline: subdomain enumeration (passive + active: subfinder, amass, assetfinder,
  crt.sh certificate transparency), live-host resolution and probing (dnsx, httpx — title/status/
  tech/CDN), content and endpoint discovery (gau, waybackurls, katana/hakrawler crawling, ffuf
  directory/parameter brute force), technology-stack fingerprinting (httpx, Wappalyzer signals,
  headers/favicon hash), JavaScript secret extraction and source-leak hunting, staging/dev
  subdomain discovery, and API-surface mapping (Swagger/OpenAPI, GraphQL introspection). Produces a
  deduplicated inventory of hosts, endpoints, parameters, tech, secrets, and API routes that feeds
  vulnerability hunting. Use at the recon phase of an engagement, when mapping an unknown target''s
  attack surface, or when sequencing the recon sub-skills. Activates for subdomain enum, live-host
  probing, content discovery, tech fingerprinting, and attack-surface orchestration. NOT for deep
  single-host fingerprinting — that is web-enumeration, which this skill sits above and calls.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- web-recon
- attack-surface-mapping
- subdomain-enum
- content-discovery
- orchestration
- reconnaissance
- ATT&CK-T1595
- ATT&CK-T1593
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1595
- T1593
related_skills:
- web-enumeration
- js-secrets-extraction
- source-leak-hunt
- api-noauth-hunt
- staging-subdomain-hunt
- hunt-subdomain
- bb-methodology
---
# Web Application Recon Methodology

## When to Use

Use this skill at the **recon phase** of an engagement to build a complete, deduplicated map of a
target's web attack surface. It is the **orchestration layer**: it sequences the individual recon
sub-skills (subdomain, content, JS-secrets, source-leak, staging, API) into one pipeline and hands
the result to vulnerability hunting.

**Differentiation — read this:** `web-enumeration` is *single-host* fingerprinting (one
target: ports, services, tech, directories on that host). **web2-recon sits above it** and runs the
*breadth* pipeline across the whole organization — discovering the hosts in the first place,
probing which are live, crawling them for endpoints, then calling `web-enumeration` to go deep on
the interesting ones. Use web2-recon to find the surface; use web-enumeration to drill a host on it.

**Scope & authorization discipline:** enumerate only assets within the engagement scope. Subdomain
and content discovery can surface hosts that look related but are out of scope (acquisitions,
shared infrastructure, third-party SaaS) — confirm each is in scope before probing it actively, and
prefer passive sources first to stay quiet and lawful. Respect rate limits and robots/program rules.

## Prerequisites

- The recon toolchain: `subfinder`, `amass`, `assetfinder`, `dnsx`, `httpx`, `gau`/`waybackurls`,
  `katana`/`hakrawler`, `ffuf` + SecLists.
- The scope (root domains, wildcard rules, explicit in/out lists) in front of you.
- The recon sub-skills available to route into (web-enumeration, js-secrets-extraction,
  source-leak-hunt, api-noauth-hunt, staging-subdomain-hunt, hunt-subdomain).
- Hannibal's audit log capturing Commands-Run for the recon receipts.

## The Inventory Discipline (read first — the quality bar)

**Recon output is an inventory of *candidate* surface, not a list of findings.** The quality bar
for this phase is breadth with low noise: every host/endpoint is in scope, deduplicated, and
verified live before it advances. A bloated, unverified, out-of-scope list wastes the hunting
phase that consumes it.

- **In-scope only** — every asset traced back to an allowed root; out-of-scope hosts dropped, not
  "kept just in case."
- **Verified live** — hosts resolved and probed (httpx) before they count; dead/parked hosts noted
  and set aside.
- **Deduplicated** — merge by host/endpoint so the same target isn't hunted five times.
- **Attributed** — each item carries where it came from (which source/tool) so the inventory is
  auditable.

## Workflow

### Stage 1 — Subdomain enumeration (breadth)
Passive first (quiet), then active. Route depth to **hunt-subdomain** for takeover checks and
**staging-subdomain-hunt** for dev/preview hosts:
```bash
subfinder -d target.com -all -silent | tee subs.txt
amass enum -passive -d target.com | tee -a subs.txt
assetfinder --subs-only target.com | tee -a subs.txt
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | tee -a subs.txt
sort -u subs.txt -o subs.txt
```

### Stage 2 — Resolve & probe live hosts
Cut the list to what actually answers, capturing title/status/tech/CDN in one pass:
```bash
dnsx -l subs.txt -silent -a -resp | tee resolved.txt
httpx-toolkit -l subs.txt -silent -title -status-code -tech-detect -web-server -cdn -o live.txt
```
Dead/parked hosts are noted and dropped from the active list.

### Stage 3 — Content & endpoint discovery
Pull historical URLs, crawl live, and brute-force where warranted:
```bash
cat live.txt | gau --o urls.txt ; cat live.txt | waybackurls >> urls.txt
katana -list live.txt -jc -o crawl.txt          # JS-aware crawl for endpoints/params
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -u "https://HOST/FUZZ" -mc 200,204,301,302,401,403 -o ffuf.json
sort -u urls.txt crawl.txt -o endpoints.txt
```

### Stage 4 — Technology fingerprinting
From `httpx-toolkit -tech-detect`, headers, and favicon hash, label each host's stack (framework, server,
CDN, WAF, language). For the hosts that matter, hand off to **web-enumeration** for deep
single-host fingerprinting (ports, services, directory depth) — that's the drill-down this skill
feeds.

### Stage 5 — Secrets & source leaks
Mine the JS and any exposed source for credentials and hidden endpoints:
```bash
# extract and review JS bundles for keys/endpoints  → route to js-secrets-extraction
cat endpoints.txt | grep -iE '\.js($|\?)' | sort -u > jsfiles.txt
```
Route JS findings to **js-secrets-extraction** and any exposed `.git`/backup/source to
**source-leak-hunt**.

### Stage 6 — API surface mapping
Identify and document API routes for the hunting phase; route unauthenticated-access checks to
**api-noauth-hunt**:
```
# look for:  /api  /v1  /v2  /graphql  /swagger.json  /openapi.json  /.well-known/  /api-docs
# GraphQL: test introspection;  REST: pull the OpenAPI/Swagger spec for the route inventory
```

### Stage 7 — Consolidate the inventory
Merge everything into one deduplicated, in-scope, attributed map: hosts (live + tech), endpoints,
parameters, secrets, API routes — each tagged with its source. This is the artifact bb-methodology
Phase 1 produces and Phase 3 hunts against.

## Pipeline Reference

```
Stage 1  Subdomains   subfinder · amass · assetfinder · crt.sh      → hunt-subdomain, staging-subdomain-hunt
Stage 2  Live hosts   dnsx · httpx (title/status/tech/cdn)
Stage 3  Content      gau · waybackurls · katana/hakrawler · ffuf
Stage 4  Tech stack   httpx-toolkit -tech-detect · headers · favicon hash   → web-enumeration (deep single-host)
Stage 5  Secrets      JS mining · exposed source                    → js-secrets-extraction, source-leak-hunt
Stage 6  API surface  swagger/openapi · graphql introspection       → api-noauth-hunt
Stage 7  Consolidate  dedupe + in-scope + attributed inventory      → bb-methodology Phase 1 output
```

## Quality Gate (before handing recon to hunting)

Confirm all three — the recon analogue of the grounding gate:

1. **Is every item in scope and verified live?** Each host traces to an allowed root and answered an
   httpx probe; out-of-scope and dead hosts are dropped, not carried forward.
2. **Is the inventory deduplicated and attributed?** No host/endpoint appears twice; each carries
   its discovery source so the next phase can trust and audit it.
3. **Does it actually enable hunting?** The map names candidate sinks — parameters, API routes,
   secrets, tech — not just a flat host list. Breadth with usable structure, not noise.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Orchestration layer** | The breadth pipeline that sequences recon sub-skills and feeds web-enumeration |
| **vs web-enumeration** | web-enumeration = deep single-host fingerprinting; web2-recon = org-wide surface mapping above it |
| **Passive vs active** | Passive sources (crt.sh, gau) are quiet/lawful first; active probing only in-scope |
| **Live-host probe** | httpx/dnsx confirmation that a discovered host actually answers before it counts |
| **Attack-surface inventory** | The deduplicated, attributed map of hosts/endpoints/params/secrets/APIs |
| **Attribution** | Each inventory item tagged with the source/tool that found it, for auditability |

## Tools & Systems

- **subfinder / amass / assetfinder / crt.sh** — subdomain breadth (passive + active)
- **dnsx / httpx** — resolution and live-host probing with tech/CDN detection
- **gau / waybackurls / katana / hakrawler / ffuf** — endpoint and content discovery
- **web-enumeration** — the deep single-host drill-down this skill hands off to
- **Hannibal audit log** — Commands-Run receipts for the recon trail

## Common Pitfalls

- **Confusing it with web-enumeration.** This is breadth/orchestration; web-enumeration is depth on
  one host — don't duplicate, route between them.
- **Carrying out-of-scope hosts forward.** Subdomain enum surfaces unrelated/third-party assets;
  confirm scope before active probing.
- **Counting unverified hosts.** A name from crt.sh isn't a target until httpx says it's live.
- **A flat host list with no structure.** Hunting needs parameters/API routes/secrets, not just
  hostnames — consolidate with structure.
- **Going loud first.** Lead with passive sources; active brute force only where scope and rules
  allow.

## Related Skills & Chains

- **web-enumeration** — the deep single-host fingerprinting this orchestration calls in Stage 4;
  the clearest division of labor in the recon set.
- **hunt-subdomain / staging-subdomain-hunt** — Stage 1 depth: takeover checks and dev/preview host
  discovery.
- **js-secrets-extraction / source-leak-hunt** — Stage 5 depth: secrets in JS and exposed source.
- **api-noauth-hunt** — Stage 6 depth: unauthenticated access against the API routes mapped here.
- **bb-methodology** — this skill *is* that workflow's Phase 1; its consolidated inventory is what
  the hunting phases consume.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Source not retrievable at fetch time; authored from
established recon methodology and aligned to Hannibal's existing recon sub-skills.*

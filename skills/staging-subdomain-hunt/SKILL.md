---
name: staging-subdomain-hunt
description: 'Discovers staging, dev, UAT, QA, and internal pre-prod subdomains that leak from
  certificate transparency logs and DNS — the environments that ship the production codebase
  with the production hardening turned off (no WAF, debug on, default creds, exposed .env,
  un-finished WordPress installs). Covers passive CT-log harvesting (crt.sh, certificate
  transparency), naming-pattern expansion (staging/dev/uat/qa/test/preprod/internal/admin),
  live-host probing and tech fingerprinting with httpx, and prod-vs-staging hardening diffing.
  Use when enumerating a target''s attack surface, hunting forgotten/unhardened environments, or
  expanding a root domain into in-scope hosts. Activates for crt.sh, certificate transparency,
  subdomain enumeration, staging/dev/uat naming, httpx probing, and wp-admin/install.php checks.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- subdomain-enumeration
- staging
- dev
- uat
- certificate-transparency
- crt.sh
- naming-patterns
- attack-surface
- recon
- ATT&CK-T1593.002
- ATT&CK-T1596.001
- CWE-200
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1593.002
- T1596.001
owasp: []
related_skills:
- hunt-subdomain
- hunt-auth-bypass
- email-security
---
# Staging / Pre-Prod Environment Discovery

## When to Use

Use this skill during attack-surface mapping to find the non-production environments a target
exposes — `staging.`, `dev.`, `uat.`, `qa.`, `test.`, `preprod.`, `internal.`, and friends. These
hosts usually run the **same application code as production but with the safety rails removed**:
no WAF, verbose debug/stack traces, default or test credentials, exposed `.env`/`.git`, and
half-configured installs (e.g. a WordPress `install.php` that still lets anyone create the first
admin). They are also less monitored, so they are the soft underbelly of an otherwise hard target.

Value is highest when production is well-defended: the staging clone often has the same data model
(sometimes a copy of prod data) with none of the defenses. Priority signals:

- `staging`/`stage`, `dev`/`develop`, `uat`, `qa`, `test`/`testing`, `preprod`/`pre-prod`, `demo`,
  `sandbox`, `beta`, `internal`, `corp`, `vpn`, `admin`, `jenkins`, `gitlab`, `sftp`, `mail`
- Numbered/region variants: `dev2`, `staging-eu`, `qa1`, `internal-api`
- Certificate transparency entries naming hosts you never see linked from the public site

**Authorization:** only enumerate and probe hosts inside an explicit, written engagement scope.
CT-log and DNS harvesting is **passive** (no packets to the target — safe and always allowed), but
the moment you probe a discovered host with `httpx`/`curl` you are sending **active** traffic — confirm
each host is in scope first. A discovered subdomain is not automatically in scope; many programs
exclude staging explicitly. Check the scope before you touch it.

## Prerequisites

- `curl` + `jq` for crt.sh certificate-transparency queries.
- `httpx` (ProjectDiscovery) for live-host probing, status codes, and tech fingerprinting.
- `dnsx`/`dig` for resolution and wildcard detection; `subfinder` for multi-source passive enum.
- A wordlist of environment prefixes for DNS brute force when CT logs are sparse (wildcard certs hide hosts).
- The engagement scope document open, to filter discovered hosts before any active probe.

## The Verification Gate (read first — non-negotiable)

**A name in a certificate log is a lead, not a live, in-scope, exploitable host.** This is the
grounding discipline — promote a discovered subdomain to a finding only after three confirmations:

1. **It resolves and is live.** CT logs are historical; the host may be long dead (NXDOMAIN) or a
   dangling CNAME (which is a *different* finding — hand to hunt-subdomain, don't report it
   as "exposed staging").
2. **It is in scope.** Cross-check the scope doc. An out-of-scope staging host is not reportable no
   matter what it leaks.
3. **The weakness is real, not assumed.** "It's staging" is not a vulnerability. Confirm the actual
   gap — reachable admin install, exposed `.env`, debug stack trace, missing auth — with evidence.

A 200 from `httpx` proves reachability, not impact. Don't claim "unhardened staging" on a host that
simply returns a login page identical to prod.

## Workflow

### Step 1 — Harvest subdomains from certificate transparency (passive)
crt.sh indexes every CA-issued cert, including ones for hosts never linked publicly:
```bash
DOMAIN="target.com"
curl -sk "https://crt.sh/?q=%25.$DOMAIN&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > ct-subs.txt
wc -l ct-subs.txt
```
If crt.sh returns empty JSON it is usually rate-limiting — retry after a pause, or pull the same
data from `subfinder` (which aggregates CT plus other passive sources):
```bash
subfinder -d "$DOMAIN" -all -silent | sort -u >> ct-subs.txt && sort -u -o ct-subs.txt ct-subs.txt
```

### Step 2 — Isolate the non-prod / internal naming patterns
```bash
grep -iE '(stag|dev|uat|qa|test|preprod|pre-prod|demo|sandbox|beta|internal|corp|vpn|admin|jenkins|gitlab|sftp)' \
  ct-subs.txt | sort -u > candidate-envs.txt
```

### Step 3 — Expand with a DNS brute force (when CT logs are thin / wildcards hide hosts)
A single `*.target.com` wildcard cert masks individual subdomain names, so CT logs alone can miss
the interesting hosts. Brute-force the common prefixes:
```bash
for p in staging stage dev dev2 develop uat qa qa1 test testing preprod demo sandbox beta \
         internal corp admin api-dev api-staging vpn jenkins gitlab; do
  echo "$p.$DOMAIN"
done | dnsx -silent -a -resp >> resolved.txt
```

### Step 4 — Probe for live hosts and fingerprint (active — scope-check first)
```bash
sort -u candidate-envs.txt resolved.txt \
  | httpx-toolkit -silent -sc -title -tech-detect -web-server -follow-redirects -o live-envs.txt
cat live-envs.txt
```
`httpx` gives you status code, page title, server, and detected tech per host — the fingerprint that
tells you a staging host runs the same stack as prod.

### Step 5 — Diff staging hardening against production
For each live env, compare it to the production host and look for the safety rails being off:
```bash
# Security headers / WAF presence — staging often lacks them
for h in "staging.$DOMAIN" "www.$DOMAIN"; do
  echo "=== $h ==="
  curl -sk -D - -o /dev/null "https://$h/" \
    | grep -iE 'server:|x-frame-options|content-security-policy|cf-ray|x-debug|x-powered-by'
done
```
Then check the high-signal exposures that staging carelessness leaves behind:
```bash
for h in $(awk '{print $1}' live-envs.txt); do
  for path in /.env /.git/config /wp-admin/install.php /server-status /actuator/env /debug; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' "$h$path")
    [ "$code" = "200" ] && echo "[EXPOSED] $h$path ($code)"
  done
done
```
A WordPress `/wp-admin/install.php` returning `200` means the install was never completed — anyone
can create the first admin account and take it over. Verify by loading it in a browser before claiming it.

### Step 6 — Confirm, scope-check, and chain
For every `[EXPOSED]` hit: confirm it is live (Step 4), in scope (scope doc), and the weakness is
real (load it, screenshot it). Then chain — a reachable staging admin panel or exposed `.env` feeds
credential reuse against prod, and a dangling staging CNAME feeds hunt-subdomain.

## Pattern & Source Reference

| Source | Command | Passive/Active |
|--------|---------|----------------|
| crt.sh CT logs | `curl -sk "https://crt.sh/?q=%25.$DOMAIN&output=json" \| jq -r '.[].name_value'` | Passive |
| subfinder (multi-source) | `subfinder -d $DOMAIN -all -silent` | Passive |
| DNS brute force | `dnsx -silent -a -resp` over a prefix list | Active (DNS to resolver) |
| Live probe + fingerprint | `httpx-toolkit -sc -title -tech-detect -web-server` | Active (HTTP to target) |

High-yield prefixes: `staging stage dev dev2 develop uat qa test preprod demo sandbox beta internal
corp admin api-dev api-staging vpn jenkins gitlab sftp mail exchange`.

High-signal exposed paths on staging: `/.env`, `/.git/config`, `/wp-admin/install.php`,
`/server-status`, `/actuator/env`, `/phpinfo.php`, `/debug`, `/swagger`, `/.well-known/security.txt`.

## Verification Gate (before reporting)

Confirm all three — this is the grounding gate that separates a finding from a CT-log entry:

1. **Is it live and resolving?** A name in crt.sh that NXDOMAINs is not a finding (a dangling CNAME
   is a takeover lead, not "exposed staging"). Prove a live response.
2. **Is it in scope?** Cross-check the engagement scope. Out-of-scope staging is not reportable.
3. **Is the weakness real and impactful?** "It's a staging host" is not a vulnerability — show the
   concrete gap (reachable admin install, exposed secret, debug leak, missing auth) with evidence,
   and tie it to impact (admin takeover, credential/secret exposure, prod data on staging).

## Key Concepts

| Term | Definition |
|------|-----------|
| **Certificate Transparency (CT)** | Public append-only logs of every CA-issued TLS cert; crt.sh queries them — passive recon |
| **crt.sh** | Web/JSON front end to CT logs; `%25.domain` (URL-encoded `%`) is the wildcard subdomain query |
| **Wildcard cert** | A single `*.domain` cert that hides individual hostnames from CT — forces DNS brute force |
| **httpx** | ProjectDiscovery prober: status code, title, tech-detect, web-server, redirects per host |
| **Hardening diff** | Comparing staging vs prod headers/config to find the safety rails turned off on staging |

## Tools & Systems

- **crt.sh + jq** — passive certificate-transparency subdomain harvesting (no target traffic)
- **subfinder** — aggregates CT and other passive sources for breadth
- **dnsx / dig** — resolution, wildcard detection, DNS brute force
- **httpx** — live-host probing and tech fingerprinting (the active confirmation step)

## Common Pitfalls

- **Treating a CT-log name as a live host.** Many are dead or never existed publicly — resolve and
  probe before claiming anything (the Verification Gate).
- **Reporting out-of-scope staging.** A discovered subdomain is not automatically in scope; check first.
- **crt.sh empty JSON = "no subdomains."** It usually means rate-limiting — retry or fall back to subfinder.
- **Missing wildcard-masked hosts.** A `*.target.com` cert hides names; brute-force prefixes to find them.
- **Calling a dangling CNAME "exposed staging."** That is a takeover finding — route it to hunt-subdomain.
- **Claiming impact from a 200.** A reachable login page identical to prod is not a finding — find the actual gap.

## Related Skills & Chains

- **hunt-subdomain** — staging/dev hosts frequently have dangling CNAMEs to deprovisioned
  cloud resources; the dead CT-log names this skill surfaces are prime takeover candidates.
- **hunt-auth-bypass** — an unhardened staging admin panel, completed-install bypass, or exposed
  `.env` gives credentials/tokens to reuse against the hardened production auth.
- **email-security** — CT/DNS harvesting here pairs with mail-record recon to round out the
  passive attack-surface picture of a domain.
- Pairs with Hannibal's parser/recon flow: feed `live-envs.txt` into the engagement target list so
  discovered pre-prod hosts become tracked, in-scope targets.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*

---
name: email-security
description: 'Audits a domain''s email-authentication posture — SPF, DKIM, DMARC, plus BIMI and
  MTA-STS — to determine whether the domain can be spoofed for phishing / business email compromise.
  Covers reading SPF mechanisms and qualifiers (~all softfail vs ?all neutral vs -all hardfail),
  the 10-DNS-lookup SPF limit, DKIM selector discovery, DMARC policy grading (p=none = fully
  spoofable, quarantine = partial, reject = enforced), permissive shared-sender includes
  (amazonses.com / sendgrid lets any tenant send as the domain), open-relay checks, and reading
  Authentication-Results/Received-SPF headers. Use during passive recon to assess phishing
  readiness, spoofability, or sender-authentication gaps. Activates for SPF, DKIM, DMARC, _dmarc,
  v=spf1, p=none, dig TXT, email spoofing, and phishing-readiness review.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- email-security
- SPF
- DKIM
- DMARC
- BIMI
- MTA-STS
- spoofing
- phishing-readiness
- recon
- ATT&CK-T1589
- ATT&CK-T1598
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1589
- T1598
owasp: []
related_skills:
- staging-subdomain-hunt
- hunt-auth-bypass
---
# Email Security Audit (SPF / DKIM / DMARC)

## When to Use

Use this skill during passive reconnaissance to assess whether a target domain can be **spoofed** —
i.e. whether an attacker can send mail that appears to come from `@target.com` and lands in inboxes.
It is the foundation of phishing / business-email-compromise (BEC) readiness: a domain with
`DMARC p=none` (or no DMARC at all) offers zero spoofing protection, and a permissive SPF that
includes a shared-tenant sender (`amazonses.com`, `sendgrid.net`) lets *any* customer of that
provider send as the domain.

Run it after initial DNS enumeration on every in-scope domain and subdomain. The records are public
DNS, so the audit itself is entirely passive. Priority signals:

- `DMARC p=none` / missing `_dmarc` record → fully spoofable
- SPF ending in `~all` (softfail) or `?all` (neutral), or no SPF at all
- SPF `include:` of a shared multi-tenant sender (SES, SendGrid, Mailgun)
- No DKIM record on the common selectors → no cryptographic signature

**Authorization:** record lookups (`dig` against public DNS) are **passive** and safe for any domain.
But **actually sending a spoofed test email** is active and intrusive — only do that against a target
and mailbox you are explicitly authorized to test in the engagement scope, and never to an
uninvolved third party. Demonstrating spoofability via record analysis is usually sufficient; send a
real spoof only with written authorization.

## Prerequisites

- `dig` (or `nslookup`/`host`) for TXT/MX lookups against public DNS.
- A list of common DKIM selectors (`google`, `selector1`, `selector2`, `default`, `k1`, `2022`, `2023`).
- `swaks` only if an authorized active spoof test is in scope; a mailbox you control to receive and
  read the resulting headers.
- The engagement scope document, to confirm a domain is in scope before any active send.

## The Spoofability Gate (read first — non-negotiable)

**A weak-looking record is not automatically a spoofable domain — and a single record never tells the
whole story.** This is the grounding discipline: judge spoofability by the **enforced DMARC policy**,
because DMARC is what receivers act on. SPF and DKIM are inputs to DMARC alignment; a softfail SPF
under `DMARC p=reject` is still well-protected, while a perfect SPF under `p=none` is wide open.

**NOT spoofable / not a finding on its own:**
- `~all` softfail *with* `DMARC p=reject` — receivers still reject misaligned mail.
- A missing DKIM selector you simply didn't guess — try several before concluding "no DKIM."
- `p=quarantine` — partial; spoofed mail goes to spam, not the inbox (Medium, not Critical).

**IS spoofable (the real finding):**
- `DMARC p=none` or no `_dmarc` record → no enforcement → inbox spoofing.
- SPF `include:` of a shared sender + `p=none` → any tenant of that provider spoofs the domain.

Grade by the weakest enforced control, and confirm the policy applies to the exact domain (the
organizational domain's DMARC can differ from a subdomain's via the `sp=` subdomain policy).

## Workflow

### Step 1 — Pull the authentication records (passive)
```bash
target="target.com"
# SPF
dig +short TXT "$target" | grep -i "v=spf1"
# DMARC (organizational domain)
dig +short TXT "_dmarc.$target"
# MX (who receives mail — context for the audit)
dig +short MX "$target"
```

### Step 2 — Discover the DKIM selector
DKIM lives at `<selector>._domainkey.<domain>`; the selector is not advertised, so try the common ones:
```bash
for s in google selector1 selector2 default k1 dkim mail 2022 2023 2024; do
  rec=$(dig +short TXT "$s._domainkey.$target")
  [ -n "$rec" ] && echo "[DKIM] selector=$s -> $rec"
done
```

### Step 3 — Grade the DMARC policy (the decisive control)
Read the `p=` (and `sp=` for subdomains) tag:
- `p=none` → no enforcement, **fully spoofable to the inbox**
- `p=quarantine` → spoofed mail goes to spam (partial protection)
- `p=reject` → spoofed mail rejected (full protection)
- no `_dmarc` record → same as `p=none`, fully spoofable

Also note `rua=mailto:` — aggregate reports sent to a third-party address can leak who authenticates.

### Step 4 — Inspect the SPF mechanisms for over-permissiveness
- Qualifier on `all`: `-all` (hardfail, good), `~all` (softfail), `?all` (neutral, permissive).
- `include:` of a **shared multi-tenant sender** (`amazonses.com`, `sendgrid.net`, `mailgun.org`):
  any customer of that provider can send as the domain — combined with `p=none` this is critical.
- Count DNS lookups: SPF has a **hard limit of 10 DNS lookups**; exceeding it makes SPF return
  `permerror`, which many receivers treat as "no SPF" — a silent failure that aids spoofing.

### Step 5 — (Authorized only) confirm spoofability with a test send
With written authorization and a mailbox you control, prove the inbox-delivery claim and read the
resulting authentication headers:
```bash
# Optional open-relay reachability check on MX:25
timeout 3 bash -c 'exec 3<>/dev/tcp/MX_HOST/25; head -1 <&3'
# Authorized spoof test (swaks): send as the target domain to a mailbox you own
swaks --to you@yourbox.example --from "ceo@$target" --server MX_HOST \
  --header "Subject: auth-test" --body "authorized spoofing test"
```
Then read the received message's headers to see what the receiver decided (Step 6 table).

### Step 6 — Read the authentication-result headers
In the received message, the verdict is in the headers — this is the ground truth that confirms or
refutes the record analysis:

| Header | Value | Meaning |
|--------|-------|---------|
| `Authentication-Results` | `spf=pass` / `spf=fail` | SPF alignment result |
| `Authentication-Results` | `dkim=pass` / `dkim=fail` | DKIM signature result |
| `Authentication-Results` | `dmarc=pass` / `dmarc=fail` | DMARC verdict (the one that matters) |
| `Received-SPF` | `Pass` / `Softfail` / `Fail` | Per-hop SPF evaluation |
| `ARC-Authentication-Results` | (chain) | Forwarded-mail authentication chain |

A `dmarc=fail` that still landed in the inbox confirms `p=none` non-enforcement — that is the proof.

## Posture Reference

### SPF / DMARC interpretation
| Record | Meaning | Spoofing risk |
|--------|---------|---------------|
| `v=spf1 ... -all` | hardfail — only listed senders allowed | Low (SPF side) |
| `v=spf1 ... ~all` | softfail — suggests but doesn't enforce | Spoofed mail may pass unless DMARC enforces |
| `v=spf1 ... ?all` | neutral — SPF does nothing | Permissive |
| `v=spf1 include:amazonses.com ~all` | any SES tenant can send as the domain | High when paired with p=none |
| no SPF record | no sender policy | Permissive |
| `v=DMARC1; p=none` | DMARC disabled | Zero protection — fully spoofable |
| `v=DMARC1; p=quarantine` | failures go to spam | Partial |
| `v=DMARC1; p=reject` | failures rejected | Full protection |
| no `_dmarc` | no DMARC | Same as p=none |
| DKIM missing on all selectors | no cryptographic signature | Body/sender forgeable |

### Adjacent records worth checking
- **BIMI** (`default._bimi.<domain>`) — brand logo display; only honored when DMARC is at
  `quarantine`/`reject`, so its presence implies enforced DMARC.
- **MTA-STS** (`_mta-sts.<domain>` TXT + the policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt`)
  — enforces TLS on inbound mail; absence allows downgrade/interception, a transport-security gap
  distinct from spoofing.

## Verification Gate (before reporting)

Confirm all three — this is the grounding gate that separates a finding from a record dump:

1. **Is the domain actually spoofable?** Judge by the **enforced DMARC policy**, not a single weak
   record. `~all` under `p=reject` is protected; `perfect SPF` under `p=none` is not. State the
   enforced verdict, ideally confirmed by a `dmarc=fail`-but-delivered header from an authorized test.
2. **What is the impact?** Inbox spoofing of a real domain enables phishing/BEC against the org's
   staff, customers, or partners — name who can be impersonated and to whom. A `p=quarantine`
   (spam-foldered) result is materially lower severity than `p=none`.
3. **Reproducible?** The records are stable and queryable by anyone; if you did an authorized send,
   a second tester can repeat it and observe the same `Authentication-Results` verdict.

## Key Concepts

| Term | Definition |
|------|-----------|
| **SPF** | TXT record listing authorized sending IPs/includes; `all` qualifier sets the default verdict |
| **DKIM** | Cryptographic signature over the message, validated via a public key at `<selector>._domainkey` |
| **DMARC** | Policy (`p=`) telling receivers what to do when SPF/DKIM fail alignment — the enforced control |
| **Alignment** | DMARC passes only if a passing SPF/DKIM domain matches the visible `From:` domain |
| **Shared-sender include** | `include:` of a multi-tenant provider (SES/SendGrid) any tenant can send through |
| **SPF 10-lookup limit** | More than 10 DNS lookups → `permerror`, often treated as no SPF |

## Tools & Systems

- **dig / nslookup / host** — passive TXT/MX lookups for SPF, DMARC, DKIM, BIMI, MTA-STS
- **swaks** — authorized active spoof-test sender (scope + written permission required)
- **A controlled mailbox** — to receive the test and read `Authentication-Results` headers
- Public checkers (dmarcian, MXToolbox) — quick triage of records (cross-check, don't rely solely)

## Common Pitfalls

- **Grading on SPF alone.** DMARC is the enforced control — `~all` under `p=reject` is not a finding.
- **Concluding "no DKIM" too fast.** The selector isn't advertised; try several common ones first.
- **Ignoring the SPF 10-lookup limit.** A `permerror` from too many includes silently weakens SPF.
- **Missing the `sp=` subdomain policy.** The org domain may enforce while subdomains stay open (or vice versa).
- **Sending a real spoof without authorization.** Record analysis usually suffices; an active send to
  any uninvolved party is out of bounds — only test mailboxes you own under explicit scope.
- **Overstating quarantine.** Spam-foldering is partial protection, not "fully spoofable."

## Related Skills & Chains

- **staging-subdomain-hunt** — CT/DNS harvesting and mail-record recon together complete the passive
  attack-surface picture; subdomains found there each warrant their own SPF/DMARC check.
- **hunt-auth-bypass** — a spoofable domain enables phishing that delivers the credential capture /
  MFA-fatigue that feeds account-takeover chains.
- Pairs with Hannibal's OSINT/recon flow: SPF/DMARC posture is a standard line item in the passive
  recon report and feeds phishing-readiness scoring for the engagement.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*

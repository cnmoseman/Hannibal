---
name: hunt-http-smuggling
description: 'Hunts HTTP request smuggling / desync on web apps behind a proxy, CDN, or load
  balancer — wherever a front-end and back-end disagree on where one request ends and the next
  begins. Covers the classic Content-Length vs Transfer-Encoding desyncs (CL.TE, TE.CL, TE.TE
  header-obfuscation), HTTP/2-to-HTTP/1.1 downgrade smuggling (H2.CL, H2.TE), CRLF/header
  injection and request tunnelling, and client-side desync (CSD) driven from a victim browser.
  Impact is request hijacking: capturing another user''s request, poisoning the shared response
  queue or cache, and bypassing front-end ACLs. Use when testing a CDN/proxy-fronted target,
  hunting desync, or validating a CL.TE/TE.CL/H2 candidate. Activates for Content-Length +
  Transfer-Encoding, chunked, HTTP/2 downgrade, Smuggler.py, h2csmuggler, and Burp HTTP Request
  Smuggler / Turbo Intruder.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- http-request-smuggling
- desync
- CL.TE
- TE.CL
- H2.CL
- H2.TE
- transfer-encoding
- client-side-desync
- bug-bounty
- ATT&CK-T1190
- OWASP-A03
- OWASP-A05
- CWE-444
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1190
owasp:
- A03:2021-Injection
- A05:2021-Security-Misconfiguration
related_skills:
- hunt-cache-poison
- hunt-host-header
- hunt-auth-bypass
---
# Hunt: HTTP Request Smuggling (Desync)

## When to Use

Use this skill when the target sits behind a front-end that forwards to a different back-end — a CDN,
reverse proxy, load balancer, or WAF in front of an origin. Request smuggling exploits a
**disagreement about request boundaries** between those two hops: the front-end thinks a byte stream
is one request while the back-end splits it into two. The dangling bytes get prepended to the **next**
connection's request, letting you hijack other users' requests, poison the shared response queue and
cache, and slip past front-end access controls.

Value is highest on multi-tier architectures, especially HTTP/2-terminating CDNs in front of HTTP/1.1
origins (the modern, still-live variant). Priority targets:

- CDN/proxy in front of origin (`Via`, `X-Served-By`, `Cf-Ray`, `Server` reveal the front-end)
- HTTP/2 front-end → HTTP/1.1 back-end downgrade chains (H2.CL, H2.TE)
- Legacy/known-vulnerable front-ends: HAProxy ≤2.4 (CVE-2021-40346), older F5 BIG-IP, Citrix
  NetScaler, Apache Traffic Server, and custom Go/Python proxies missing RFC 9112 enforcement
- Any endpoint where front-end ACLs gate an internal path the back-end would otherwise serve

Note: RFC 9112-compliant proxies (Nginx ≥1.21, Caddy 2.x, Envoy ≥1.20) reject the classic CL.TE/TE.CL
payloads with a 400 — focus effort on legacy stacks and HTTP/2 downgrade chains.

**Authorization:** only test targets inside the written engagement scope. **Smuggling is intrusive:
a desync poisons a shared connection/cache and can corrupt or capture *other users'* live traffic.**
Test at **low rate**, prefer off-peak windows, get explicit authorization to run desync probes, and
never run high-volume Turbo Intruder bursts against production without sign-off. If a probe risks
serving your payload to real users, stop.

## Prerequisites

- **Burp Suite** with the **HTTP Request Smuggler** extension (and Turbo Intruder) — the primary tool.
- `Smuggler.py` for CL.TE/TE.CL/TE.TE HTTP/1.1 fuzzing; `h2csmuggler` for HTTP/2 frame manipulation.
- Two concurrent request channels (an attacker request + a victim/normal request) to prove the desync.
- An out-of-band listener and, for tunnelling, a way to observe what the back-end reflects.
- Knowledge of the front-end product (from fingerprinting) to pick viable variants.

## The Desync Proof (read first — non-negotiable)

**A timing delay is a lead, not proof. A confirmed smuggling claim requires showing the desync
affected a *second, separate* request.** This is the grounding discipline: the canonical proof is the
**"attacker socket / victim socket"** confirmation — your smuggled prefix changes the response that a
*different* request receives, or your payload is captured into the shared response queue.

**NOT proof (these mislead constantly):**
- A single delayed response — could be normal latency or a parser timeout, not a real desync.
- A `200` vs `400` difference on a CL+TE request — can be one parser's validation, not a boundary split.
- Your own follow-up request looking odd — must be reproduced as an effect on an *independent* request.

**IS proof:**
- A normal request to a benign path receiving a response **meant for your smuggled request** (queue desync).
- A captured victim request (their method/path/headers/cookies) reflected back to you.
- A poisoned cache entry serving your smuggled content to a clean session.

Confirm with the differential-response method (Burp Smuggler's "confirm" step) before claiming anything;
retract on timing alone.

## Workflow

### Step 1 — Fingerprint the front-end and confirm a two-tier path
```bash
curl -sI "https://$TARGET/" | grep -iE 'server:|via:|x-served-by:|cf-ray:|x-cache:'
```
The presence of a CDN/proxy header (and a different `Server` on error pages) tells you a front-end and
back-end exist and which variants are worth testing.

### Step 2 — Quick CL+TE acceptance probe (safe, single request)
Send both headers; an RFC-strict stack returns `400`, a permissive one accepts it (a smuggling lead):
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 6
Transfer-Encoding: chunked

0

X
```
Acceptance ≠ vulnerability — it just means the front/back may disagree. Proceed to a boundary test.

### Step 3 — CL.TE test (front-end uses Content-Length, back-end uses Transfer-Encoding)
The front-end forwards the whole body (CL); the back-end stops at the chunk terminator (`0\r\n\r\n`),
leaving `GET /404...` as the prefix of the next connection's request:
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 35
Transfer-Encoding: chunked

0

GET /404nonexistent HTTP/1.1
X: 
```
Use Burp Smuggler's CL.TE "confirm" mode rather than eyeballing — it issues the follow-up request that
proves the boundary split affected a second request.

### Step 4 — TE.CL test (front-end uses Transfer-Encoding, back-end uses Content-Length)
The inverse: the front-end honors chunked; the back-end reads only `Content-Length` bytes, stranding
the rest on the keep-alive socket:
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 4
Transfer-Encoding: chunked

5c
GPOST / HTTP/1.1
Host: TARGET
Content-Length: 15

x=1
0


```

### Step 5 — TE.TE header obfuscation
When both hops support TE, obfuscate the header so only one stops honoring it (turning TE.TE into
CL.TE/TE.CL). Mutations to fuzz with Smuggler.py / Burp:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked        (space before colon)
Transfer-Encoding:\tchunked        (tab)
Transfer-Encoding: chunked\r\n  : x (folded)
X: X\nTransfer-Encoding: chunked   (embedded)
```

### Step 6 — HTTP/2 downgrade smuggling (H2.CL / H2.TE) — the modern crown jewel
When an HTTP/2 front-end downgrades to an HTTP/1.1 back-end, the H2 frame length is authoritative at
the front but an injected `content-length`/`transfer-encoding` pseudo-header desyncs the back-end:
```bash
# h2csmuggler: probe HTTP/2-cleartext upgrade / downgrade smuggling
python3 h2csmuggler.py -x https://$TARGET/ --test
# In Burp (HTTP/2 tab): add a request header  content-length: 0  (H2.CL) or
# transfer-encoding: chunked (H2.TE) and smuggle a prefix in the body; use Smuggler "confirm".
```
Prioritize H2.CL/H2.TE on CDN-fronted apps — classic CL/TE is mitigated on modern proxies, but
downgrade chains (Netflix H2.CL, AWS ALB H2.TE class) remain live.

### Step 7 — Weaponize a confirmed desync
With a confirmed boundary split, pursue (each needs its own evidence):
- **Capture another user's request** — smuggle a prefix that stores the next request into a reflected
  field you can read (proves credential/cookie theft).
- **Cache poisoning** — smuggle a response that the front-end caches and serves to others (chain to
  hunt-cache-poison).
- **Front-end ACL bypass / request tunnelling** — smuggle a request to an internal path the front-end
  would block (chain to hunt-auth-bypass).

### Step 8 — Client-side desync (CSD)
When the *front-end itself* desyncs on a request a browser can send (no second back-end needed), a
victim's browser can be made to poison its own connection. Confirm a body the front-end forwards but
the server treats as a new request, then build a JS PoC that issues the desyncing request with
`fetch(..., {mode:'no-cors'})` — demonstrate it harms only your own controlled browser first.

## Variant & Tool Reference

| Variant | Front-end parses | Back-end parses | Tell |
|---------|------------------|-----------------|------|
| **CL.TE** | Content-Length | Transfer-Encoding | chunk terminator strands a prefix |
| **TE.CL** | Transfer-Encoding | Content-Length | CL under-reads, strands chunk data |
| **TE.TE** | TE (one hop obfuscated) | TE/CL | header-mutation makes one hop ignore TE |
| **H2.CL** | HTTP/2 frame len | HTTP/1.1 Content-Length | downgrade keeps injected `content-length` |
| **H2.TE** | HTTP/2 frame len | HTTP/1.1 Transfer-Encoding | downgrade keeps injected `transfer-encoding` |
| **CSD** | front-end desyncs | (browser-driven) | victim browser poisons its own socket |

| Tool | Use |
|------|-----|
| **Burp HTTP Request Smuggler** | automated detection + the differential "confirm" that proves desync |
| **Turbo Intruder** | high-volume confirmation/exploitation — authorized, rate-limited only |
| **Smuggler.py** | HTTP/1.1 CL.TE/TE.CL/TE.TE mutation fuzzing |
| **h2csmuggler** | HTTP/2 frame manipulation for H2.CL/H2.TE |

## Validation Gate (before reporting)

Confirm all three — this is the grounding gate that separates a finding from a timing fluke:

1. **What can the attacker do now?** Show the desync affecting a **second, independent** request: a
   captured victim request, a response delivered to a benign request, or a poisoned cache entry. Timing
   deltas and `400`-vs-`200` differences are not proof.
2. **What does the victim lose?** Session/credential theft via request capture, mass cache poisoning,
   or an ACL bypass to internal functionality — quantify how many users one poisoned connection/cache
   entry affects.
3. **Reproducible in 10 minutes from scratch?** The desync confirms reliably (Burp "confirm" passes
   repeatably), and a second tester reproduces it — at low rate, without leaving the shared
   queue/cache corrupted for real users.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Desync** | Front-end and back-end disagree on request boundaries, stranding bytes on a shared connection |
| **CL.TE / TE.CL** | Which hop honors Content-Length vs Transfer-Encoding — defines the smuggling direction |
| **HTTP/2 downgrade** | H2 front-end re-emitting requests as HTTP/1.1, carrying injected CL/TE pseudo-headers |
| **Response queue poisoning** | Smuggled bytes shift which response each subsequent request receives |
| **Client-side desync (CSD)** | A front-end desync triggerable from a victim browser, poisoning its own socket |

## Tools & Systems

- **Burp Suite + HTTP Request Smuggler** — detection and the differential desync confirmation
- **Smuggler.py** — HTTP/1.1 variant and header-obfuscation fuzzing
- **h2csmuggler** — HTTP/2 downgrade smuggling probes
- **curl** — front-end fingerprinting and single-request acceptance probes

## Common Pitfalls

- **Claiming smuggling from timing alone.** Network jitter mimics desync delay — require a second-request effect.
- **Treating CL+TE acceptance as the bug.** It is a lead; the boundary split must be confirmed.
- **High-rate fuzzing on production.** Turbo Intruder bursts can corrupt real users' traffic — authorized, low-rate, off-peak only.
- **Testing classic CL/TE on modern proxies.** Nginx/Caddy/Envoy reject them — pivot to HTTP/2 downgrade.
- **Leaving the queue/cache poisoned.** Verify the shared state is clean after testing; a stuck poison harms real users.
- **Ignoring the front-end fingerprint.** The product dictates which variant is viable — fingerprint first.

## Related Skills & Chains

- **hunt-cache-poison** — a confirmed desync that stores an attacker response in the shared cache is the
  highest-impact smuggling outcome; hand the cache-keying and persistence analysis there.
- **hunt-host-header** — Host/routing header manipulation overlaps the front-end/back-end disagreement
  surface and feeds request-tunnelling/ACL-bypass chains.
- **hunt-auth-bypass** — smuggling an internal-path request past front-end ACLs reaches endpoints the
  edge was supposed to gate, a direct authentication/authorization bypass.
- Pairs with Hannibal's recon: fingerprinting the CDN/proxy chain identifies the multi-tier
  architectures where desync is even possible.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*

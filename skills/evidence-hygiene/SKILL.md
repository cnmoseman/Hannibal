---
name: evidence-hygiene
description: 'Captures, sanitizes, and handles engagement evidence so a finding is provable
  without leaking secrets or harming users — the OPSEC discipline behind every screenshot, HTTP
  capture, and HAR file. Covers reproducible evidence capture (request/response, timestamps,
  annotated screenshots, video), chain-of-custody and an audit trail, scope discipline (only
  in-scope targets, only the data needed), data minimization and PII handling (redact your own
  session cookies/tokens/API keys always; redact other users'' PII unless cross-account impact is
  the point; leave triager-useful metadata like trace/request IDs and test-account UIDs visible),
  HAR sanitization with jq, benign-marker cleanup, and post-engagement credential rotation. Aligns
  with Hannibal''s audit log, scope gate, and engagement data model. Use when capturing a PoC,
  redacting evidence before submission, sanitizing a HAR, handling PII, or cleaning up planted
  markers/test artifacts. Activates for screenshot/HAR redaction, cookie/token masking, scope
  checks, chain-of-custody, and evidence-handling questions.

  '
domain: cybersecurity
subdomain: operational-security
tags:
- evidence
- OPSEC
- chain-of-custody
- scope
- data-handling
- audit
- PII
- redaction
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
related_skills:
- report-writing
- triage-validation
- bb-methodology
---
# Evidence Hygiene & Engagement OPSEC

## When to Use

Use this skill whenever you capture proof of a finding or handle data pulled from a target. Good
evidence convinces a triager that the bug is real; bad evidence either fails to prove the point or
leaks something it shouldn't — your live session cookie, a real user's PII, an unrotated
credential. The discipline is: capture enough to prove it, and nothing more.

This runs alongside every hunt and feeds report-writing. It also governs the housekeeping that
keeps an engagement clean: staying in scope, minimizing the data you touch, removing benign markers
you planted, and keeping an audit trail of what you did — which in Hannibal is backed by the audit
log and the engagement data model.

**Scope & authorization discipline:** capture evidence only from in-scope targets, and only the
data needed to demonstrate the issue. Pulling extra records "to be thorough" is a scope and
privacy violation, not diligence. When demonstrating access to other users' data, take the minimum
sample that proves the boundary was crossed, then stop.

## Prerequisites

- A proxy (Burp/ZAP) that logs full request/response, plus a screenshot tool that can annotate.
- `jq` for HAR/JSON sanitization, and an image editor for black-bar redaction.
- A private, access-controlled store for unredacted originals (kept separate from what you submit).
- The engagement scope in front of you, and Hannibal's audit log capturing Commands-Run.

## The Minimization Discipline (read first — non-negotiable)

**Evidence exists to convince a triager. Anything beyond that — live cookies, real-user PII,
internal IDs that don't help — must not be in the submitted evidence.** Capture for proof, redact
for everything else.

**Data classes and how to treat each:**
- **Your-account secrets** (session cookies, OAuth/bearer tokens, API keys) → **always redact.**
- **Other users' PII** (names, emails, phones, photos) → **redact unless** cross-account impact is
  exactly what you're proving, then show the minimum sample.
- **Triager-useful metadata** (trace IDs, request IDs, timestamps, test-account UIDs, response
  shape) → **leave visible** — it helps the reviewer and the fixer.
- **Test-account credentials** → acceptable only if **rotated/dead** immediately after submission.

**Workflow:** before any artifact leaves your machine, classify every value in it against the four
classes above and redact accordingly. If you're unsure which class a value is, redact it.

## Workflow

### Step 1 — Capture reproducibly
Record the full HTTP request and response, a timestamp, and the exact endpoint. Prefer capture that
*avoids* embedding secrets in the first place — e.g. drive the request from the DevTools console
with `credentials: 'include'` so the cookie is sent automatically and never appears on screen.
Prevention beats redaction.

### Step 2 — Classify, then redact
Walk every value in the artifact through the four data classes. Redaction methods, in order of
preference:
- **Prevention-first** — capture so the secret never appears (console fetch, scoped screenshots).
- **Black-bar annotation** — mask values in screenshots with an opaque bar (not blur — blur can be
  reversed).
- **Find/replace automation** — strip headers from text/HAR artifacts programmatically.

### Step 3 — Sanitize HAR / network archives
HAR files silently embed cookies and auth headers. Strip them before attaching:
```bash
# remove Cookie / Authorization / Set-Cookie from every entry
jq '.log.entries[].request.headers  |= map(select(.name|test("(?i)^(cookie|authorization)$")|not))
  | .log.entries[].response.headers |= map(select(.name|test("(?i)^set-cookie$")|not))' \
  raw.har > sanitized.har
```
Re-open the sanitized HAR and confirm the secrets are gone before it leaves your machine.

### Step 4 — Scope & data minimization
Confirm every captured target is in scope. Keep extracted data to the smallest sample that proves
the finding — one other user's record, not the whole table. Document what you accessed so the
audit trail is honest.

### Step 5 — Benign-marker & artifact cleanup
Remove anything you planted to prove a bug: test web shells, uploaded marker files, injected
canary records, claimed third-party resources (see hunt-subdomain). Note the cleanup in the report
so the defender knows nothing was left behind.

### Step 6 — Post-submission discipline
Rotate or invalidate any test-account credentials that appear in evidence so they're dead on
arrival. Store unredacted originals privately (for re-validation requests), submit only the
sanitized set, and periodically audit local engagement artifacts so old PII/secrets don't linger.

## Redaction Reference

```
# Always redact     Cookie, Set-Cookie, Authorization, X-Api-Key, bearer/OAuth tokens, session IDs
# Redact (usually)  other users' name/email/phone/photo  → unless proving cross-account, show minimum
# Keep visible      trace-id, request-id, timestamp, test-account UID, response shape/status
# Rotate after use  any test-account password shown in evidence
# HAR strip (jq)    drop request Cookie/Authorization + response Set-Cookie  (Step 3)
# Mask method       black bar > blur (blur is reversible); prevention (console fetch) > masking
# Cleanup           remove planted shells/markers/canaries; release claimed resources; note it
```

## Quality Gate (before evidence leaves your machine)

Confirm all three — the OPSEC analogue of the grounding gate:

1. **Does it still prove the finding after redaction?** The masked artifact must retain the request,
   the effect, and the endpoint — over-redaction that hides the proof is as useless as a leak.
2. **Is every secret and unnecessary PII gone?** Your cookies/tokens removed; other users' PII
   reduced to the minimum the impact requires; HAR sanitized and re-checked.
3. **Is the engagement left clean and accountable?** Planted markers removed, test creds rotated,
   in-scope only, and the audit trail reflects what you actually touched.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Data minimization** | Capturing and retaining only the data needed to prove the finding |
| **Chain of custody** | A reliable record of how evidence was captured, stored, and handled |
| **Prevention-first capture** | Recording so secrets never enter the artifact (e.g. console fetch) |
| **Triager-useful metadata** | IDs/timestamps that help the reviewer and should stay visible |
| **Benign marker** | A harmless artifact planted to prove a bug (web shell, canary, claimed resource) — must be cleaned up |
| **Credential rotation** | Making a shown test credential dead immediately after submission |

## Tools & Systems

- **Burp / ZAP** — full request/response capture and history
- **jq** — HAR/JSON header stripping (the reusable filter above)
- **Image editor** — opaque black-bar redaction (never blur)
- **Hannibal audit log + engagement data model** — the chain-of-custody / Commands-Run backbone
- **A private artifact store** — unredacted originals kept separate from submissions

## Common Pitfalls

- **Blurring instead of masking.** Blur is reversible — use an opaque bar.
- **Leaking your own session cookie.** The most common evidence leak; capture so it never appears.
- **Over-collecting other users' data.** Pulling more PII than the impact needs is a scope/privacy
  violation, not thoroughness.
- **Forgetting HAR headers.** HAR exports embed cookies/auth silently — always run the jq strip.
- **Leaving markers behind.** An uploaded shell or claimed subdomain you forget is a real exposure
  you created — clean up and note it.
- **Unrotated test creds.** A throwaway password in evidence is a live secret until you kill it.

## Related Skills & Chains

- **report-writing** — consumes the sanitized artifacts this skill produces; the two run back to
  back at submission time.
- **triage-validation** — validation generates the evidence; this skill governs how that evidence
  is captured and handled.
- **bb-methodology** — evidence hygiene is the discipline layer under every phase of that workflow,
  especially Prove & Escalate and Validate & Report.
- **hunt-subdomain** — its claimed-resource markers are exactly the kind of planted artifact this
  skill requires you to release and document.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
evidence-handling guidance; see the source repo for the full citations.*

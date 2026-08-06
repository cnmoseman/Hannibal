---
name: report-writing
description: 'Writes clear, high-signal vulnerability reports that survive triage — for bug-bounty
  platforms (HackerOne, Bugcrowd, Intigriti, Immunefi) and formal engagement deliverables. Covers
  the impact-first title formula ([bug class] in [endpoint] allows [actor] to [impact]),
  severity scoring with CVSS v3.1 and v4.0, copy-paste-ready reproduction steps, impact framing
  in business terms, concrete remediation, the executive summary, embedding evidence (HTTP
  request/response blocks, screenshots, video PoC), and responsible-disclosure timing. Aligns
  with Hannibal''s Report Builder and OSINT executive report (themed HTML, Commands-Run from the
  audit log, print-to-PDF). Use when writing up a finding, drafting a disclosure, scoring
  severity, structuring a report, or turning raw evidence into a submission a tired triager will
  accept on the first pass. Activates for report drafting, CVSS scoring, repro-step writing,
  remediation guidance, and executive-summary composition.

  '
domain: cybersecurity
subdomain: reporting-and-disclosure
tags:
- reporting
- CVSS
- remediation
- executive-summary
- repro-steps
- responsible-disclosure
- bug-bounty
- triage
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
related_skills:
- evidence-hygiene
- triage-validation
- bb-methodology
---
# Vulnerability Report Writing

## When to Use

Use this skill when you have a confirmed finding and need to communicate it — to a bug-bounty
triager, a client, or a remediation team. A report's job is not to record what you did; it is to
make a busy reader believe, in under a minute, that the bug is real, understand its impact, and
know how to fix it. The same finding earns or loses its severity on how it is written.

The reader is a tired person reviewing dozens of reports a day. They read the **title (3s)**, then
the **summary (15s)**, then the **HTTP request/response block (30s)**, and decide. Optimize that
sequence ruthlessly. This skill applies whenever you submit a finding, and it feeds Hannibal's
Report Builder / OSINT executive report so the written narrative and the generated HTML/PDF tell
the same story.

**Scope & disclosure discipline:** report only findings you are authorized to disclose, through
the channel the program/engagement specifies. Honor the program's disclosure policy and embargo —
publishing a write-up before a fix is shipped (or before the program permits) can burn the report
and the relationship. When in doubt, ask before publishing.

## Prerequisites

- A **validated** finding (see triage-validation) — reporting precedes nothing; never write up a
  "could potentially" you have not proven.
- **Sanitized evidence** ready (see evidence-hygiene): redacted HTTP request/response, screenshots,
  optional video; your own secrets and unrelated PII removed.
- Two test accounts where the bug is access-control-related (attacker + victim), so the report can
  show the boundary being crossed.
- The program's rules: platform, accepted severity framework (CVSS 3.1 vs 4.0), VRT/category map,
  and disclosure policy.

## The Receipts Discipline (read first — non-negotiable)

**Never write "could potentially" or "may allow." Either you demonstrated it or you don't report
it.** This is Hannibal's grounding/receipts rule applied to prose: every claim in the report must
be backed by evidence the reader can see, not theory you are inferring.

**Weak (rejected) report language:**
- "This could potentially allow an attacker to…" — prove it or cut it.
- "An attacker may be able to read other users' data." — show one other user's record you read.
- A status-code change with no response body proving the effect.

**Strong (accepted) report language:**
- "Sending request X as user A returns user B's invoice (response below, line N)."
- A copy-paste HTTP request + the response that demonstrates the impact, with the exact endpoint.
- A severity score whose vector matches what the evidence actually shows.

**Workflow:** for every sentence asserting impact, point at the evidence that proves it. If you
can't, the sentence is a guess — delete it or go prove it first.

## Workflow

### Step 1 — Title: impact-first formula
Lead with what the attacker can do, not how you found it:
```
[Bug Class] in [Endpoint] allows [Actor] to [Impact] [Scope]
e.g. "IDOR in /api/v2/invoices/{id} allows an authenticated user to read any customer's invoice"
```
The title alone should let a triager assign rough severity.

### Step 2 — Executive summary (the 15-second read)
2–4 sentences: the vulnerability, the affected component, the concrete impact, and who is exposed.
Impact first, mechanism second. No tooling narrative, no "while fuzzing I noticed…".

### Step 3 — Reproduction steps (the 30-second read)
Numbered, copy-paste-ready, deterministic. Include the **exact** endpoint, the full HTTP request,
the two accounts used (by role/UID), and the response that shows the effect. A second person must
be able to reproduce it from the report alone, with nothing implied.

### Step 4 — Impact (business terms)
Translate the technical effect into what the organization loses: account takeover, mass PII
exposure, financial loss, regulatory exposure. Tie it to the specific data/accounts reachable —
"any customer's invoice," not "sensitive data."

### Step 5 — Severity / CVSS
Score with CVSS 3.1 (or 4.0 where the program prefers it). Publish the vector string, not just the
number, so the reader can audit it. Keep the vector honest — an inflated score gets the whole
report discounted. Rough anchors: Critical = auth bypass / RCE / full ATO; High = mass PII /
privilege escalation; Medium = single-user IDOR / low-interaction XSS; Low = minor info disclosure.

### Step 6 — Remediation
Give a concrete, implementable fix tied to the root cause (e.g. "enforce an object-level
ownership check on `invoice_id` server-side"), not a generic "validate all input." If there's a
defense-in-depth follow-up, list it separately.

### Step 7 — Evidence embedding
Place the request/response block inline at the point it proves a claim. Screenshots annotated;
video only where motion matters (a multi-step chain). All evidence sanitized per evidence-hygiene.
In Hannibal, the Report Builder pulls Commands-Run from the audit log — make sure the narrative
matches those receipts.

### Step 8 — Platform fit & length
Tune structure to the destination: HackerOne (Summary → Steps → Impact → Fix narrative); Bugcrowd
(severity-request first, then VRT category); Intigriti (concise, video PoC preferred); Immunefi
(working exploit code is the deliverable). Keep it tight — under ~600 words; triagers skim long
reports.

## Report Skeleton & Pre-Submit Checklist

```
Title:        [Bug Class] in [Endpoint] allows [Actor] to [Impact] [Scope]
Summary:      2–4 sentences, impact-first
Steps:        1..N numbered, copy-paste HTTP, two accounts, deterministic
Impact:       business terms, specific data/accounts reachable
Severity:     CVSS 3.1/4.0 vector string + score
Remediation:  concrete, root-cause fix (+ defense-in-depth)
Evidence:     inline sanitized request/response, annotated screenshots, optional video
```

Pre-submit checklist:
```
[ ] Exact endpoint path(s) present
[ ] Copy-paste-ready HTTP request(s)
[ ] Response that shows the vulnerability
[ ] Two test accounts where access control is involved
[ ] No "could/may/potentially" — every claim has evidence
[ ] CVSS vector string published and honest
[ ] Evidence sanitized (own secrets + unrelated PII removed)
[ ] Disclosure policy / embargo respected
[ ] < ~600 words, no typos
```

## Quality Gate (before submitting)

Confirm all three — the reporting analogue of the grounding gate:

1. **Can a stranger reproduce it from the report alone?** Endpoint, request, accounts, and the
   confirming response are all present; nothing is implied or "left as an exercise."
2. **Does the stated severity match the shown impact?** The CVSS vector reflects what the evidence
   demonstrates — not the worst case you imagine. An honest score survives re-scoring.
3. **Is every impact claim backed by visible evidence?** No "could/may/potentially." If a sentence
   isn't proven by an attached artifact, it's cut or proven first.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Impact-first** | Leading with what the attacker can do, before how the bug was found |
| **Receipts** | Every assertion backed by visible evidence (Hannibal grounding discipline) |
| **CVSS vector** | The full string (e.g. `CVSS:3.1/AV:N/AC:L/...`) that justifies the numeric score |
| **VRT** | Bugcrowd's Vulnerability Rating Taxonomy — the category map a report must align to |
| **Triage read order** | Title (3s) → summary (15s) → request block (30s) — optimize this sequence |
| **Disclosure embargo** | The window during which a finding must stay private per program policy |

## Tools & Systems

- **Hannibal Report Builder / OSINT exec report** — themed HTML + print-to-PDF; Commands-Run from
  the audit log; keep the narrative consistent with these receipts
- **CVSS calculators (3.1 / 4.0)** — produce the vector string, not just the number
- **Platform editors** (HackerOne/Bugcrowd/Intigriti/Immunefi) — each has its own structure to fit
- **Markdown / screenshot annotation** — clean, inline, sanitized evidence

## Common Pitfalls

- **Theoretical language.** "Could potentially" is an instant credibility hit — prove it or drop it.
- **Method-first narration.** The triager doesn't care how you fuzzed; they care what the bug does.
- **Status-code-only proof.** A `200` vs `403` is not impact — show the response body that proves
  the effect.
- **Inflated CVSS.** One dishonest vector makes the reviewer distrust the whole report.
- **Generic remediation.** "Validate input" helps no one — name the root-cause fix.
- **Ignoring disclosure policy.** Publishing before the embargo lifts can void the report and the
  relationship.

## Related Skills & Chains

- **evidence-hygiene** — produces the sanitized artifacts this report embeds; run it before writing.
- **triage-validation** — the validation that must pass *before* a report exists; reporting a
  non-validated finding is the cardinal error.
- **bb-methodology** — reporting is the final phase of that end-to-end workflow; this skill is its
  "Validate & Report" gate in depth.
- Feeds Hannibal's Report Builder and OSINT executive report so the written and generated outputs
  agree.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
triage guidance; see the source repo for the full citations.*

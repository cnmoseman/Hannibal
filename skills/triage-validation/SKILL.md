---
name: triage-validation
description: 'The grounding discipline behind every Hannibal hunt — how to turn a raw observation
  into a defensible finding before it is reported. Covers deduplication against existing findings
  and known issues, severity and CVSS scoring, the impact-versus-precondition test (does the bug
  actually matter, and how reachable is it), reproducibility from a clean state, and the
  out-of-band / receipt-evidence rule: you do not claim a finding until a receiver you control or a
  captured artifact proves it. Use when triaging hunt output, deciding whether a candidate is real,
  assigning severity, deduping, or gating a finding before report-writing. Activates for triage,
  validation, false-positive review, severity/CVSS scoring, dedup, reproducibility, and
  proof-before-claim decisions. This is process, not an exploit skill — no payloads.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- triage
- deduplication
- severity
- CVSS
- false-positive
- reproducibility
- grounding
- out-of-band-evidence
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
related_skills:
- report-writing
- evidence-hygiene
- hunt-ssrf
---
# Finding Triage & Validation

## When to Use

Use this skill at the moment a hunt produces a *candidate* — an interesting response, a reflected
payload, a permissive header, a timing delta — and before that candidate becomes a reported finding.
It is the meta-skill that every `hunt-*` proof gate is a specialization of: SSRF needs an out-of-band
callback, CORS needs a browser read, smuggling needs a second-request effect, auth-bypass needs a
privileged action. This skill is the general form of that discipline — **the bar a thing must clear to
be called real** — plus the triage steps (dedup, severity, reproducibility) that decide whether and
how it gets reported.

Apply it whenever you are about to write "I found X." It protects against the two failure modes that
waste a reviewer's time and burn credibility: the **false positive** (a finding that isn't real) and
the **non-finding** (a real behavior with no impact reported as if it mattered).

**Scope note:** this is process, not exploitation — there are no payloads here. It governs how you
*judge* the output of the offensive skills, and it assumes those skills were run only within the
written engagement scope.

## Prerequisites

- The raw evidence from the hunt (requests/responses, callbacks, screenshots, logs) kept verbatim.
- The list of already-reported findings / known issues for this engagement, to dedup against.
- The applicable severity framework (CVSS v3.1/v4.0 calculator, or the program's own rating rubric).
- The engagement scope document, to confirm the asset and the impact are in bounds.
- A clean session/environment to attempt independent reproduction.

## The Receipt Rule (read first — non-negotiable)

**You do not claim a finding until a receiver you control, or a captured artifact, proves it.** This is
the single discipline underneath all the hunt proof gates: an *assertion of impact requires a receipt*.
A receipt is something external to your hopeful interpretation — an out-of-band callback, a captured
victim request, a returned secret, a rendered screenshot, a stored marker you read back.

**NOT a receipt (these mislead constantly):**
- An **error message that echoes your input** — string formatting, not behavior (the SSRF "URL in the
  error" trap, the reflected-but-not-executed payload).
- A **status-code or timing difference** alone — can come from validation, caching, or jitter, not the
  vulnerability you are claiming.
- "**The code looks wrong**" / a version that is *known-vulnerable* but not exercised here.

**IS a receipt:** an OOB DNS/HTTP hit tied to your unique marker; a credential/secret/file's actual
contents; a cross-origin body read in a real browser; a second user's request captured; a benign-marker
command returning `id`. If you cannot point to a receipt, you have a *lead*, not a finding — keep
testing or drop it.

## Workflow

### Step 1 — Reproduce from a clean state
Re-run the candidate from a fresh session/browser/account, ideally on a second machine or a colleague's
hands. A finding that only fires from your already-primed state (a cached token, a specific tab, a race
you happened to win) is not yet reportable. Note the exact, ordered steps as you go — they become both
the reproduction proof and the report's PoC.

### Step 2 — Demand the receipt (false-positive gate)
Hold the candidate against the Receipt Rule. For the class in question, name the specific receipt you
have:

| Class | The receipt that proves it |
|-------|----------------------------|
| SSRF / blind injection | OOB callback on your unique marker |
| CORS / CSWSH | authenticated body read in a real browser from a foreign origin |
| Request smuggling | the desync affecting a *second, independent* request |
| Auth bypass | access to something not yours / a privileged action performed |
| File read (XXE/LFI) | the actual file bytes returned |
| RCE | benign-marker command output (`id`/`whoami`) or an OOB hit |

No matching receipt ⇒ it is a lead. Retract any claim that rests only on an echoed input, a status
delta, or a timing difference.

### Step 3 — Apply the impact-vs-precondition test
A finding's value is **impact discounted by how hard it is to reach**. Ask, separately:
- **Impact:** what does the victim concretely lose — credentials, PII, funds, code execution, account
  takeover? "A control is technically bypassed" with no asset loss is low or informational.
- **Precondition:** what must be true to exploit it — an unauthenticated internet user, or a chain of
  rare conditions (a specific victim's live session, a non-default config, a timing window you can't
  recreate)? Heavy preconditions lower realistic severity even when raw impact is high.
State both explicitly; the gap between them is where over- and under-claiming happen.

### Step 4 — Deduplicate
Before scoring, check the candidate against already-reported findings and known issues:
- Is this the **same root cause** as an existing report on a different endpoint? Often it should be
  consolidated into that finding (one bug, many sinks), not filed again.
- Is it a **known/accepted issue** or explicitly out of scope per the program? Then it is not reportable.
- Is it a **duplicate of a public CVE / prior disclosure** the program already tracks? Note it, don't refile.
Distinguish "same class" (may be distinct bugs) from "same instance/root cause" (a dup).

### Step 5 — Score severity
Rate with the engagement's framework (typically CVSS), driven by the *demonstrated* impact and the
*real* precondition from Step 3 — not the worst theoretical case:
- Use a CVSS calculator and record the full vector string, not just the number, so the score is auditable.
- Let preconditions move the metrics honestly (Attack Complexity, Privileges Required, User Interaction).
- Sanity-check against the program's own rubric; when in doubt, justify the rating in prose rather than
  inflating the vector.

### Step 6 — Gate or hand off
Decide the outcome:
- **Report** — receipt in hand, deduped, impact real, severity justified, reproducible → hand to
  `report-writing` with the verbatim evidence (`evidence-hygiene` keeps it clean and untampered).
- **Keep as a lead** — promising but no receipt yet → continue testing toward the proof.
- **Drop** — false positive, no impact, duplicate, or out of scope → record why, so it isn't re-chased.

## Triage Reference

| Decision point | Reportable | Not reportable |
|----------------|-----------|----------------|
| Evidence | a receipt (callback / artifact / rendered proof) | echoed input, status/timing delta, "looks wrong" |
| Impact | concrete asset loss (creds, PII, RCE, ATO) | abstract "control bypassed", no asset |
| Reproducibility | clean-state, ordered steps, second-person repeatable | only from your primed state / one-off luck |
| Dedup | new root cause | same instance as an existing/known/out-of-scope issue |
| Severity | CVSS vector justified by demonstrated impact + real precondition | worst-case score with no demonstrated path |

Quick gate (all must be yes to report): **Receipt? Impact? Reproducible? Not a dup? In scope?**

## Key Concepts

| Term | Definition |
|------|-----------|
| **Receipt** | External proof of behavior (OOB callback, captured artifact, rendered read) — not your interpretation |
| **Lead vs finding** | A lead is interesting but unproven; a finding has a receipt and survives the triage gates |
| **Impact vs precondition** | Severity ≈ what the victim loses, discounted by how hard the bug is to actually reach |
| **Deduplication** | Collapsing same-root-cause observations into one finding; dropping known/out-of-scope/CVE dups |
| **CVSS vector** | The full scored string (not just the number) so a rating is transparent and auditable |
| **Reproducibility** | The bug fires again from a clean state via written, ordered steps a second person can follow |

## Tools & Systems

- **A CVSS calculator (v3.1 / v4.0)** — produce an auditable vector string for each finding
- **The engagement's findings tracker / known-issue list** — the dedup reference
- **A clean browser profile / second machine / colleague** — independent reproduction
- **Verbatim evidence capture** — raw requests, callbacks, and screenshots preserved untampered (see `evidence-hygiene`)

## Common Pitfalls

- **Claiming on an echoed input.** A reflected/error-embedded value is formatting, not behavior — demand a receipt.
- **Severity inflation.** Scoring the worst theoretical case instead of the demonstrated path with its real preconditions.
- **Refiling duplicates.** Same root cause on a new endpoint is usually a consolidation, not a new finding.
- **Skipping clean-state reproduction.** A bug that only works from your primed session isn't yet reportable.
- **Confusing "known-vulnerable version" with "exploited."** A version match is a lead until the path is exercised.
- **Reporting impactless control bypasses.** No asset loss = low/informational; say so honestly.

## Related Skills & Chains

- **report-writing** — the downstream step: a validated finding, with its receipt and CVSS vector, is
  handed off here to be written up for the program.
- **evidence-hygiene** — keeps the receipts and PoC artifacts verbatim, ordered, and untampered so the
  reproduction survives review.
- **hunt-ssrf** — the exemplar proof gate: its mandatory out-of-band confirmation is the concrete form
  of this skill's Receipt Rule; every other `hunt-*` gate is the same discipline specialized to its class.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
disclosures; see the source repo for the full report citations.*

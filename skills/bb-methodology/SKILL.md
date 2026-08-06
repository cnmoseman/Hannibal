---
name: bb-methodology
description: 'Orchestrates an end-to-end bug-bounty / web-engagement workflow — the meta-skill that
  sequences recon, attack-surface mapping, vulnerability discovery, proof-and-escalation, and
  validation-and-reporting into one disciplined loop. Opens with engagement-mode confirmation (bug
  bounty vs red team vs pentest vs internal audit — what counts as a finding differs), then runs
  five non-linear phases with a 20-minute anti-rabbit-hole rotation. Encodes the hunter thinking
  framework (critical / multi-perspective / tactical / strategic) and the non-negotiable discipline
  rules: unique 8+ char markers (never test/AAAA), the body-diff rule (status codes alone do not
  prove a bypass), the statistical-sample rule for timing claims (n>=10, mean >=2 sigma over
  baseline), and a shell-loop ban for large iteration counts. Covers scope intake, duplicate
  avoidance, program rules, and time management. Use at the start of an engagement, when deciding
  what to do next, when stuck and needing to rotate, or to keep a session grounded. Activates for
  scope intake, recon planning, attack-surface mapping, workflow/next-step questions, and triage
  hand-off.

  '
domain: cybersecurity
subdomain: web-application-security
tags:
- bug-bounty
- methodology
- scope
- workflow
- recon
- attack-surface-mapping
- ATT&CK-T1595
- ATT&CK-T1593
version: 1.0.0
author: 'uphiago (recon-skills, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1595
- T1593
related_skills:
- web2-recon
- report-writing
- evidence-hygiene
- triage-validation
---
# Bug Bounty Methodology

## When to Use

Use this skill to run an engagement end to end, and to decide what to do next at any point inside
it. It is the orchestrator that sequences the individual recon and hunt skills into one loop and
keeps the session grounded — so effort goes to provable, in-scope, non-duplicate impact instead of
rabbit holes.

The phases are **non-linear**: when a phase stalls, drop back to an earlier one. The governing rule
is the 20-minute rotation — if a target shows no progress in ~20 minutes, switch endpoint,
subdomain, or vulnerability class rather than grinding.

**Scope & mode discipline:** before any hunting, confirm the **engagement type** — it changes what
counts as a finding, and getting it wrong is the single biggest time-waster in the workflow:
- **Bug bounty** — only impact-demonstrated bugs; hygiene/best-practice findings are rejected.
- **Red team** — recon data, observations, and IoCs are themselves deliverables.
- **Penetration test** — scope-dependent; read the SoW/RoE explicitly.
- **Internal audit** — findings must map to compliance controls.

Only test in-scope assets, honor the program's rules (rate limits, prohibited actions, disclosure
policy), and check for known duplicates before investing in a write-up.

## Prerequisites

- The program brief / scope / RoE in front of you, and the confirmed engagement mode.
- Recon tooling wired up (see web2-recon for the orchestration of subdomain → live host → content →
  tech → secrets → API surface).
- A grounding setup: an OOB listener for blind classes, unique markers, and Hannibal's audit log
  capturing Commands-Run.
- triage-validation and report-writing/evidence-hygiene ready for the final phase.

## The Grounding Discipline (read first — non-negotiable)

**A lead is not a finding. Effort is justified only by provable, in-scope impact.** These four
rules keep the workflow honest and are the source of most avoided false positives:

1. **Marker discipline** — prove reflection/injection with an unmistakable 8+ character random
   marker; never `test`, `AAAA`, or `1234`, which collide with real content.
2. **Body-diff rule** — a status-code change (403→200) does **not** prove a bypass; verify the
   **response body** actually changed to the privileged content.
3. **Statistical-sample rule** — any timing-based claim needs n≥10 interleaved trials with the mean
   ≥2σ above baseline; a single slow response is jitter, not proof.
4. **Shell-loop ban** — for loops over ~5 iterations, use Python, not shell — silent array-expansion
   and quoting failures produce false negatives/positives.

If a candidate can't clear these, it's a lead to keep probing, not a finding to report.

## Workflow

### Phase 0 — Mode & scope intake
Confirm the engagement type (above), read the scope and program rules, list in-scope assets and
prohibited actions, and note known-duplicate areas. Set the success criterion for *this* engagement
("impact-demonstrated bug" vs "IoC/observation" vs "control mapping").

### Phase 1 — Recon (maximize attack surface)
Enumerate the reachable surface — subdomains, live hosts, endpoints, parameters, tech stack,
exposed secrets, API surface. Hand the orchestration to **web2-recon**; this phase ends with an
inventory of candidate sinks, not findings.

### Phase 2 — Map & analysis (understand the app)
Model the application: roles and trust boundaries, data flows, authentication/session design, and
where user input meets a sink. Apply the thinking framework:
- **Critical** — question every trust boundary; reverse-engineer the developer's assumptions.
- **Multi-perspective** — test horizontally (same role, other users), vertically (other roles), and
  along data flows.
- **Tactical** — notice naming anomalies, error-message differences, version mismatches.
- **Strategic** — remember the asymmetry: you need one hole, the defender must close all of them.

### Phase 3 — Vulnerability discovery
Pick the candidate class for each sink and hunt it (route to the matching `hunt-*` skill). Use
error-based signals where available, OOB/blind confirmation otherwise. Apply the 20-minute rotation
— no progress, switch target/class.

### Phase 4 — Prove & escalate
Turn a confirmed bug into maximum demonstrated business impact: chain it, reach real data/accounts,
show the worst *proven* outcome. Capture evidence as you go under evidence-hygiene. Stop at proof —
don't cause damage to inflate severity.

### Phase 5 — Validate & report
Run the finding through triage-validation (the grounding gate), then write it up with report-writing
using sanitized evidence. Check for duplicates one last time, score severity honestly, and submit
through the program's channel respecting its disclosure policy.

### Throughout — anti-rabbit-hole rotation
Keep a running list of untouched endpoints/subdomains/classes. When stuck, rotate rather than
grind; return to a stalled lead later with fresh context.

## Workflow Reference

```
Phase 0  Mode + scope intake     → engagement type set, in-scope list, success criterion
Phase 1  Recon                   → attack-surface inventory (→ web2-recon)
Phase 2  Map & analysis          → roles/trust-boundaries/data-flows; thinking framework
Phase 3  Vuln discovery          → route to hunt-* per sink; 20-min rotation
Phase 4  Prove & escalate        → max PROVEN impact; capture evidence (→ evidence-hygiene)
Phase 5  Validate & report       → triage-validation gate → report-writing; dup-check; disclose

Discipline: 8+ char markers · body-diff not status-diff · timing n>=10 & 2σ · Python loops >5
Rotation:   no progress in ~20 min → switch endpoint / subdomain / vuln class
```

## Quality Gate (before claiming the engagement produced a finding)

Confirm all three — the orchestration analogue of the grounding gate:

1. **Is it in scope and the right kind of finding for this mode?** A perfect bug on an out-of-scope
   asset, or a hygiene note in a bug-bounty, is not a deliverable.
2. **Does it clear all four discipline rules?** Real marker, body diff (not just status), timing
   statistically sound, loops not silently broken.
3. **Is it non-duplicate and provable end to end?** Checked against known dupes, validated through
   triage-validation, and reproducible from the eventual report.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Engagement mode** | Bug bounty / red team / pentest / audit — determines what counts as a finding |
| **Non-linear phases** | Recon → Map → Discover → Escalate → Report, with free movement backward |
| **20-minute rotation** | Switch target/class when a lead shows no progress in ~20 minutes |
| **Body-diff rule** | Proof requires the response body to change, not just the status code |
| **Statistical-sample rule** | Timing claims need n≥10 interleaved trials, mean ≥2σ over baseline |
| **Asymmetry** | The attacker needs one hole; the defender must close every one |

## Tools & Systems

- **web2-recon** — the recon orchestration this methodology calls in Phase 1
- **hunt-\*** skills — the per-class discovery skills routed to in Phase 3
- **triage-validation / report-writing / evidence-hygiene** — the Phase 5 gate and deliverable chain
- **Hannibal audit log** — Commands-Run receipts that keep the session accountable
- **OOB listener (interactsh / Collaborator)** — grounding for blind classes across phases

## Common Pitfalls

- **Skipping mode confirmation.** Hunting a bug-bounty as if it were a red team (or vice-versa)
  wastes the whole session on the wrong deliverables.
- **Grinding a stuck lead.** Without the 20-minute rotation, one rabbit hole eats the engagement.
- **Status-code euphoria.** A 403→200 with an unchanged body is not a bypass — apply the body-diff
  rule.
- **One-shot timing claims.** Network jitter mimics injection; require the statistical sample.
- **Weak markers.** `test`/`AAAA` collide with real content and manufacture false positives.
- **Reporting before validating.** Phase 5 order is validate → report; reversing it ships guesses.

## Related Skills & Chains

- **web2-recon** — Phase 1 in depth: the orchestration of subdomain → host → content → tech →
  secrets → API surface that feeds the attack-surface inventory.
- **report-writing** — the Phase 5 deliverable; impact-first, receipts-backed write-up.
- **evidence-hygiene** — the capture/handling discipline running under Phases 4–5.
- **triage-validation** — the grounding gate every finding clears before it becomes a report.

---
*Adapted under MIT from the `recon-skills` project (github.com/uphiago/recon-skills),
re-authored into Hannibal's skill format. Methodology synthesized from public bug-bounty
practice; see the source repo for the full citations.*

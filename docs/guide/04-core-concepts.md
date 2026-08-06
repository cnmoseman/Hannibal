# Core concepts

> [Documentation](README.md) / Core concepts

**What it is.** The vocabulary the rest of this guide assumes: engagement, scope, engagement type, phase, target, finding, audit trail, and the methodology gate. Read this once and every other page reads faster.

## Engagement

An **engagement** is a single authorized testing effort, the root object everything else hangs off. One engagement owns its own scope, findings, command runs, audit log, chat history, and reports. You select an engagement to make it active, and every tab then operates within it.

Each engagement gets its own data directory (`data/engagements/<id>/`), so switching engagements swaps the whole working context. On first launch Hannibal seeds a sample engagement scoped to `scanme.nmap.org` (the host Nmap publishes for authorized scan testing) so there's something safe to explore immediately. See [Engagements](05-engagements.md) to create and manage them.

## Scope

**Scope** is the set of targets and rules an engagement is authorized to test. It is the single authority for "in scope vs. out of scope," and the scope gate consults it on every command.

Scope is stored as a `scope_json` structure on the engagement with these fields:

- **`cidrs`**: authorized network ranges (for example `10.10.0.0/24`).
- **`ips`**: individual authorized IP addresses.
- **`domains`**: authorized hostnames and domains (for example `cannae.example.com`).
- **`time_window`**: an optional authorized testing window; commands outside it are rejected.
- **`current_phase`**: the engagement's current phase (see below).
- **`engagement_type`**: the engagement type (see below).

The scope gate extracts *every* IP and hostname from a proposed command and rejects the command unless each target falls inside these authorized CIDRs, IPs, domains, and time window. There is no override. See [Authorization & safety](15-authorization-and-safety.md).

## Engagement types

Every engagement has one of four **types**, chosen when you create it. The type selects the methodology template Hannibal fills from your scope and objectives, and it caps how far autonomous mode may go (its "tier ceiling").

| Type | Code | Focus |
|---|---|---|
| Web App Test | `web_app` | Web application security testing (OWASP WSTG). |
| Penetration Test | `pentest` | Systematic, time-boxed exploitation with full coverage. |
| Vulnerability Assessment | `vuln_assessment` | Non-exploitative: risk scoring, compliance-oriented. |
| Red Team | `red_team` | Adversary emulation, full kill-chain, stealth ops. |

The type also gates certain features. Phishing campaigns, for instance, are permitted only on `pentest` and `red_team` engagements (see [Authorization & safety](15-authorization-and-safety.md)), and in autonomous mode a `vuln_assessment` is capped at non-intrusive tooling while `pentest` / `red_team` may reach confirm-gated active exploitation (see [Autonomous mode](16-autonomous-mode.md)).

## Phases

An engagement moves through **phases**. The current phase is set when you create or edit the engagement and shown as a badge on its card:

1. **Recon**: reconnaissance and enumeration.
2. **Exploitation**: active exploitation.
3. **Post-Exploitation**: actions on a compromised host.
4. **Lateral Movement**: pivoting deeper into the environment.
5. **Report**: writing up the deliverable.

The phase is a marker of where you are in the engagement; it informs the assistant's advice and the methodology.

## Targets

A **target** is an individual host, IP, or domain you act against, always drawn from the engagement's scope. When you pivot a host discovered during OSINT into the Commands tab, Hannibal folds it into the appropriate scope bucket (`cidrs`, `ips`, or `domains`, classified by shape) so it becomes a tracked, in-scope target rather than a one-off. See [OSINT](08-osint.md) and [Commands](07-commands.md).

## Findings

A **finding** is a structured result distilled from tool output. It carries a severity, the target it concerns, and a citation back to the evidence. Findings are what the Report builder assembles into the deliverable. See [Report](12-report.md).

A related term you'll see is a **run**: one execution of a command or tool, recorded to the audit log together with its output. Findings are distilled *from* runs; runs are the raw record.

## Audit trail

The **audit trail** is the durable, append-only record of every proposed and executed command plus its output. Each entry captures the command, its resolved target, the operator or agent responsible, the source IP, and a timestamp. It is written both to the SQLite database and to an append-only log file.

The audit trail is more than a paper record: it's the grounding source the assistant reads when giving tactical advice, and the evidence base findings and reports cite. See [Audit log](14-audit-log.md).

## Methodology gate

Before an **autonomous** engagement run, Hannibal will not simply act on a prompt. It runs a **methodology gate**: the AI drafts a methodology, you edit it, the AI reviews it, and a human approves the plan. Only the approved methodology drives execution, and if the engagement's configuration changes underneath an approved plan, the approval is automatically invalidated and must be re-done.

This is the deliberate seam that keeps autonomy accountable: a human signs off on *what* will happen before anything runs. The full mechanism, including the pre-run authorization step, is on the [Authorization & safety](15-authorization-and-safety.md) and [Autonomous mode](16-autonomous-mode.md) pages.

## Glossary quick-reference

A one-line index of the terms above and a few you'll meet later:

- **Engagement**: a single authorized testing effort; root of scope, findings, runs, audit log, and reports.
- **Scope**: the targets/rules an engagement is authorized to test; the authority for in- vs. out-of-scope.
- **Engagement type**: `web_app` | `pentest` | `vuln_assessment` | `red_team`; drives methodology and the autonomy tier ceiling.
- **Phase**: recon, exploitation, post-exploitation, lateral-movement, report.
- **Finding**: a structured result (severity, target, evidence citation) distilled from tool output.
- **Run**: one execution of a command/tool, recorded to the audit log with its output.
- **Dork**: a crafted search-engine query used for passive recon (see [OSINT](08-osint.md)).
- **Breach**: credential/exposure data correlated to an engagement's people and domains.
- **Scope gate**: the per-command check that blocks anything outside scope; authoritative and non-overridable.
- **Command lint**: the post-generation linter that validates and annotates proposed commands before they can run.
- **ExecutionProvider**: the abstraction that actually runs commands (local Kali today, resolved via `get_execution_provider()`).
- **Audit log**: the durable record of proposed/executed commands and output; grounds the advisor and findings.
- **Advise mode**: a chat mode that gives tactical next-step advice grounded in live audit-log output.
- **Autonomy levels**: L2 = guided (you approve each next step); L3 = autonomous (the engine runs steps until a stop condition).
- **Methodology gate**: the AI-draft, human-edit, AI-review, human-approve checkpoint before an autonomous run.

## Tips & gotchas

- Scope is field-wise. When a host is pivoted into scope, only the matching bucket (`cidrs` / `ips` / `domains`) is updated; the rest of the scope is preserved.
- The `time_window` is enforced. If an engagement has an authorized testing window, commands outside it are rejected just like out-of-scope targets.
- Engagement type is not just a label. It changes what's allowed (phishing eligibility, autonomy ceiling), so pick it to match your authorization.

---
**Related:** [05. Engagements](05-engagements.md), [15. Authorization & safety](15-authorization-and-safety.md), [08. OSINT](08-osint.md)

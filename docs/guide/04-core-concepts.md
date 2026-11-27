# Core concepts

> [Documentation](README.md) / Core concepts

**What it is.** The vocabulary the rest of this guide assumes: engagement, scope, passive and active recon, engagement type, phase, target, finding, recon run, and audit trail. Read this once and every other page reads faster.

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

The scope gate extracts *every* IP and hostname from a proposed command and rejects the command unless each target falls inside these authorized CIDRs, IPs, domains, and time window. See [Authorization & safety](15-authorization-and-safety.md).

## Passive and active recon

This is the distinction the rest of Hannibal is organized around.

- **Passive recon** never contacts the target. It queries third parties: certificate transparency, search engines, registry and WHOIS records, breach data. Because nothing is sent to the target, the scope gate has nothing to check, and the only cost is external API budget.
- **Active recon** sends packets to the target. That covers the funnel's Resolve, Liveness, Visual, and Fingerprint stages and any per-host scan. Each active step runs under the scope gate, and the funnel is paced by the Stealth Governor.

See [OSINT](08-osint.md) for both halves.

## Engagement types

Every engagement carries one of four **types**, chosen when you create it. For recon work the type is a label: it sets the badge on the card and tunes the wording of the engagement brief prompt.

| Type | Code |
|---|---|
| Web App Test | `web_app` |
| Penetration Test | `pentest` |
| Vulnerability Assessment | `vuln_assessment` |
| Red Team | `red_team` |

## Phases

An engagement has a **current phase**, set when you create or edit it and shown as a badge on its card: **OSINT**, **Scanning**, **Exploiting**, or **Report**. The phase is a marker of where you are; it gives the assistant context for its advice. It does not unlock or restrict anything.

## Targets

A **target** is an individual host, IP, or domain you act against, always drawn from the engagement's scope. When you pivot a host discovered during OSINT into the Commands tab, Hannibal folds it into the appropriate scope bucket (`cidrs`, `ips`, or `domains`, classified by shape) so it becomes a tracked, in-scope target rather than a one-off. See [OSINT](08-osint.md) and [Commands](07-commands.md).

## Findings

A **finding** is a structured result distilled from tool output. It carries a severity, the target it concerns, and a citation back to the evidence. Findings are what the Report builder assembles into the deliverable. See [Report](12-report.md).

A related term you'll see is a **run**: one execution of a command or tool, recorded to the audit log together with its output. Findings are distilled *from* runs; runs are the raw record.

## Audit trail

The **audit trail** is the durable, append-only record of every proposed and executed command plus its output. Each entry captures the command, its resolved target, the operator or agent responsible, the source IP, and a timestamp. It is written both to the SQLite database and to an append-only log file.

The audit trail is more than a paper record: it's the grounding source the assistant reads when giving tactical advice, and the evidence base findings and reports cite. See [Audit log](14-audit-log.md).

## Recon runs and the oath

A **recon run** is one supervised pass of [Surus](09-surus.md), the recon engine. It runs the passive stages and, in active mode, the funnel, pausing where the **autonomy dial** tells it to.

Before any run starts you type the **oath**, `Hannibal ad portas`, for its target. The server refuses a run without it. An active run is also refused if its target is outside the engagement's scope.

## Glossary quick-reference

A one-line index of the terms above and a few you'll meet later:

- **Engagement**: a single authorized testing effort; root of scope, findings, runs, audit log, and reports.
- **Scope**: the targets/rules an engagement is authorized to test; the authority for in- vs. out-of-scope.
- **Passive recon**: collection that never contacts the target; not scope-gated because nothing is sent.
- **Active recon**: the funnel and per-host scans; sends packets, so it is scope-gated and paced.
- **Engagement type**: `web_app` | `pentest` | `vuln_assessment` | `red_team`; a label that tunes the brief and defaults.
- **Phase**: OSINT, Scanning, Exploiting, Report; a marker on the engagement card.
- **Finding**: a structured result (severity, target, evidence citation) distilled from tool output.
- **Run**: one execution of a command/tool, recorded to the audit log with its output.
- **Dork**: a crafted search-engine query used for passive recon (see [OSINT](08-osint.md)).
- **Breach**: credential/exposure data correlated to an engagement's people and domains.
- **Scope gate**: the per-command check that blocks anything outside scope; unconditional for autonomous runs.
- **Command lint**: the post-generation linter that validates and annotates proposed commands before they can run.
- **ExecutionProvider**: the abstraction that actually runs commands (local Kali today, resolved via `get_execution_provider()`).
- **Audit log**: the durable record of proposed/executed commands and output; grounds the advisor and findings.
- **Advise mode**: a chat mode that gives tactical next-step advice grounded in live audit-log output.
- **Recon run**: one supervised pass of Surus, the recon engine, in passive or active mode.
- **Autonomy dial**: how often an active recon run pauses for you: approve each, approve per phase, or auto within scope.
- **The oath**: typing `Hannibal ad portas` to authorize a recon run on its target.
- **Stealth Governor**: the profile that paces every request in the active funnel.

## Tips & gotchas

- Scope is field-wise. When a host is pivoted into scope, only the matching bucket (`cidrs` / `ips` / `domains`) is updated; the rest of the scope is preserved.
- The `time_window` is enforced. If an engagement has an authorized testing window, commands outside it are rejected just like out-of-scope targets.
- Passive does not mean unrecorded. Passive runs are not scope-gated, but they are still written to the audit trail.

---
**Related:** [05. Engagements](05-engagements.md), [15. Authorization & safety](15-authorization-and-safety.md), [08. OSINT](08-osint.md)

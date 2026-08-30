# Overview

> [Documentation](README.md) / Overview

**What it is.** Hannibal is an offensive-security cockpit: a single application that takes you from reconnaissance to report on an authorized engagement, with scope enforcement, AI assistance, and a full audit trail built into every action. This page gives you the mental model in about five minutes.

## The core idea: authorization enforced in code

Most offensive-security tools *disclaim* "authorized use only" in a README and leave enforcement to the operator's conscience. Hannibal **enforces** it. Authorization is a runtime gate, not a footnote.

Every command, whether you typed it or an agent proposed it, is checked against the engagement's authorized scope *before* it runs. The check happens server-side, so the UI can't skip it, and there is no bypass flag, no `--force`, and no environment variable that turns it off.

> [!IMPORTANT]
> The scope gate applies identically to operator-typed and agent-issued commands. If a target isn't inside the engagement's authorized CIDRs, IPs, domains, and time window, the command is rejected before any Kali binary is touched.

Three gates stand between intent and execution. You'll meet all of them in detail on the [Authorization & safety](15-authorization-and-safety.md) page; here is the one-paragraph version:

- **Scope gate**: extracts every IP and hostname from a command and rejects anything outside the engagement's authorized targets and time window.
- **Methodology gate**: before an autonomous run, the AI drafts a methodology, you edit it, the AI reviews it, and a human approves it. Only the approved plan drives execution.
- **Phishing gate**: phishing campaigns are permitted only on `pentest` / `red_team` engagements, and only once the statement of work, signatory, and rules-of-engagement artifacts are on file.

Everything that executes lands in an immutable **audit trail**: the command, its resolved target, the operator or agent, the source IP, and a timestamp.

## The engagement-centric model

Everything in Hannibal hangs off an **engagement**: one authorized testing effort with its own scope, phase, targets, findings, chat history, and audit log. You select an engagement first, then every tab you open works within it. Switch engagements and the whole workspace (chat, commands, OSINT results, reports) follows.

On first launch Hannibal seeds a sample engagement scoped to `scanme.nmap.org` (the host Nmap publishes for authorized scan testing) so you have something safe to click through immediately. See [Core concepts](04-core-concepts.md) for what scope, phase, and engagement type mean, and [Engagements](05-engagements.md) for how to create and manage them.

## The workspace layout

Hannibal is a single-page app with three columns.

> _Screenshot pending: the full workspace: engagements rail on the left, tabbed center, audit log on the right._

- **Left: Engagements.** The list of engagements. Select one to make it active; the panel is resizable and can be collapsed to a thin rail with the collapse toggle.
- **Center: the tabs.** The main work surface. One tab per subsystem (see the tour below).
- **Right: Audit log.** The immutable trail of what has run in the active engagement. Toggle it with the clock icon in the tab bar, or press `Esc` to close it. It, too, is resizable.

The header carries the `ĦΔΠΠΙΒΔŁ` wordmark and the version string (currently **v1.25.9**).

### Tab tour

The center panel's tabs, left to right:

| Tab | What it does |
|---|---|
| ĦΔΠΠΙΒΔŁ (Chat) | The flagship AI chat. Ask in natural language; get scope-aware, grounded commands you can run. See [Hannibal Chat](06-hannibal-chat.md). |
| Commands | Run a specific command through the safety gates with live streaming output. See [Commands](07-commands.md). |
| OSINT | Passive reconnaissance plus the **Attribution** engine (name → owned-domain candidates), across sub-tabs (Recon, Attribution, Screens, Dorks, Breach). See [OSINT](08-osint.md). |
| Active | The staged, stealth-governed active-recon funnel (seed → resolve → liveness → visual → fingerprint → select). Loud per-host scanning lives in the Scan panel you open by expanding a host. See [OSINT](08-osint.md#active-the-recon-funnel). |
| Surus | Loud, sequenced web-app / vulnerability testing against an in-scope target. See [Surus](09-surus.md). |
| Parser | Ingest BloodHound / AzureHound / RoadRecon dumps into ranked targets and attack paths. See [Parser](10-parser.md). |
| Tools | Browse and run the 115-tool Kali registry. See [Tools](11-tools.md). |
| Report | Assemble the deliverable as themed HTML: the client-facing **Findings Report** and the full **Technical Report**, with findings triage. See [Report](12-report.md). |
| Team Server | Connect this operator to a Command Post: enroll with a one-time token, then push findings and audit up to the team. Disconnect/reconnect, a verify-TLS toggle, and team-CA rotation live here. |
| Settings | Themes and LLM/API configuration. See [Settings](13-settings.md). |

The **Audit log** opens from the clock icon rather than being a tab of its own. An **Autopilot** tab exists but is hidden by default (see [Autonomous mode](16-autonomous-mode.md)).

## Under the hood

Hannibal runs as one **FastAPI** process that serves both the API and the built **React** UI, with no separate frontend server and no microservices to orchestrate. That single-process design is deliberate: every operator and agent action funnels through the same enforcement gates before any tool runs, so there is exactly one place where scope is checked and one audit trail where everything is recorded. [Architecture](20-architecture.md) has the full picture.

## Where to go next

- New to the app? Continue to [Installation](02-installation.md), then [Configuration](03-configuration.md).
- Want the vocabulary before you start clicking? Read [Core concepts](04-core-concepts.md).
- Curious how the enforcement actually works? Read [Authorization & safety](15-authorization-and-safety.md).

## Tips & gotchas

- Select an engagement first. Most tabs show a "Select an engagement to …" prompt until one is active; they operate *on* an engagement, not in the abstract.
- The scope gate is not advisory. A rejected command means the target is genuinely outside the authorized scope; fix the scope (or the target), not the gate.
- Reloads remember your place: the active tab, active engagement, and panel widths are all persisted locally.

---
**Related:** [02. Installation](02-installation.md), [04. Core concepts](04-core-concepts.md), [15. Authorization & safety](15-authorization-and-safety.md)

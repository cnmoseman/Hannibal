# Overview

> [Documentation](README.md) / Overview

**What it is.** Hannibal is a reconnaissance tool for authorized offensive-security work. It covers both halves of recon, passive and active, in one application, with scope enforcement, AI assistance, and a full audit trail built into every action. This page gives you the mental model in about five minutes.

## The core idea: authorization enforced in code

Most offensive-security tools *disclaim* "authorized use only" in a README and leave enforcement to the operator's conscience. Hannibal **enforces** it. Authorization is a runtime gate, not a footnote.

Every command that names a network target is checked against the engagement's authorized scope *before* it runs. The check happens server-side, so the UI can't skip it.

> [!IMPORTANT]
> For an autonomous recon run the scope gate is unconditional: there is no flag, no `--force`, and no setting that turns it off. For commands you type yourself, an authenticated operator can switch enforcement off in Settings; doing so raises a persistent warning, and every command is still recorded. See [Authorization & safety](15-authorization-and-safety.md).

Three controls stand between intent and a packet leaving your box:

- **Scope gate**: extracts every IP and hostname from a command and rejects anything outside the engagement's authorized targets and time window.
- **Stealth Governor**: one profile, from paranoid to aggressive, paces every request in the active funnel and backs off when a target pushes back.
- **The oath**: an autonomous recon run starts only after you type `Hannibal ad portas` for its target.

Everything that executes lands in an immutable **audit trail**: the command, its resolved target, the operator or agent, the source IP, and a timestamp.

## Passive first, then active

Recon in Hannibal follows the order an engagement needs it.

1. **Passive OSINT** learns everything it can without touching the target: subdomains, certificates, registry records, breach data, dorks, and which domains an organization owns. No packet goes to the target, so there is nothing for the scope gate to check.
2. **The active funnel** takes those hosts through DNS resolution, liveness, screenshots, and fingerprinting to a selection step where you pick the ones worth attention. It is quiet by design and paced by the Stealth Governor.
3. **Per-host scans** are the loud part, and they only happen when you open a selected host's Scan panel and run one.
4. **The Recon Report** collects what the run found.

You can drive each step by hand, or let **Surus**, the recon engine, run the sequence for you with pauses where you want them. See [OSINT](08-osint.md) and [Surus](09-surus.md).

## The engagement-centric model

Everything in Hannibal hangs off an **engagement**: one authorized testing effort with its own scope, targets, findings, chat history, and audit log. You select an engagement first, then every tab you open works within it. Switch engagements and the whole workspace follows.

On first launch Hannibal seeds **Cannae**, a demo engagement whose targets are fictional (`barca-logistics.example` and a documentation-only address range), so you have something safe to click through immediately. See [Core concepts](04-core-concepts.md) for the vocabulary and [Engagements](05-engagements.md) for how to create and manage them.

## The workspace layout

Hannibal is a single-page app with three columns.

[![The Hannibal workspace on the Cannae demo engagement: the engagement and its scope on the left, and the chat answering a fingerprinting question with a runnable command in the center](assets/hc-workspace-crop.webp)](assets/hc-workspace.webp)

- **Left: Engagements.** The list of engagements. Select one to make it active; the panel is resizable and can be collapsed to a thin rail.
- **Center: the tabs.** The main work surface, one tab per subsystem (see the tour below).
- **Right: Audit log.** The immutable trail of what has run in the active engagement. Toggle it with the clock icon in the tab bar, or press `Esc` to close it.

The header carries the `ĦΔΠΠΙΒΔŁ` wordmark and the version string.

### Tab tour

The center panel's tabs, left to right:

| Tab | What it does |
|---|---|
| ĦΔΠΠΙΒΔŁ (Chat) | The AI chat. Ask in natural language; get scope-aware, grounded commands you can run. See [Hannibal Chat](06-hannibal-chat.md). |
| Commands | Run a specific command through the safety gates with live streaming output. See [Commands](07-commands.md). |
| OSINT | Passive reconnaissance across five sub-tabs: Recon, Attrib (owner attribution), Screens, Dorks, and Breach. See [OSINT](08-osint.md). |
| Active | The staged, stealth-governed active-recon funnel: seed, resolve, liveness, visual, fingerprint, select. Per-host scanning lives in the Scan panel on each host. See [OSINT](08-osint.md#active-the-recon-funnel). |
| Surus | The recon engine: runs passive and active recon as one supervised run. See [Surus](09-surus.md). |
| Parser | Ingest scan and directory dumps (Nmap, Nessus, Nuclei, BloodHound, AzureHound, ROADrecon, and more) into structured results. See [Parser](10-parser.md). |
| Tools | Browse and run the Kali tool registry. See [Tools](11-tools.md). |
| Report | Triage findings and build reports, including the Recon Report. See [Report](12-report.md). |
| Team | Connect this operator to a Command Post: enroll with a one-time token, then push findings and audit up to the team. |

Three icon buttons sit at the right of the tab bar: the **Audit log** toggle, the chat side-panel dock, and **Settings** (see [Settings](13-settings.md)).

## Under the hood

Hannibal runs as one **FastAPI** process that serves both the API and the built **React** UI, with no separate frontend server and no microservices to orchestrate. That single-process design is deliberate: every operator and agent action funnels through the same executor before any tool runs, so there is exactly one place where scope is checked and one audit trail where everything is recorded. [Architecture](20-architecture.md) has the full picture.

## Where to go next

- New to the app? Continue to [Installation](02-installation.md), then [Configuration](03-configuration.md).
- Want the vocabulary before you start clicking? Read [Core concepts](04-core-concepts.md).
- Curious how the enforcement actually works? Read [Authorization & safety](15-authorization-and-safety.md).

## Tips & gotchas

- Select an engagement first. Most tabs show a "Select an engagement to …" prompt until one is active; they operate *on* an engagement, not in the abstract.
- A scope block means what it says. If a command is rejected, the target is outside the authorized scope; fix the scope or the target.
- Reloads remember your place: the active tab, active engagement, and panel widths are all persisted locally.

---
**Related:** [02. Installation](02-installation.md), [04. Core concepts](04-core-concepts.md), [15. Authorization & safety](15-authorization-and-safety.md)

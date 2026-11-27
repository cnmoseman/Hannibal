# Engagements

> [Documentation](README.md) / Engagements

**What it is.** The left panel is where every piece of work lives. An *engagement* holds your authorized scope, its type and phase, an AI-seeded brief, a tool selection, and all the data (chat, findings, screenshots, audit trail) produced against it. Nothing in Hannibal runs without an active engagement; selecting one lights up the center tabs and the right-hand audit log.

## Creating an engagement

1. Click the **+** button in the Engagements panel header.
2. Pick an **engagement type** (see below). It sets the default playbook and the phrasing of the brief prompt.
3. Give it a **name** (required) and, optionally, a one-line **description**.
4. Fill in the **engagement brief / objectives**: this seeds the AI context (see [Engagement brief](#the-engagement-brief)).
5. Add your **authorized targets**: IP addresses, domains, and CIDR ranges (see [Scope](#scope)).
6. Optionally set an **auto-engagement config**, a **starting phase**, and a **tool selection**.
7. Click **Create**. Hannibal then generates a per-engagement memory file with the AI ("Building context…"); this loads into every chat session for the engagement.

> [!IMPORTANT]
> Targets you enter here are the authorization boundary. The scope gate checks every command against exactly these IPs, domains, and CIDRs; a host you never add can never be scanned. See [Authorization & safety](15-authorization-and-safety.md).

## Choosing a type

Four engagement types tune the defaults and the brief prompt. Each carries its own badge hue on the engagement card.

| Type | Badge | For |
|---|---|---|
| **Web App Test** | Web App (green) | Web application security testing, OWASP WSTG-oriented. |
| **Penetration Test** | Pen Test (purple) | Systematic, time-boxed exploitation with full coverage. |
| **Vulnerability Assessment** | Vuln Assess (blue) | Non-exploitative risk scoring, compliance-oriented. |
| **Red Team** | Red Team (red) | Adversary emulation, full kill-chain, stealth ops. |

The type is stored on the engagement's scope and drives the auto-config fields and which brief placeholder text you see. For recon work it is a label; it does not change what the funnel or Surus will do.

> [!NOTE]
> The form also carries a **Phishing Campaign** section, offered for Penetration Test and Red Team. It is left over from Hannibal's wider scope and is not part of recon. It stays locked until authorization details are entered.

## Scope

Scope is three lists plus the type. Add each target with the **Add** button or Enter; remove one by clicking the remove control on its pill.

- **IP Addresses**: single hosts, e.g. `10.10.10.5`.
- **Domains**: hostnames or wildcards, e.g. `*.cannae.example.com`.
- **CIDR Ranges**: networks, e.g. `192.168.1.0/24`.

When an engagement is selected, its card expands to show the scope inline (grouped into CIDRs, IPs, and domains). The scope is what the chat's target picker and command placeholders draw from, and what the scope gate enforces.

> [!NOTE]
> There is no time-window field in the create/edit modal today; scope is CIDRs, IPs, and domains. The engagement type and brief carry any timing constraints as context for the AI.

## Phases

An engagement has a **current phase** that you set at creation and change any time from the edit modal. The phases are:

**OSINT**, **Scanning**, **Exploiting**, **Report**

The phase shows as a badge on the card and gives the AI situational context for what stage of the operation you are in.

## The engagement brief

The brief is the single most important field for AI quality. Whatever you write here is turned into a personalized memory file that is injected into every chat turn for this engagement. The placeholder text adapts to the type: for a Web App test it prompts for app URLs, auth flows, roles, and OWASP focus; for Red Team it prompts for the threat-actor profile, assumed-breach conditions, and OPSEC constraints.

Write it like a rules-of-engagement summary: objectives, methodology (black/gray/white box), in-scope services, and any explicit out-of-scope functions.

## Auto-engagement config

Below the targets, the **auto-engagement config** fields (shared with the Hannibal chat tab) capture reusable operational details (credentials, wordlists, a login URL, an AD domain, ports, and similar) appropriate to the type. These are stored with the engagement so you do not re-type them each time.

## Managing engagements

Each card carries inline actions (hover to reveal), and the same actions plus destructive ones live in the edit modal (open with the gear on a card):

- **Pin**: pin an engagement to the top of the list.
- **Duplicate**: copy scope, type, brief, and tool selection into a new "(copy)" engagement.
- **Archive**: move it out of the active list; a footer toggle shows archived engagements.
- **Edit**: change any field, including phase and scope.
- **Delete**: from the edit modal footer. Removal is **undoable for about six seconds** via the toast's Undo button.
- **Purge Data**: from the edit modal, clears uploaded parser context, agent memory, and chat history while leaving the audit log, screenshots, and config intact.

> [!WARNING]
> Deleting an engagement is a hard cascade once the undo window passes: it removes the database rows, screenshots, chat history, and any saved template association. Purge Data is the safer choice when you only want private uploads and chat gone.

A small **scan dot** appears on a card while an OSINT scan is running for that engagement, so you can tell at a glance which campaigns are busy.

### Templates

Any configuration you build in the modal can be saved with **Save as Template**. Templates are stored in your browser and appear under the templates menu in the panel header, letting you spin up a new engagement pre-filled with a known-good type, brief, targets, and tool set.

## Search & sort

The controls above the list filter and order it:

- **Search** matches name, description, and any scope value (domain/IP/CIDR) or type.
- **Sort** offers **Recent** (default, by last update), **Created**, **Name**, **Type** (grouped Red Team to Pen Test to Web App to Vuln Assess), and **Manual**.
- **Manual** order is set by dragging cards; dragging a card automatically switches the sort to Manual and persists your order.

Pinned engagements float to the top in every mode except Manual.

> _Screenshot pending: the engagement list with one active card expanded to show its scope, plus the type-picker row in the create modal._

## Where the data lives

Each engagement gets its own data directory at `data/engagements/<id>/`, holding its memory file, parser context, chat history, and related artifacts. Screenshots live under `data/screenshots/<engagement_id>/`. This is what Purge Data and Delete operate on. See [Architecture](20-architecture.md) for the full data-layout map.

## Tips & gotchas

- **Findings are triaged in the Report tab, not here.** OSINT, the Active funnel, and recon runs feed the engagement's findings; from the [Report](12-report.md) tab you triage them, add manual findings, and promote which ones enter the Findings and Technical reports.
- The **brief drives the AI**: a thin brief yields generic suggestions. Spend a minute on it.
- Newly created engagements auto-select in the workspace and immediately generate their AI memory; wait for "Context ready" before briefing the chat for best results.
- If context generation fails, Hannibal falls back to defaults and says so; you can still work, just with less tailored suggestions.
- The engagement you had open is **restored on reload** ("Resumed …"), so a browser refresh does not lose your place.
- **Delete is undoable for ~6 seconds only.** After that the cascade is permanent.

---
**Related:** [04. Core concepts](04-core-concepts.md), [06. Hannibal Chat](06-hannibal-chat.md), [15. Authorization & safety](15-authorization-and-safety.md)

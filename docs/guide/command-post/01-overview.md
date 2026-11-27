# Overview

> [Documentation](README.md) / Overview

**What it is.** The Command Post (CP) is the team-server half of Hannibal. Each operator runs the single-operator **Hannibal Client (HC)** on their own machine, executes tools locally, and a thin sync agent pushes **findings only** up to one central Command Post. The CP reconciles those findings across every operator into one deduplicated picture and serves a live dashboard to the team lead. This page gives you the mental model in about five minutes.

## The core idea: aggregate-first, one-way, tool-free

Most of what makes the CP safe is what it *doesn't* do.

- **The server runs no offensive tooling.** The CP never executes a scan, never touches a target. It ingests, dedupes, and displays *data*. A full server compromise leaks the aggregated findings for your engagements. It does not hand an attacker remote code execution across your operators' boxes.
- **Sync is one-way and append-only.** Operators push facts up. The CP folds them into aggregate rows. There is a cursor-paged pull, but in this prototype it is advisory. It never mutates local HC state. Two-way tasking and coordination are later phases.
- **Identity is a client certificate, not a password.** Operators authenticate to the CP with an mTLS client cert minted by the team CA. An unknown cert is rejected at the door.

> [!IMPORTANT]
> The CP holds *no* engagement scope and enforces *no* target authorization: that gate lives entirely on the HC, before any tool runs. The CP's job begins after a finding already exists. Never treat "it's in the Command Post" as evidence a target was in scope; that decision was made and audited on the operator's machine.

## The two-doors model

Everything about the CP's security follows from one split: **two roles, two doors.**

- **The lead** is whoever logs into the dashboard. The lead reaches the CP app directly over HTTP Basic auth against a named lead account. *All management* (invite an operator, assign a target, revoke access) lives behind the lead door and **only** the lead door.
- **The operator** is a Hannibal Client. It reaches the CP through nginx over **mTLS**; its identity is the client cert's subject (`CN=operator:<id>`). *All operator actions* (push findings, pull my assignments, update my own status) live behind the operator door, cert-authenticated and RBAC-scoped to that operator.

An operator can never add a user or assign work; a lead never needs a client cert to manage the team. This split is the backbone the rest of the guide keeps returning to. See [Security model](14-security-model.md) for how the doors are actually wired.

> The lead door can optionally sit behind a browser mTLS front (`nginx-lead`) for tunnel-free dashboard access. That client cert gates the transport, not the role: management is still lead-password auth, and the cert comes from a dedicated lead CA that operator certs cannot pass. See [Security model](14-security-model.md).

## The engagement-centric model

Everything in the CP hangs off an **engagement**: one authorized testing effort with its own findings, operators, assignments, and audit trail. The dashboard's engagement picker switches the whole board. An operator may push only to engagements it is **enrolled** in; that engagement-scoped RBAC is checked server-side on every push. See [Core concepts](04-core-concepts.md) for the vocabulary.

## The workspace layout

The dashboard is a single server-rendered page with a header, an engagement picker, and five tabs.

| Tab | What it shows |
|---|---|
| **Overview** | The command board: total findings, priority counts, KEV, exploitability, severity mix, coverage, tempo, timeline, and audit integrity. See [Overview tab](06-overview-tab.md). |
| **Operators** | Invite / grant / revoke operators, assign work, and the deconfliction map. See [Operators tab](07-operators-tab.md). |
| **Coverage** | Who's on what, per-operator progress bars, and the unassigned priority gaps. See [Coverage tab](08-coverage-tab.md). |
| **Assets** | The per-asset triage grid and the tactical-bento detail view. See [Assets tab](09-assets-tab.md). |
| **Audit** | The consolidated per-operator audit log, each operator carrying a verified or tampered badge. See [Audit chain](15-audit-chain.md). |

A **Settings** gear sits in the sub-bar (modes, themes, notifications, locale; see [Settings](11-settings.md)). The board polls every 8 seconds and re-renders only when the data actually changed.

## Under the hood

The CP is one **FastAPI** process serving both the API and the server-rendered dashboard, fronted by **nginx** for mTLS termination, with **Postgres** as the durable store and a tiny **signer** sidecar as the only holder of a CA signing credential. The reconciliation logic lives in a pure, stdlib-only `core/` package with no framework or database imports, so every merge, dedup, and audit rule is unit-testable in isolation. [Architecture](19-architecture.md) has the full picture.

## Where to go next

- Standing up a server? Continue to [Installation](02-installation.md), then [Configuration](03-configuration.md).
- Want the vocabulary first? Read [Core concepts](04-core-concepts.md).
- Curious how the doors actually enforce? Read [Security model](14-security-model.md).

## Tips & gotchas

- **The CP is not where authorization happens.** Scope is enforced on the HC. The CP aggregates what operators already found.
- **Two doors, always.** If you are reaching for a client cert to manage operators, you are at the wrong door: management is lead-auth on the app port, never mTLS.
- **The dashboard is read-mostly.** It shows aggregated state and lets a lead manage operators/assignments; operators never see it. Their view is their own HC.

---
**Related:** [04. Core concepts](04-core-concepts.md), [14. Security model](14-security-model.md), [05. Dashboard tour](05-dashboard.md)

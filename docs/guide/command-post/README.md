# Command Post User Guide

Everything the Command Post does, one page per subsystem. New here? Read **[Overview](01-overview.md)** first, then work through *Getting started*.

> The Command Post is the team-server half of Hannibal. Each operator runs the single-operator **Hannibal Client (HC)** locally and pushes **data only** up to a central **Command Post (CP)**, which aggregates, dedupes, and shows a live cross-operator dashboard. The CP **runs no offensive tools**, so a server compromise leaks aggregated *data*, never fleet RCE. Authorization for the targets your team works is enforced on the HC side (see the HC guide's *Authorization & safety* chapter), never on the CP.

## Getting started

| Page | What it covers |
|---|---|
| [01. Overview](01-overview.md) | What the Command Post is, the client/server model, the two-doors security backbone. |
| [02. Installation](02-installation.md) | From a fresh box to a running stack with `docker compose`. |
| [03. Configuration](03-configuration.md) | Every environment variable, `.env` secret, and the production fail-closed guard. |
| [04. Core concepts](04-core-concepts.md) | Finding, fingerprint, aggregate merge, engagement RBAC, operator vs lead, assignment, audit chain. |

## The dashboard (the tabs)

| Page | What it covers |
|---|---|
| [05. Dashboard tour](05-dashboard.md) | The layout, login, polling, and the five-tab tour. |
| [06. Overview tab](06-overview-tab.md) | The command board, severity, exploitability, coverage, timeline, audit integrity. |
| [07. Operators tab](07-operators-tab.md) | Invite, grant, revoke operators; assign work; the roster. |
| [08. Coverage tab](08-coverage-tab.md) | Who's on what, per-operator progress, and the priority gaps. |
| [09. Assets tab](09-assets-tab.md) | The per-asset triage grid, priority scoring, and the tactical-bento detail view. |
| [10. Deconfliction](10-deconfliction.md) | The who's-on-what collision map and CSV export. |
| [11. Settings](11-settings.md) | Appearance modes, 36 accent themes, time & locale, desktop notifications. |

## Operators & sync

| Page | What it covers |
|---|---|
| [12. Enrolling operators](12-enrolling-operators.md) | The token + CSR enrollment flow; `mint-operator.sh` / `revoke-operator.sh`. |
| [13. The sync protocol](13-sync-protocol.md) | How the operator agent pushes findings and the audit-log feed, idempotency, and cursor pull. |

## Security & operations

| Page | What it covers |
|---|---|
| [14. Security model](14-security-model.md) | The two doors, mTLS, the proxy-auth secret, fail-closed boot, and the RBAC invariants. |
| [15. Audit chain](15-audit-chain.md) | The hash-chained, tamper-evident activity log, plus the per-operator audit log operators sync up (the Audit tab). |
| [16. Deployment](16-deployment.md) | The compose services, the Makefile, and the AWS runbook. |
| [17. Data model & schema](17-data-model.md) | The Postgres tables and every migration, 001 to 011. |

## Reference

| Page | What it covers |
|---|---|
| [18. API reference](18-api-reference.md) | Every endpoint, its auth, and its shape. |
| [19. Architecture](19-architecture.md) | How the pieces fit; the pure-core keystone; the request lifecycle. |
| [20. Troubleshooting](20-troubleshooting.md) | When things break. |

---

_Two companion runbooks live alongside this guide: [`deploy-aws.md`](../deploy-aws.md) (the tested AWS deployment) and [`roadmap-operator-management.md`](../roadmap-operator-management.md) (the operator-management design history)._

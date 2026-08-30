# Architecture

> [Documentation](README.md) / Architecture

**What it is.** A single page for contributors and power users: how Hannibal fits together. The one-process design, how a request flows through the gates, where data lives, the API surface, and the execution seam that will let it run tools somewhere other than the local host.

## One-process design

Hannibal runs as **one FastAPI process** (`src/main.py`) that serves both the JSON API and the built React UI. There is no separate frontend server and no microservices to orchestrate: after `make build-frontend`, the same process mounts `frontend/dist` and serves the single-page app, falling back to the API-only root if the frontend isn't built.

That design is deliberate, and it is the reason the safety model holds. Because every operator and agent action funnels through the same process and the same executor, there is exactly one place where scope is checked and one audit trail where everything is recorded. A distributed design would multiply those choke points; a single process keeps them singular.

At startup (`lifespan` in `src/main.py`) the process initializes the database, configures the audit log, hot-loads the tool registry and skills index, verifies it is running on Linux, seeds a sample engagement if the database is empty, and warms the egress-IP cache.

## Request flow through the gates

Every path to a Kali binary passes the enforcement gates first. This is the same diagram as the project README, rendered here for reference; it renders natively on GitHub.

```mermaid
flowchart LR
    subgraph actors["Who acts"]
        direction TB
        OP["Operator<br/>Command pane"]
        AG["Agents<br/>LangGraph orchestrator:<br/>Recon, Exploit, Scripting, Reporting"]
    end

    subgraph gates["Enforcement gates"]
        direction TB
        MG{"Methodology gate<br/>human-approved plan"}
        PG{"Phishing gate<br/>RoE + engagement type"}
        SG{"Scope gate<br/>authorized targets only"}
    end

    OP --> SG
    AG -->|autonomous run| MG --> SG
    OP -->|phishing campaign| PG --> SG

    SG -->|pass| EX["Executor<br/>sudo prompt, command lint"]
    SG -->|blocked| X["Rejected"]
    EX --> T["115 Kali tools, OSINT, parsers"]
    EX --> AUD[("Audit trail")]
    SG --> AUD
```

Both operator commands and agent steps converge on the scope gate; a pass reaches the executor, a block is recorded and rejected. The executor writes every result (and every block) to the audit trail. See [Authorization & safety](15-authorization-and-safety.md) for what each gate checks.

## Data model and where data lives

All runtime paths are **relative to the working directory**, which is why Hannibal must be run from the project root.

| Location | What it holds |
|---|---|
| `hannibal.db` | SQLite database: engagements, `audit_log`, `pending_commands`, `findings`, `autopilot_runs`, `engagement_methodology`, and more. |
| `audit.log` | Append-only JSON-lines mirror of the audit trail. |
| `data/engagements/<id>/` | Per-engagement working files: `memory.md`, `parser_context.md`, and other engagement-scoped state. |
| `data/screenshots/` | Screenshots captured by the OSINT tools. |
| `data/attack_enterprise.json` | MITRE ATT&CK data used for technique mapping. |
| `config.yaml` / `.env` | Non-secret settings and secrets respectively (both gitignored). |
| `frontend/dist/` | The built React app the FastAPI process serves. |

The database schema is engagement-centric: nearly every row is keyed by an `engagement_id`, so switching the active engagement scopes the entire workspace. See [Core concepts](04-core-concepts.md) for the domain vocabulary and [Configuration](03-configuration.md) for the config knobs behind these paths.

## The API routers

The application mounts 21 routers (`src/main.py`), one per subsystem:

| Router | Responsibility |
|---|---|
| `engagement` | Engagement CRUD, scope, phases. |
| `audit` | The audit trail (read). |
| `commands` | Run a command through the executor and gates. |
| `tools` | The Kali tool registry. |
| `osint` | Passive/active reconnaissance; also serves the themed report HTML. |
| `platform` | Host/platform info. |
| `memory` | Per-engagement memory. |
| `skills` | The bundled technique skills index. |
| `settings` | Appearance and LLM/API configuration. |
| `templates` | Reusable engagement and report templates. |
| `auto` | The L2 guided-loop / advise plumbing. |
| `parser` | BloodHound / AzureHound / RoadRecon ingestion. |
| `autopilot_report` | The dedicated Autonomous Pentest Report. |
| `phishing` | The phishing authorization gate and campaigns. |
| `intel` | Engagement-intelligence retrieval (RAG). |
| `active_funnel` | The staged stealth active-recon funnel. |
| `attribution` | Name → owned-domain attribution (the ATTRIB tab). |
| `surus` | The loud, sequenced web-app/vuln pentest surface. |
| `findings` | The unified findings store and triage. |
| `doctor` | Environment diagnostics and self-checks (the Doctor panel). |
| `team_server` | Operator-side Command Post integration: enrollment, push, and connection management. |

Two WebSocket endpoints sit alongside the routers: `/ws/chat` (the Hannibal chat) and `/ws/autopilot` (driving and streaming an L3 autonomous run).

## The execution provider seam

The executor is reached through a provider factory, not imported directly (`src/execution/`). Callers obtain the active backend via `get_execution_provider()`, which today always returns the `LocalKaliProvider`; commands run on the local Kali host.

The seam exists so the backend can later switch on engagement or app config (for example, an isolated MCP-docker container) without changing any caller. Crucially, the provider is where scope gating and audit recording live, so any future backend inherits the same enforcement: the autopilot loop, the command pane, and OSINT all go through the provider and get scope-gated and audited the same way.

> [!NOTE]
> Hannibal requires Linux. `get_platform()` raises at startup if the host is not Linux, because the tools run natively via the system shell (bash on Kali). There is no cross-platform execution path.

## Frontend structure

The UI is React + Vite (`frontend/src`), built into `frontend/dist`. `App.tsx` owns the three-column shell (the engagements rail, the tabbed center panel, and the audit log) plus tab routing, keyboard shortcuts, panel sizing, and theme application. Each tab is a component under `frontend/src/components/` (for example `ChatConsole.tsx`, `CommandPane.tsx`, `OSINTPanel.tsx`, `HannibalPanel.tsx`). State that must survive reloads (active tab, active engagement, panel widths, theme) is persisted in localStorage under `redteam.*` keys.

> [!IMPORTANT]
> The server serves `frontend/dist`, not the source. After any frontend change you must rebuild (`npm run build`) for it to take effect; a running server does not pick up source edits. See [Troubleshooting](21-troubleshooting.md).

## Tests

The test suite runs with:

```bash
uv run pytest -q
```

The safety-critical logic is deliberately built to be testable: the scope gate, the methodology state machine, and the autopilot loop controller are pure and dependency-injected, so they are unit-tested with stubbed LLMs, executors, and clocks. The autopilot loop in particular proves, every iteration, that an out-of-scope step is blocked and that stop conditions fire, without touching a live target.

## Project layout

```
.
├── scripts/setup.sh               # one-shot installer: runtime + tools + build + config
├── config.yaml.example / .env.example
├── src/
│   ├── main.py, config.py, database.py
│   ├── safeguards/   # scope_gate, audit_trail, executor, secrets, sudo_session, command_lint
│   ├── autopilot/    # L3 loop controller, classifier, findings, gate, runner
│   ├── execution/    # provider seam (LocalKaliProvider)
│   ├── tools/        # schema + hot-loading registry
│   ├── osint/        # passive/active recon, breach, screenshots, api_services
│   ├── parsers/      # bloodhound / azurehound / roadrecon (+ posture)
│   ├── agents/       # LangGraph state, prompts, graph
│   └── api/          # routes/ + websocket
├── tools/            # 115 tool definitions (hot-loaded)
├── skills/           # 200+ bundled technique skills
├── data/             # attack data, wordlists, per-engagement state (runtime gitignored)
├── frontend/         # React + Vite UI (built into frontend/dist)
└── tests/
```

## Tips & gotchas

- Run from the project root. Every data path (`./data`, `./config.yaml`, `./.env`, `./hannibal.db`) is relative to the working directory.
- The server serves the *built* frontend. Rebuild after UI changes.
- Adding a tool is a data change, not a code change: drop a YAML into `tools/` and it hot-loads. See [Adding a tool](19-adding-a-tool.md).
- To add a new backend (e.g. containerized execution), implement the `ExecutionProvider` interface and switch the factory; scope gating and auditing come for free because they live in the provider.
- The app is Linux-only by design; it will refuse to start elsewhere.

---
**Related:** [15. Authorization & safety](15-authorization-and-safety.md), [19. Adding a tool](19-adding-a-tool.md), [21. Troubleshooting](21-troubleshooting.md)

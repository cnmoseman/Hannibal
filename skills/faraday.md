---
name: faraday
description: Use this skill whenever a task involves a collaborative pentest platform, centralizing/aggregating tool output into a shared workspace, multi-user engagement management, importing scan results (nmap/nessus/burp/etc.) into a vulnerability manager, tracking and deduplicating findings, generating pentest reports, a pentest IDE, or any use of faraday (faraday-server, faraday-cli, or the GTK faraday-client). Trigger on phrases like "import results into faraday", "set up a shared workspace", "push the nmap scan to the platform", "track vulnerabilities", "centralize findings", "collaborative pentest workspace", "generate a report from findings", or any mention of faraday directly — even if the user doesn't name faraday explicitly but the task is aggregating/managing engagement findings in a shared platform.
---

# Faraday

## What It Is

Faraday is a collaborative, multi-user penetration-testing platform (a "pentest IDE"). A central **server** hosts shared workspaces and a web UI; clients push tool output into it, where ~70+ plugins normalize results into hosts, services, and deduplicated vulnerabilities for tracking, collaboration, and reporting. You interact with it via `faraday-cli` (command-line, automation-friendly), the web UI (`http://localhost:5985`), or the legacy GTK `faraday-client`.

**Check installed:** `faraday-cli --version` (CLI) · `faraday-server --version` (server) · the web UI confirms the server is up at `http://localhost:5985`.
**No root required** to run the CLI or connect. The server may need elevated rights only for its initial install/service setup; day-to-day use is unprivileged.

---

## How It Works

1. **Server runs** — `faraday-server` starts the API + web UI (default `http://localhost:5985`) backed by PostgreSQL.
2. **Authenticate** — `faraday-cli auth` stores a session/token pointing the CLI at the server.
3. **Workspace** — findings live inside a named workspace (per engagement/client); create/select one.
4. **Ingest** — push data two ways: import an existing tool report file, or run a tool through Faraday so its output is captured live.
5. **Normalize + dedupe** — the matching plugin parses the output into hosts/services/vulns; duplicates across tools are merged.
6. **Review + report** — browse/query findings (web UI or CLI), then generate executive/technical reports (Faraday Pro/GET integrations).

**Default behavior**: the CLI talks to the server you authenticated against and operates on the currently selected workspace. Nothing is shared until a server is running and a workspace is selected.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell. Server: `faraday-server` (start once, long-running). Client/automation: `faraday-cli <command> [options]`. GUI: `faraday-client &` (interactive only — avoid in headless runs).
- **Privileges:** none for CLI/connect. The server is a persistent background service — start it before any CLI ingest.
- **Order of operations:** server up → `faraday-cli auth` → select/create workspace → ingest. Skipping auth or workspace selection makes ingest commands fail.
- **Long-running server:** `faraday-server` does not exit — launch it in the background and poll the web UI / `faraday-cli status` for readiness, don't block on it.
- **Timeouts:** auth/status/import of a single report ~1–10s; `tool run` inherits the wrapped tool's runtime (an nmap scan can take minutes) — bound it like you would the underlying tool.
- **Exit codes:** `0` on success; non-zero on auth failure, no server reachable, or bad workspace. Check stderr.
- **Nothing found vs failure:** importing a report that contained no findings succeeds with `0` and simply adds nothing — not a failure. "connection refused"/"unauthorized" IS a failure (server down or not authenticated).
- **Output for parsing:** `faraday-cli` supports JSON output on its listing commands (e.g. `--json` / `-j` on supported subcommands) — prefer it for machine parsing; confirm the exact flag with `faraday-cli <cmd> --help`.
- **Cleanup:** ingested data persists server-side in the workspace (that is the point). To discard, delete the workspace. The CLI stores a local session/config (`~/.faraday/`).
- **Chain output FROM:** nmap, nessus, openvas, burp, nikto, nuclei, masscan, and ~70 other tools (import their reports). **Chain output TO:** report generation / the web UI for human review.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Start the platform | `faraday-server &` then open `http://localhost:5985` |
| Launch the GUI client (legacy) | `faraday-client &` |
| Authenticate the CLI to a server | `faraday-cli auth -f http://localhost:5985 -u <user> -p <pass>` |
| Check connection / current state | `faraday-cli status` |
| List workspaces | `faraday-cli workspace list` |
| Create a workspace | `faraday-cli workspace create <name>` |
| Select active workspace | `faraday-cli workspace select <name>` |
| Import an existing scan report | `faraday-cli tool report <file> -w <workspace>` |
| Run a tool and capture its output | `faraday-cli tool run "<command>" -w <workspace>` |
| List discovered hosts | `faraday-cli host list -w <workspace>` |
| List vulnerabilities | `faraday-cli vuln list -w <workspace>` |
| Machine-readable output | add `--json` (where supported) |

---

## Components

| Component | Binary | Role |
|-----------|--------|------|
| Server | `faraday-server` | API + web UI + PostgreSQL-backed datastore. Must run first. |
| CLI client | `faraday-cli` | Scriptable client: auth, workspaces, ingest, query. **Preferred for automation.** |
| GTK client | `faraday-client` | Legacy desktop GUI with an integrated terminal that auto-captures tool runs. Interactive. |
| Web UI | (browser) | `http://localhost:5985` — dashboards, hosts, vulns, status, reporting. |

---

## `faraday-cli` Subcommands

| Subcommand | Purpose |
|------------|---------|
| `auth` | Authenticate/store a session against a server URL |
| `status` | Show server connection and current context |
| `workspace` | `list` / `create` / `select` / `delete` workspaces |
| `tool report <file>` | Import an existing tool output file (auto-detect plugin) |
| `tool run "<cmd>"` | Execute a command and ingest its output live |
| `host` | `list` (and inspect) discovered hosts/assets |
| `service` | List services on hosts |
| `vuln` | `list` (and create/inspect) vulnerabilities |
| `agent` | Manage Faraday agents (distributed/remote tool execution) |

> Subcommand set and exact flags vary by Faraday version — always confirm with `faraday-cli --help` and `faraday-cli <subcommand> --help`.

---

## Common `faraday-cli` Flags

| Flag | Description |
|------|-------------|
| `-w <workspace>` | Target workspace for the operation |
| `-f <url>` | Faraday server URL (with `auth`) |
| `-u <user>` / `-p <pass>` | Credentials (with `auth`) |
| `--json` / `-j` | JSON output on listing commands (where supported) |
| `--plugin <name>` | Force a specific import plugin instead of auto-detect |
| `-h` / `--help` | Help for the command/subcommand |

---

## Ingesting Tool Output

Two ingestion paths — both attribute findings to a workspace and run the matching plugin:

| Method | When | Example |
|--------|------|---------|
| Import a report file | You already ran the tool and have its output (XML/JSON/etc.) | `faraday-cli tool report scan.xml -w client1` |
| Run through Faraday | You want the run captured automatically | `faraday-cli tool run "nmap -sV target" -w client1` |

Supported tools include nmap, Nessus, OpenVAS, Burp, Nikto, Nuclei, Masscan, Acunetix, Qualys, and ~70 more via plugins. Use the tool's machine-readable output (e.g. nmap `-oX`) for the cleanest import.

---

## Common Commands

```bash
# 1) Start the server (long-running) and open the web UI
faraday-server &
#    then browse http://localhost:5985  (first run: create an admin user)

# 2) Authenticate the CLI to the server
faraday-cli auth -f http://localhost:5985 -u faraday -p '<password>'

# 3) Verify the connection
faraday-cli status

# 4) Create and select an engagement workspace
faraday-cli workspace create client1
faraday-cli workspace select client1

# 5a) Import an existing nmap XML report
nmap -sV -oX scan.xml target.local
faraday-cli tool report scan.xml -w client1

# 5b) Or run the tool THROUGH Faraday so output is captured live
faraday-cli tool run "nmap -sV target.local" -w client1

# 6) Review what landed in the workspace
faraday-cli host list -w client1
faraday-cli vuln list -w client1 --json

# Import other tools' reports
faraday-cli tool report nikto_out.xml -w client1
faraday-cli tool report nuclei_out.json -w client1

# Launch the legacy GTK client (interactive only)
faraday-client &
```

---

## Caveats

- **Only ingest data from engagements you are authorized to run.** Faraday centralizes sensitive findings (hosts, creds, vulns) — protect the server and workspaces accordingly and keep data within engagement scope.
- **Server must be running first.** CLI ingest/query fails with connection errors if `faraday-server` is down; start it and confirm via the web UI / `faraday-cli status`.
- **Authenticate and select a workspace before ingesting**, or commands error / land in the wrong place.
- **First-time setup** requires creating an admin user (web UI) and a PostgreSQL backend; community edition is free, Pro/Corp add advanced reporting and integrations.
- **`faraday-client` (GTK) is interactive** — do not launch it in headless automation; use `faraday-cli` instead.
- **Version drift:** subcommands/flags differ across Faraday releases — confirm with `faraday-cli --help` rather than assuming. Related platforms: `dradis` (alternative reporting/collaboration platform).

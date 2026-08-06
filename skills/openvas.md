---
name: openvas
description: Use this skill whenever a task involves running a full network vulnerability scan, authenticated vulnerability assessment, scanning hosts against a large vulnerability feed (NVTs/CVEs), enterprise-style vuln management, generating a vulnerability report with severities, or any use of OpenVAS / GVM / Greenbone / gvm-cli / gvmd / gsad. Trigger on phrases like "run a full vulnerability scan", "OpenVAS scan this host", "do an authenticated vuln assessment", "scan the network for CVEs with Greenbone", "set up a vulnerability scan task", "generate a vuln report", or any mention of openvas, gvm, greenbone, or gvm-cli directly — even if the user doesn't name the tool explicitly but the task is a heavyweight, feed-driven network vulnerability assessment.
---

# OpenVAS / GVM (Greenbone)

## What It Is

OpenVAS is the scanning engine inside the Greenbone Vulnerability Management (GVM) framework. It runs tens of thousands of Network Vulnerability Tests (NVTs) against hosts to find known CVEs, missing patches, weak configs, and (with credentials) authenticated findings, producing severity-scored reports. It is a heavy, stateful, server-based scanner — not a one-shot CLI like nmap.

**Check installed:** `gvm-check-setup` (validates the whole GVM stack) or `gvmd --version`
**Requires root** to start/manage the services (`gvm-start`, `gvm-setup`). The stack has several daemons: `gvmd` (manager), `openvas`/`ospd-openvas` (scanner), and `gsad` (web UI). Scans are driven via the GMP protocol — the web UI (Greenbone Security Assistant) or `gvm-cli`.

---

## How It Works

1. **Bring up the stack** — `gvm-start` launches `gvmd`, the scanner, and `gsad`. First-time setup (`gvm-setup`) creates the admin user and syncs the vulnerability feed.
2. **Feed sync** — NVT/SCAP/CERT feeds are downloaded (large, slow first time) so the scanner knows current vulnerabilities.
3. **Define a target** — a host/IP/CIDR set (optionally with credentials for authenticated scanning) is created via GMP.
4. **Create a task** — a target + a scan config (e.g. "Full and fast") + a scanner = a task.
5. **Run & poll** — start the task; it runs for a long time; poll status until done.
6. **Report** — fetch results/reports filtered by severity; export XML/PDF/CSV.

**Default behavior:** nothing scans automatically. You start services, then drive everything via the web UI at `https://localhost:9392` or via `gvm-cli` GMP commands. Most operators use the web UI for setup and `gvm-cli` for automation.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell. Lifecycle: `sudo gvm-start`. Automation: `gvm-cli` sending GMP XML, e.g. `gvm-cli socket --xml '<get_version/>'`. Authenticate with `--gmp-username` / `--gmp-password` as needed.
- **Privileges:** root to start/stop services and run `gvm-setup`. `gvm-cli` needs access to the GMP socket (default `/run/gvmd/gvmd.sock` / `/var/run/gvmd/gvmd.sock`) or a TLS/SSH connection.
- **Timeouts:** feed sync can take **tens of minutes to hours** on first run. A real host/network scan runs **minutes to many hours** depending on scope and the "Full and fast" vs deeper configs. Never block the agent on a scan — start the task, then **poll** task status on an interval.
- **Exit codes:** `gvm-cli` returns `0` on a well-formed GMP exchange; the GMP **response body** carries the real status (`status="200"` ok; `4xx`/`5xx` = GMP error). Always parse the returned XML, not just the exit code.
- **Nothing found vs failure:** a completed task whose report has zero results = a clean scan (not a failure). A connection error to the socket, an un-synced feed, or a GMP `status` ≥ 400 = failure — run `gvm-check-setup`.
- **Cleanup:** scans persist as tasks/targets/reports in `gvmd`'s database. Delete test tasks/targets when finished (`<delete_task .../>`, `<delete_target .../>`) to avoid clutter. Stop services with `gvm-stop` if no longer needed.
- **Chain output to:** export findings (XML/CSV) and feed prioritized CVEs into nuclei (confirm specific templates), metasploit (exploitation), or manual triage. Often run after nmap establishes the live host/port inventory.

---

## Decision Tree — Pick Your Command

| Goal | Command / GMP |
|------|---------------|
| Verify the install is healthy | `gvm-check-setup` |
| First-time setup (admin user + feed) | `sudo gvm-setup` |
| Start / stop the stack | `sudo gvm-start` / `sudo gvm-stop` |
| Use the GUI | open `https://localhost:9392` |
| Confirm CLI connectivity | `gvm-cli socket --xml '<get_version/>'` |
| List scan targets | `gvm-cli socket --xml '<get_targets/>'` |
| List scan tasks/status | `gvm-cli socket --xml '<get_tasks/>'` |
| Create a target | `<create_target>…</create_target>` (see below) |
| Create a task | `<create_task>…</create_task>` |
| Start a task | `<start_task task_id="UUID"/>` |
| Get reports | `<get_reports/>` (filter by severity) |
| Update the vulnerability feed | `sudo greenbone-feed-sync` (or `greenbone-nvt-sync`) |

---

## Service & Setup Commands

| Command | Purpose |
|---------|---------|
| `gvm-setup` | Initial setup: create admin, sync feeds, configure services (root) |
| `gvm-start` | Start `gvmd`, scanner, and `gsad` (web UI) |
| `gvm-stop` | Stop all GVM services |
| `gvm-check-setup` | Diagnose the installation and report missing pieces |
| `greenbone-feed-sync` | Update NVT/SCAP/CERT feeds (newer unified syncer) |
| `gsad` | Greenbone Security Assistant — web UI daemon (port 9392) |
| `gvmd` | The manager daemon (holds tasks/targets/reports) |

---

## `gvm-cli` Connection Modes

`gvm-cli` sends GMP XML over one of three transports:

| Mode | Use | Example |
|------|-----|---------|
| `socket` | Local Unix socket (default `/run/gvmd/gvmd.sock`) | `gvm-cli socket --xml '<get_version/>'` |
| `tls` | Remote over TLS | `gvm-cli tls --hostname <ip> --xml '<get_version/>'` |
| `ssh` | Over SSH to the GVM host | `gvm-cli ssh --hostname <ip> --xml '<get_version/>'` |

Add credentials with `--gmp-username <user> --gmp-password <pass>` when the GMP command requires authentication. Pass commands inline with `--xml` or from a file with `--xml-file`/`--pretty` (confirm exact flags with `gvm-cli --help`).

---

## Common GMP Commands

GMP is XML sent to `gvmd`. Useful read commands:

| GMP element | Purpose |
|-------------|---------|
| `<get_version/>` | Confirm connectivity and GMP version |
| `<get_targets/>` | List configured targets |
| `<get_tasks/>` | List tasks and their run status/progress |
| `<get_configs/>` | List scan configs (to get a config UUID) |
| `<get_scanners/>` | List scanners (to get a scanner UUID) |
| `<get_reports/>` | Fetch results/reports |
| `<get_results/>` | Fetch individual findings |

Write/control commands:

| GMP element | Purpose |
|-------------|---------|
| `<create_target><name>…</name><hosts>…</hosts></create_target>` | Define hosts to scan |
| `<create_task>…<config id="UUID"/><target id="UUID"/><scanner id="UUID"/></create_task>` | Build a task |
| `<start_task task_id="UUID"/>` | Launch a task |
| `<stop_task task_id="UUID"/>` | Stop a running task |
| `<delete_task task_id="UUID"/>` / `<delete_target target_id="UUID"/>` | Clean up |

**Well-known default UUIDs** (stable across most installs — verify with `get_configs`/`get_scanners`):
- "Full and fast" scan config: `daba56c8-73ec-11df-a475-002264764cea`
- Default OpenVAS scanner: `08b69003-5fc2-4037-a479-93b440211c73`

---

## Common Commands

```bash
# Validate the installation
gvm-check-setup

# First-time setup (creates admin user, syncs feed) — root, slow
sudo gvm-setup

# Start the stack, then manage via the web UI
sudo gvm-start          # then browse https://localhost:9392

# Update the vulnerability feed (slow first time)
sudo greenbone-feed-sync

# Confirm CLI connectivity
gvm-cli socket --xml '<get_version/>'

# List targets and tasks
gvm-cli socket --xml '<get_targets/>'
gvm-cli socket --xml '<get_tasks/>'

# Authenticated CLI call
gvm-cli --gmp-username admin --gmp-password 'admin' socket --xml '<get_tasks/>'

# Create a target for a host
gvm-cli socket --xml '<create_target><name>web01</name><hosts>10.0.0.10</hosts></create_target>'

# Create a "Full and fast" task against that target (substitute the returned target UUID)
gvm-cli socket --xml '<create_task><name>scan-web01</name><config id="daba56c8-73ec-11df-a475-002264764cea"/><target id="TARGET-UUID"/><scanner id="08b69003-5fc2-4037-a479-93b440211c73"/></create_task>'

# Launch it, then poll status
gvm-cli socket --xml '<start_task task_id="TASK-UUID"/>'
gvm-cli socket --xml '<get_tasks task_id="TASK-UUID"/>'

# Pull reports once complete
gvm-cli socket --xml '<get_reports/>'

# Clean up afterwards
gvm-cli socket --xml '<delete_task task_id="TASK-UUID"/>'
```

---

## Caveats

- **Authorization required.** A Full-and-fast scan is intrusive and noisy — it sends thousands of probes and can disrupt fragile services. Only scan hosts you own or are explicitly authorized to test.
- **Heavy and slow.** First-run feed sync and real scans take a long time. Always run scans as background tasks and poll; never expect a synchronous result.
- **Stateful.** Targets, tasks, and reports persist in `gvmd`'s database — clean up test artifacts and don't leak credentials stored in authenticated-scan configs.
- **Setup is fragile.** Versions drift (GVM 20.x/21.x/22.x, GMP versions, socket paths). If `gvm-cli` fails, run `gvm-check-setup` first; confirm the socket path and feed status before assuming a target problem.
- **Parse the GMP `status`**, not just the process exit code — a `0` exit can still carry a GMP error in the XML body.
- **UUIDs vary.** The default config/scanner UUIDs above are common but verify with `<get_configs/>`/`<get_scanners/>` on the actual install. Confirm any unfamiliar flag with `gvm-cli --help`.

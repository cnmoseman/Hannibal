---
name: dradis
description: Use this skill whenever a task involves pentest reporting, consolidating findings, collaboration on an engagement, importing tool output (nmap, Nessus, Burp, Qualys, OpenVAS, Metasploit) into a shared workspace, generating a client report (Word/HTML/PDF), tracking issues with CVSS scoring, managing a methodology checklist, or any use of Dradis (Dradis Community Edition / Dradis Framework). Trigger on phrases like "start the reporting server", "import the nmap results into Dradis", "generate the pentest report", "consolidate findings", "set up the engagement workspace", "track issues", or any mention of dradis directly — even if the user doesn't name dradis explicitly but the task is collaborative findings management or report generation. Note: Dradis is a web application, not a scanner — it organizes and reports on results produced by other tools.

---

# Dradis

## What It Is

Dradis (Dradis Framework / Community Edition) is a self-hosted Ruby on Rails web application that gives a pentest team one shared workspace to import scanner output, document findings, track issues with CVSS, and generate templated client reports. It does **not** scan or exploit anything — it is the reporting and collaboration layer that sits on top of the tools that do.

**Check installed:** `dradis --version` (Kali package), or check the service: `systemctl status dradis` / browse `http://127.0.0.1:3000/`
**No root required to use it** (you interact over the web UI as a normal user). Installing or starting the bundled service may need elevated privileges depending on packaging; the app itself listens on `localhost:3000` by default.

---

## How It Works

1. **Start the server** — `dradis start` (Kali) boots the Rails app and a local database; it serves the web UI on port 3000.
2. **First-run setup** — on first launch you set a shared **project password / "shared password"** that gates access to the instance.
3. **Create a project / node tree** — organize the engagement into nodes (hosts, services, scopes).
4. **Import tool output** — upload nmap XML, Nessus `.nessus`, Burp XML, Qualys, OpenVAS, Metasploit, etc. via the Upload Manager; plugins parse them into issues/evidence.
5. **Document findings** — write up issues, attach evidence to nodes, score with CVSS, pull from a reusable methodology/issue library.
6. **Generate the report** — render a templated Word/HTML/Excel deliverable from the collected issues.

**Default behavior:** Dradis is interactive and browser-driven. The CLI surface is essentially `dradis start` to bring the service up; everything else (import, write-up, export) happens in the web UI or via the REST API.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell to control the service — `dradis start` to launch, then drive it over HTTP. There is no scan-and-return CLI; treat Dradis as a long-running web service, not a one-shot command.
- **Privileges:** none for normal use. The service binds `127.0.0.1:3000` by default — reach it locally.
- **Timeouts:** `dradis start` takes ~10–60s to become ready (Rails boot + DB). Poll `http://127.0.0.1:3000/` until it answers rather than assuming instant readiness. Report rendering on a large project can take tens of seconds.
- **Exit codes:** `dradis start` returns `0` once it launches; a non-zero/early exit usually means the port is taken, the DB is locked, or dependencies are missing — check stderr and `systemctl status dradis`.
- **Nothing-found vs failure:** an empty project is normal (you haven't imported anything yet), not an error. A failed **import** typically means the file format didn't match the chosen plugin — re-export the source in the format the plugin expects (e.g. nmap **XML**, not normal text).
- **Automation:** prefer the **REST API** (token auth via the user's API key) for programmatic issue/node creation and exports rather than scraping the UI.
- **Cleanup:** stop the service when done (`dradis stop` / stop the systemd unit). Project data persists in the local database; export and then delete the project if a clean slate is needed.
- **Chain output FROM:** nmap (`-oX`), Nessus, OpenVAS, Burp Suite, Qualys, Metasploit, nikto, nuclei — Dradis is the **sink** that consumes their output and turns it into a deliverable, then hands the report back to the engagement.

---

## Decision Tree — Pick Your Command

| Goal | Action |
|------|--------|
| Bring the reporting platform up | `dradis start` |
| Reach the web UI | open `http://127.0.0.1:3000/` |
| Stop the service | `dradis stop` (or stop the systemd unit) |
| Check whether it's running | `systemctl status dradis` / curl the port |
| Import a scanner's output | Web UI → Upload Manager → select file + plugin |
| Add a finding manually | Web UI → Issues → new issue (set CVSS) |
| Produce a client report | Web UI → Export → choose a report template |
| Automate issue/node creation | Use the REST API with your API token |

---

## CLI Surface

Dradis is a web app; its command line is intentionally thin.

| Command | Purpose |
|---------|---------|
| `dradis start` | Boot the Rails server + local DB, serve UI on `:3000` |
| `dradis stop` | Stop the running instance |
| `dradis --version` | Print the installed Dradis version |

> Exact subcommands depend on packaging (Kali wrapper vs. a from-source/Bundler install where you'd use `bundle exec rails server`). Confirm with `dradis --help` or your install's docs.

---

## Import Plugins (Web UI → Upload Manager)

Dradis parses third-party output into issues/evidence. Common supported sources:

| Source | Expected file |
|--------|---------------|
| Nmap | XML (`-oX`) |
| Nessus | `.nessus` export |
| OpenVAS / Greenbone | XML report |
| Burp Suite | Burp XML export |
| Qualys | XML report |
| Metasploit | XML export |
| Nikto | XML output |
| Acunetix / Netsparker / Brakeman | Their native XML |

> The exact catalog depends on installed add-ons; Community Edition covers the popular scanners, and commercial editions add more. Verify available plugins in the Upload Manager.

---

## Reporting & Workspace Features

| Feature | What it gives you |
|---------|-------------------|
| Project / node tree | Organize hosts, services, and scope into a navigable hierarchy |
| Issues + evidence | Centralized findings, each linkable to the affected nodes |
| CVSS scoring | Rate severity consistently across the engagement |
| Issue / methodology library | Reuse standard write-ups and testing checklists |
| Report templates | Render Word / HTML / Excel deliverables from collected issues |
| REST API | Programmatic create/read of nodes, issues, and exports (token auth) |
| Multi-user | Team members share one workspace gated by the shared password |

---

## Common Commands

```bash
# Start the Dradis reporting server (UI on http://127.0.0.1:3000/)
dradis start

# Confirm the service is up before driving it
systemctl status dradis
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/

# Check installed version
dradis --version

# Stop the service when the engagement is wrapped
dradis stop
```

Typical UI workflow once it's running:
```text
1. Browse http://127.0.0.1:3000/  → set/enter the shared password
2. Create a project, build the node tree (hosts/scope)
3. Upload Manager → import nmap XML / Nessus / Burp output
4. Issues → write up findings, set CVSS, attach evidence
5. Export → pick a report template → download Word/HTML/PDF
```

---

## Caveats

- **Dradis is not a scanner.** It produces nothing about a target on its own — it only organizes and reports on output from nmap, Nessus, Burp, etc. Don't reach for it to "test" a host.
- **Authorization / data handling:** a Dradis project aggregates sensitive findings and client data. Only load data from engagements you're authorized on, keep the instance on localhost or a protected network, and clear projects when done.
- **First run needs a shared password** to initialize the database/access — automation must supply or set it before importing.
- **Imports are format-strict.** A failed import is almost always the wrong file format for the chosen plugin (e.g. nmap normal text instead of XML) — re-export in the expected format.
- **It's a long-running service, not a one-shot CLI** — start it, wait for `:3000` to answer, then interact via UI or REST API. Don't expect `dradis` to print findings to stdout.
- **Default bind is localhost:3000** — exposing it on a routable interface without auth/TLS would leak engagement data; keep it local or front it with a reverse proxy.
- **Related tools:** `faraday` is a comparable collaborative pentest-management platform if Dradis isn't available.
- Confirm exact CLI subcommands and bundled plugins with `dradis --help` and the Upload Manager on the installed build.

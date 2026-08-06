---
name: zaproxy
description: Use this skill whenever a task involves web application security scanning, proxying and intercepting HTTP(S), spidering/crawling a web app, passive and active vulnerability scanning, fuzzing requests, automated DAST in CI/CD, baseline scans, API (OpenAPI/SOAP/GraphQL) scanning, or any use of OWASP ZAP / zaproxy. Trigger on phrases like "scan this web app", "run a DAST scan", "spider the site", "active scan the target", "find web vulnerabilities", "proxy the browser traffic", "baseline scan", "OWASP ZAP", "intercept requests", or any mention of zaproxy/ZAP directly — even if the user doesn't name ZAP explicitly but the task is dynamic web-app security testing or HTTP interception.
---

# Zaproxy (OWASP ZAP)

## What It Is

OWASP ZAP (Zed Attack Proxy) is a full dynamic web-application security scanner and intercepting proxy. It sits between a browser and the target, passively flags issues in observed traffic, then actively spiders and attacks the app to find vulnerabilities (injection, XSS, misconfig, etc.). It runs as a desktop GUI, a headless daemon with a REST API, a one-shot command-line scan, or via the YAML Automation Framework — and ships packaged "baseline/full/API" scan scripts for CI/CD.

**Check installed:** `zaproxy -version` (or `zap.sh -version`)
**No root required.** ZAP runs as a normal user (it's a Java application; needs a JRE). The GUI needs a display; daemon/cmd modes are headless. Live "intercept the browser" use requires installing ZAP's CA certificate into the browser to read HTTPS.

---

## How It Works

1. **Proxy** — ZAP listens (default `localhost:8080`); you point a browser or app at it so all HTTP(S) flows through ZAP.
2. **Passive scan** — every request/response that passes through is analyzed without modification (cookies, headers, info leaks). Always on.
3. **Spider / crawl** — the traditional spider follows links; the AJAX spider drives a real browser to reach JS-rendered content, building the site tree.
4. **Active scan** — ZAP replays and mutates discovered requests with attack payloads (SQLi, XSS, path traversal, etc.) to confirm vulnerabilities. This is intrusive.
5. **Reporting / API** — alerts are collected and exported (HTML/XML/JSON/Markdown). In daemon mode everything is drivable over the REST API (and via `zap-cli` or the Automation Framework).

**Default behavior:** `zaproxy` launches the GUI with passive scanning on; nothing is actively attacked until you spider and run an active scan. The packaged `zap-baseline.py` runs spider + passive only (safe); `zap-full-scan.py` adds the active scan.

---

## Run Modes

| Mode | Invocation | Use when |
|------|------------|----------|
| GUI | `zaproxy &` | Manual testing, intercept, exploring, building automation |
| Daemon (headless + REST API) | `zaproxy -daemon -port 8090 -config api.key=<key>` | Automation, `zap-cli`, CI integration |
| Command-line quick scan | `zaproxy -cmd -quickurl <url> -quickout <file>` | One-shot spider+active scan with a report |
| Automation Framework | `zaproxy -cmd -autorun plan.yaml` | Repeatable, declarative scan pipelines |
| Packaged scans | `zap-baseline.py` / `zap-full-scan.py` / `zap-api-scan.py` | Fast CI/CD DAST with sensible defaults |

---

## Agent Integration — Hannibal

- **Invoke:** for automation prefer headless. Daemon: `zaproxy -daemon -host 127.0.0.1 -port 8090 -config api.key=<key>` then drive via REST/`zap-cli`. One-shot: `zaproxy -cmd -quickurl '<url>' -quickout report.html`. CI: `zap-baseline.py -t '<url>' -r report.html`.
- **Privileges:** none (normal user). The GUI needs a display — on headless hosts/WSL use `-daemon`/`-cmd`/the packaged scripts.
- **API key:** the daemon requires an API key by default. Set it with `-config api.key=<key>` and pass the same key to clients, or (lab only) disable with `-config api.disablekey=true`.
- **Startup latency:** ZAP/JVM takes ~10–30s to come up before the API responds. Poll the API or `zap-cli` until ready instead of fixed sleeps.
- **Timeouts:** spider seconds–minutes; AJAX spider longer; an **active scan can run from minutes to hours** on a large app. Always bound it — baseline `-m <mins>` / `-T <maxmins>`, or set spider/scan time limits in the Automation Framework. Never launch an unbounded active scan in an agent without a cap.
- **Exit codes (packaged scans):** `zap-baseline.py`/`zap-full-scan.py` exit `0` = no findings at/above threshold, `1` = WARN/FAIL findings present, `2` = ZAP failed to run, `3` = usage/internal error. So a non-zero exit usually means *findings*, not a crash — read the report to distinguish.
- **Nothing-found vs failure:** an empty alerts list with a clean run is a valid "no issues found". Failure looks like exit `2`/`3`, no report produced, or the API never coming up.
- **Cleanup:** kill the daemon when done (`zap-cli shutdown`, the `/JSON/core/action/shutdown/` API call, or terminate the process). Sessions/reports persist on disk; delete if not needed. ZAP leaves no target-side state beyond the requests it sent.
- **Chain output to:** parse the JSON report into your findings pipeline; feed identified parameters to sqlmap/xsstrike for focused confirmation; nuclei for template coverage; manual exploitation of confirmed alerts.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Open the GUI | `zaproxy &` |
| Headless daemon with API | `zaproxy -daemon -port 8090 -config api.key=KEY` |
| One-shot spider + active scan + report | `zaproxy -cmd -quickurl 'https://t' -quickout report.html` |
| Safe CI scan (spider + passive only) | `zap-baseline.py -t 'https://t' -r report.html` |
| Full CI scan (adds active attack) | `zap-full-scan.py -t 'https://t' -r report.html` |
| API/OpenAPI/SOAP/GraphQL scan | `zap-api-scan.py -t openapi.json -f openapi -r report.html` |
| Repeatable declarative pipeline | `zaproxy -cmd -autorun plan.yaml` |
| Drive a running daemon | `zap-cli ...` (see below) |
| Disable API key (lab only) | add `-config api.disablekey=true` |
| Limit spider time | baseline/full `-m <mins>` |
| Cap total runtime | baseline/full `-T <maxmins>` |
| Use the AJAX (JS) spider | baseline/full `-j` |

---

## Core Command-Line Options (`zaproxy` / `zap.sh`)

| Flag | Description |
|------|-------------|
| `-daemon` | Run headless and expose the REST API |
| `-cmd` | Run inline command-line mode (no GUI, no persistent daemon) |
| `-host <host>` | API/proxy bind address (e.g. `127.0.0.1`) |
| `-port <n>` | Proxy/API port (default 8080) |
| `-config <key=value>` | Set any config option (repeatable) — e.g. `api.key=...`, `api.disablekey=true` |
| `-quickurl <url>` | Quick scan target (spider + active scan) |
| `-quickout <file>` | Write the quick-scan report (extension picks format: `.html`/`.xml`/`.json`/`.md`) |
| `-quickprogress` | Show quick-scan progress |
| `-autorun <plan.yaml>` | Run an Automation Framework plan |
| `-session <path>` | Open an existing session |
| `-newsession <path>` | Create/save a new session |
| `-dir <path>` | Use a custom ZAP home directory |
| `-silent` | Don't make optional network calls (e.g. update checks) |
| `-nostdout` | Suppress stdout logging |
| `-version` | Print version |

> Useful `-config` keys: `api.key=<key>`, `api.disablekey=true`, `api.addrs.addr.name=.*` / `api.addrs.addr.regex=true` (allow API clients). Confirm options with `zaproxy -h`.

---

## Packaged Scans (CI/CD)

These wrapper scripts ship with the `zaproxy` package (and the `zaproxy/zap-stable` Docker image).

| Script | What it does |
|--------|-------------|
| `zap-baseline.py` | Spider + **passive** scan only (safe, fast) — no active attacks |
| `zap-full-scan.py` | Spider + passive **+ active** scan (intrusive) |
| `zap-api-scan.py` | Scan an API from an OpenAPI/SOAP/GraphQL definition |

**Common options (baseline / full):**

| Flag | Description |
|------|-------------|
| `-t <target>` | Target URL (required) |
| `-r <file>` | HTML report |
| `-w <file>` | Markdown report |
| `-x <file>` | XML report |
| `-J <file>` | JSON report |
| `-m <mins>` | Minutes to spider |
| `-T <mins>` | Max total run time |
| `-j` | Use the AJAX spider (JS-heavy apps) |
| `-a` | Include alpha/beta passive rules |
| `-l <level>` | Minimum alert level to report: `PASS`/`IGNORE`/`INFO`/`WARN`/`FAIL` |
| `-c <file>` | Config file to mark alerts as WARN/FAIL/IGNORE |
| `-z <opts>` | Extra options passed through to ZAP (e.g. `-config ...`) |
| `-d` | Debug output |

**`zap-api-scan.py` adds:** `-f <format>` — one of `openapi`, `soap`, `graphql`.

> Exact flag set varies by version — confirm with `zap-baseline.py -h`.

---

## `zap-cli` (companion CLI for a running daemon)

`zap-cli` is a separate Python client (`pip install zapcli`) that talks to a ZAP daemon. Set `ZAP_API_KEY` or pass `--api-key`, and `--port` to match the daemon.

| Command | Purpose |
|---------|---------|
| `zap-cli start` / `shutdown` | Launch / stop a ZAP daemon |
| `zap-cli status` | Check the daemon is up |
| `zap-cli open-url <url>` | Seed the site tree with a URL |
| `zap-cli spider <url>` | Run the traditional spider |
| `zap-cli ajax-spider <url>` | Run the AJAX spider |
| `zap-cli active-scan [--recursive] <url>` | Run the active scanner |
| `zap-cli quick-scan [-s xss,sqli] <url>` | Open + spider + active scan in one go |
| `zap-cli alerts [-l High]` | List alerts (optionally by risk) |
| `zap-cli report -o out.html -f html` | Export a report (`html`/`xml`/`json`/`md`) |

```bash
# Start a daemon, scan, report, shut down
zap-cli --api-key KEY --port 8090 start
zap-cli --api-key KEY --port 8090 quick-scan -r -s xss,sqli 'https://target'
zap-cli --api-key KEY --port 8090 alerts -l Medium
zap-cli --api-key KEY --port 8090 report -o zap.html -f html
zap-cli --api-key KEY --port 8090 shutdown
```

---

## Automation Framework (YAML plan)

Declarative, repeatable pipelines run with `zaproxy -cmd -autorun plan.yaml`.

```yaml
# plan.yaml — spider then active-scan a context, emit an HTML report
env:
  contexts:
    - name: target
      urls: [ "https://target.local" ]
jobs:
  - type: spider
    parameters: { context: target, maxDuration: 5 }
  - type: activeScan
    parameters: { context: target, maxRuleDurationInMins: 5 }
  - type: report
    parameters: { template: traditional-html, reportFile: zap_report.html }
```

```bash
zaproxy -cmd -autorun plan.yaml
```

---

## Common Commands

```bash
# GUI (manual testing / intercept) — needs a display
zaproxy &

# Headless daemon with an API key on a custom port
zaproxy -daemon -host 127.0.0.1 -port 8090 -config api.key=mysecret

# One-shot quick scan with an HTML report (extension picks the format)
zaproxy -cmd -quickurl 'https://target.local' -quickout report.html

# Safe CI baseline: spider + passive only, JSON + HTML, 5-min spider
zap-baseline.py -t 'https://target.local' -m 5 -r report.html -J report.json

# Full active scan in CI (intrusive), capped total runtime, AJAX spider
zap-full-scan.py -t 'https://target.local' -j -T 30 -r report.html

# API scan from an OpenAPI definition
zap-api-scan.py -t https://target.local/openapi.json -f openapi -r api_report.html

# Automation Framework plan
zaproxy -cmd -autorun plan.yaml

# Lab only: run the daemon with the API key disabled
zaproxy -daemon -port 8090 -config api.disablekey=true
```

---

## Caveats

- **Authorization.** Active scanning sends real attack payloads (injection, traversal, etc.) and can create/modify/delete data, trigger workflows, or cause downtime. Run active scans/`zap-full-scan.py` only against targets you are explicitly authorized to test; use `zap-baseline.py` (passive) when in doubt.
- **Non-zero exit usually means findings, not failure.** Packaged scans exit `1` on WARN/FAIL alerts and `2`/`3` on actual ZAP/usage errors — read the report and distinguish them; don't treat `1` as a crash.
- **Active scans can be very long.** Always bound them (`-m`, `-T`, or Automation `maxDuration`/`maxRuleDurationInMins`); an uncapped scan of a large app can run for hours.
- **GUI needs a display; HTTPS needs the CA.** On headless/WSL hosts use `-daemon`/`-cmd`. To proxy and read HTTPS traffic you must install ZAP's root CA into the browser/app.
- **API key required by default.** The daemon rejects API calls without the configured key; only disable it (`api.disablekey=true`) on isolated lab systems.
- **JVM startup delay.** Clients can race ZAP startup — wait for the API/`zap-cli status` to report ready rather than firing immediately.
- **Coverage gaps.** The traditional spider misses JS-rendered routes — use the AJAX spider (`-j`) for SPAs, and seed authenticated/known URLs so the active scanner has something to attack.
- **Flag drift.** Packaged-script and `-config` options vary by version; confirm with `zaproxy -h` / `zap-baseline.py -h`.

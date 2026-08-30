<div align="center">

<img src=".github/assets/crest-color.png" alt="ĦΔΠΠΙΒΔŁ" width="420">

Command the campaign: scope-gated recon to report.

![License](https://img.shields.io/badge/license-Apache_2.0-c0352f?style=for-the-badge&labelColor=170505&logo=apache&logoColor=e0b063)
![Python](https://img.shields.io/badge/python-3.11+-c08a3e?style=for-the-badge&labelColor=170505&logo=python&logoColor=e0b063)
![Kali](https://img.shields.io/badge/Kali_Linux-ready-9b1c1c?style=for-the-badge&labelColor=170505&logo=kalilinux&logoColor=e0b063)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-c0352f?style=for-the-badge&labelColor=170505)
![Tools](https://img.shields.io/badge/Kali_tools-115-c08a3e?style=for-the-badge&labelColor=170505)
<!-- CI badge: re-enable once the repo is PUBLIC — shields.io reads it anonymously and 404s ("repo or workflow not found") on a private repo. Markup is correct as-is:
[![CI](https://img.shields.io/github/actions/workflow/status/cnmoseman/Hannibal/tests.yml?style=for-the-badge&labelColor=170505&logo=githubactions&logoColor=e0b063&label=CI)](https://github.com/cnmoseman/Hannibal/actions/workflows/tests.yml)
-->

<img src="docs/assets/hannibal-ui.png" alt="Hannibal — Autonomous Engagement workspace" width="860">

</div>

A complete offensive-security cockpit, packaged as a single **FastAPI** app with a
**React** UI: scope enforcement on every command, multi-agent orchestration, an
autonomous engagement mode, OSINT collection, identity attack-path analysis, encrypted
credential storage, real-time command streaming, and a full audit trail.

**Who it's for:** penetration testers and red teams who need to move fast from scope to
report without ever losing the paper trail that keeps an engagement authorized.

**Solo or team.** Hannibal runs standalone by default, and scales to a team through an
optional **Command Post** server that aggregates every operator's findings over mutual-TLS.
See [Team mode](#team-mode-the-command-post).

### Why Hannibal

- **Authorization is enforced, not promised.** The scope gate runs server-side before
  every command, and the autonomous engine has no flag to bypass it.
- **Every action is on the record.** An immutable audit trail captures command, target,
  operator, source IP, and time, so the whole engagement stays reviewable.
- **One cockpit, recon to report.** OSINT, attribution, a staged active-recon funnel,
  graded autonomy, and two-audience reporting in one FastAPI + React app.

### Contents

- [Authorization-gated by design](#authorization-gated-by-design)
- [Features](#features)
- [Architecture](#architecture)
- [Team mode: the Command Post](#team-mode-the-command-post)
- [Quick start](#quick-start-fresh-kali-linux)
- [Configuration](#configuration)
- [Adding a tool](#adding-a-tool)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [Tests](#tests)
- [Legal notice](#legal-notice)

---

## Authorization-gated by design

Most offensive-security tools *disclaim* "authorized use only" in the README and
leave enforcement to the operator's conscience. Hannibal **enforces** it in code.
Authorization is a runtime gate, not a footnote.

> [!IMPORTANT]
> Every command is validated against the engagement's authorized scope **before**
> it runs, server-side where the UI can't skip it. For **agent-issued** commands —
> the autonomous engine — the gate is unconditional: there is no flag, no `--force`,
> and no setting that disables it. For **operator-typed** commands, an authenticated
> operator can turn scope enforcement off in Settings (Command Execution) when they
> need to run against out-of-scope targets; doing so surfaces a persistent warning
> banner, and every command is still recorded in the audit trail either way.

Three gates stand between intent and execution:

- **Scope gate** (`src/safeguards/scope_gate.py`): `check_scope()` extracts every
  IP and hostname from a command and rejects it unless the target falls inside the
  engagement's authorized CIDRs, domains, and time window. Unconditional for the
  autonomous engine; an operator may disable it for their own command tab in Settings
  (with a warning banner, and never for agent-issued commands).
- **Methodology approval gate** (`src/methodology.py`): before an autonomous
  engagement run, the AI drafts a methodology, you edit it, the AI reviews it, and
  **a human approves** it. Only the approved plan drives execution, and approval is
  invalidated automatically if the engagement config changes underneath it.
- **Phishing authorization gate** (`src/safeguards/phishing_gate.py`): phishing
  campaigns are permitted only on `pentest` / `red_team` engagements, and only once
  the SOW, signatory, and rules-of-engagement artifacts are on file. Hannibal
  re-enforces it at the campaign-launch boundary, not just at setup.

Everything that runs lands in an immutable **audit trail**: command, resolved
target, operator, source IP, and timestamp.

**Hardened boundaries.** The surfaces that handle untrusted input are locked down beyond
the gates. The API allows cross-origin requests only from loopback, not from any origin.
Target strings are validated before they reach a spawned tool, so a hostname can't smuggle
extra `nmap` or `whois` arguments, and the scope gate reads compressed IPv6 and bare
internal hostnames, not only dotted names. Uploaded scan files and archives are size- and
entity-bounded, so a decompression or XML-expansion bomb can't exhaust memory. Report and
panel output is escaped so a target-derived value can't inject script, and outbound
integrations verify TLS and keep secrets out of request URLs. The test suite covers each of
these.

<!-- TODO(Phase II): add docs/assets/auth-gate.png — screenshot of a scope-gate
     rejection and the methodology approval step — then embed it above this line. -->

---

## Features

Grouped by what they do. **Safety & control** is expanded; open the rest as needed.

<details open>
<summary><b>Safety &amp; control</b></summary>

- **Scope gating**: every command is validated against the engagement's authorized targets before execution. Unconditional for agent-issued (autonomous) commands; an operator can disable it for their own command tab in Settings (with a persistent warning banner), and it stays server-side and fully audited regardless.
- **Immutable audit log**: every executed command is recorded with its resolved target, operator, source IP, and timestamp, giving a complete, reviewable trail of everything that ran during an engagement.
- **Encrypted credentials + per-session vault**: API keys (LLM and OSINT) are stored Fernet-encrypted at rest and unlocked once per session from a full-screen Unlock screen. The operator passphrase stays in memory and is never written to disk. The vault is fail-closed: with no passphrase in effect, it refuses to encrypt or decrypt rather than fall back to plaintext. A `HANNIBAL_SECRET` environment variable is the headless/CI fallback.
- **Sudo password popup**: privileged tools (`sudo masscan …`) prompt for the sudo password in the UI; it's fed to `sudo -S` over stdin, cached briefly in memory, never logged.
- **Reference-only tools**: Windows-native tools (e.g. mimikatz) are discussable by the assistant but never runnable on the Linux host.

</details>

<details>
<summary><b>Recon &amp; OSINT</b></summary>

- **OSINT suite**: passive and active recon (theHarvester, subfinder, dnstwist, nuclei, gowitness screenshots, s3scanner + cloud-enum cloud-asset discovery), Google dorks, breach lookups, DNS maps.
- **Owner attribution & verification** (ATTRIB tab): from a target organization's name, Hannibal generates owned-domain candidates and verifies each against RDAP/WHOIS records, with a web-enabled AI judge issuing the primary keep/drop verdict.
- **Active-recon funnel** (Active tab): a staged pipeline that carries a cohort through passive discovery → DNS resolution → liveness → screenshots → fingerprinting → selection. Selection is the funnel's terminal stage: a judgment gate where you hand-pick the targets that get loud attention. No cohort stage ever contacts a target loudly on its own. Eliminated hosts drop to a review bucket rather than vanishing.
- **Per-host Scan panel**: expand any host to run loud, AI-tailored scan commands against just that host (each one is scope-checked and lint-flagged before it appears). Results persist per host, the tools that ran fold onto the row as tags, and a hybrid enrichment pass (deterministic parsers with an AI fallback) lifts findings and the detected server/stack onto the host row. In-Select stat tiles summarize the cohort and jump to a host when clicked. Scans send a browser User-Agent (wpscan/curl/wget/sqlmap), nmap runs with `-n`, and WPScan uses a configured API token when one is set.
- **Surus**: loud, sequenced web-application and vulnerability testing (webapp and vuln modes) for the phase after quiet recon.

</details>

<details>
<summary><b>Analysis &amp; reporting</b></summary>

- **Two-report deliverables**: a client-facing **Findings Report** (narrative, section-picker, AI-Scribe inline editor) and an internal **Technical Report** (deep data dump plus an offline bundle).
- **Four engagement types**: Web App Test, Penetration Test, Vulnerability Assessment, and Red Team. Each type selects a methodology template that Hannibal fills from the engagement's scope, objectives, and bounds to build the engagement-specific plan it follows.
- **Attack-path parsing**: ingest identity and directory-graph dumps → ranked targets, attack-path graph, posture analysis, and ATT&CK mapping.

</details>

<details>
<summary><b>Autonomy &amp; platform</b></summary>

- **Autonomous mode**: a graded-autonomy engine can run an engagement end-to-end (recon → exploitation → reporting) behind a human-approved methodology gate, with the autonomy tier capped by engagement type.
- **Multi-agent LangGraph**: an orchestrator routes to Recon, Exploitation, Scripting, and Reporting specialists.
- **MITRE ATT&CK**: bundled Enterprise taxonomy; agents cite technique IDs.
- **Hot-loading tool registry**: 115 Kali tools defined in `tools/*.yaml`; drop in a new YAML and it loads within seconds, without a restart.
- **Pluggable LLM**: OpenAI, Anthropic, or any OpenAI-compatible endpoint (Ollama, vLLM) for fully offline ops.

</details>

---

## Architecture

A single FastAPI process serves the React UI, and every operator/agent action funnels
through the same enforcement gates before any tool runs. Nothing reaches a Kali
binary without passing the scope gate and landing in the audit trail.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/enforcement-flow-dark.png">
  <img src="docs/assets/enforcement-flow-light.png" alt="Enforcement flow: operator and agent commands pass through the scope and methodology gates before reaching Kali binary execution and the immutable audit trail" width="820">
</picture>

</div>

Both command sources — the **operator** and the autonomous **agent** — converge on the same
enforcement zone. The **scope gate** validates every command; the **methodology gate**
additionally holds autonomous runs behind a human-approved plan. Execution and the immutable
audit trail are the only way out.

See [Project layout](#project-layout) below for the corresponding source tree.

---

## Team mode: the Command Post

Hannibal runs single-operator by default. When an engagement has a team, each operator's
client can enroll into an optional companion server, the **Command Post**, and push its
findings and audit trail up over mutual-TLS, giving the lead one aggregated, deconflicted
view of the whole fleet. It stays optional: Hannibal needs no server to run.

- **Data-only and one-way.** Operators push append-only facts up; the server runs no tools,
  so a compromised Command Post leaks aggregated data, never fleet execution.
- **Certificate-based enrollment.** An operator joins with a one-time token; their client
  generates its own key and CSR locally and gets a client cert back. Unknown certs are
  rejected at the door, and a lead can revoke an operator live.
- **Engagement-scoped access.** An operator can push only to the engagements they are
  enrolled in, while the lead assigns targets and deconflicts work from a dashboard.
- **Tamper-evident audit.** Each operator's command log aggregates into a hash-chained,
  off-box-mirrored record, so an edit after the fact breaks verification.

Connect from the **Team Server** tab with an enrollment token. The Command Post itself lives
in [`command-post/`](command-post/), with its own
[user guide and AWS deployment runbook](command-post/docs/guide/README.md).

---

## Quick start (fresh Kali Linux)

> **Target:** a fresh **Kali Linux 2024.x+** box (bare metal or VM). The only
> prerequisite is **git** (Kali ships with it). `setup.sh` installs the runtime
> ([`uv`](https://docs.astral.sh/uv/) + Node.js 18+) and everything else.
> Ollama optional (for offline LLM).

```bash
git clone git@github.com:<user>/Hannibal.git
cd Hannibal

# One command: installs runtime + tools, builds the app, seeds config, sets
# HANNIBAL_SECRET. Run as your NORMAL user — it calls sudo only where needed.
./scripts/setup.sh

# Edit config.yaml (LLM provider/model) and .env (API keys), then run:
uv run hannibal          # or ./run.sh
# → http://localhost:8000
```

> **ALWAYS RUN FROM THE PROJECT ROOT.** All data paths (`./data`, `./config.yaml`,
> `./.env`, `./hannibal.db`) are relative to the working directory. `run.sh` and
> `setup.sh` handle this for you; if you launch manually, `cd` to the repo first.

### What setup.sh does

`scripts/setup.sh` is the single installer. Run it as your **normal user** (not
`sudo`); it escalates with `sudo` only for the system parts, so `config.yaml`/`.env`
and the venv stay owned by you. It:

1. Installs the **runtime** (uv → `/usr/local/bin`, Node.js 18+ via NodeSource) and the
   CLI tools the app invokes: nmap/masscan, theHarvester, subfinder, dnstwist, nuclei
   (+ templates), gowitness + chromium, roadrecon, s3scanner,
   cloud_enum, AzureHound, and PowerShell Core (`pwsh`) + AADInternals/PowerZure/MicroBurst.
2. Builds the app (`uv sync`, frontend `npm` build), seeds `config.yaml`/`.env`, and
   sets `HANNIBAL_SECRET` (prompts for a passphrase, or auto-generates one).

Best effort: a tool that fails to install disables just that one feature; it never
aborts the run.

### A note on privileges

Some tools need root or raw-socket capability: `masscan`, `responder`, `aircrack-ng`,
and SYN scans (`nmap -sS`). Run those with `sudo` (the UI prompts for the password) or
grant the relevant capabilities. The server itself does **not** need to run as root.

---

## Configuration

`config.yaml` holds non-secret settings (gitignored). Secrets live in `.env` (gitignored).

### LLM provider

```yaml
# OpenAI
llm: { provider: openai, model: gpt-4o, api_key_env: OPENAI_API_KEY }

# Anthropic
llm: { provider: anthropic, model: claude-sonnet-4-6, api_key_env: ANTHROPIC_API_KEY }

# Ollama / local (fully offline — recommended on engagement boxes)
llm:
  provider: openai_compatible
  model: qwen2.5-coder:7b
  base_url: http://localhost:11434/v1
  api_key_env: OLLAMA_API_KEY      # can be unset
```

### Vault passphrase & `HANNIBAL_SECRET`

Stored API keys are encrypted at rest. In normal interactive use you unlock them once
per session from the Unlock screen: on first run you create an operator passphrase and
confirm it, and on later runs you enter it. The passphrase lives in memory and is never
written to disk, so **a forgotten passphrase is not recoverable** and means re-entering
every stored key.

`HANNIBAL_SECRET` is the headless/CI fallback for the same encryption, used when no
operator is present to type a passphrase (`setup.sh` can set it). Back up whichever one
you rely on.

### Command execution

`execution.require_approval` defaults to `false` (commands run immediately when Run is
clicked). The scope gate still enforces server-side for agent-issued commands
unconditionally; an operator may disable it for their own command tab in Settings (with a
persistent warning banner), and everything is audited either way. Set it `true` to queue
commands for manual approval.

---

## Adding a tool

Drop a YAML into `tools/`; it hot-loads within seconds (invalid files are logged and
skipped, never silently accepted):

```yaml
name: mynewtool
purpose: Brief description.
binary: mynewtool
platform: linux           # linux | kali | windows | cross-platform
runnable: true            # false = reference-only (discussable, never executed)
invocations:
  - description: Basic scan
    template: "mynewtool {target} -o {output_file}"
    example: "mynewtool 192.168.1.10 -o out.txt"
attack_technique_ids: [T1046]
notes: Operator notes.
```

---

## Project layout

```
.
├── scripts/setup.sh               # one-shot installer: runtime + tools + build + config
├── config.yaml.example / .env.example
├── src/
│   ├── main.py · config.py · database.py
│   ├── safeguards/   # scope_gate, audit_trail, executor, secrets, sudo_session, command_lint
│   ├── tools/        # schema + hot-loading registry
│   ├── osint/        # passive/active recon, breach, screenshots, api_services
│   ├── parsers/      # bloodhound / azurehound / roadrecon (+ posture)
│   ├── agents/       # LangGraph state, prompts, graph
│   └── api/          # routes/ + websocket
├── tools/            # 115 tool definitions (hot-loaded)
├── skills/           # 290+ bundled technique skills (Apache-2.0 — see NOTICE)
├── data/             # attack_enterprise.json, wordlists (runtime data gitignored)
├── frontend/         # React + Vite UI (built into frontend/dist)
├── command-post/     # optional team server: mTLS findings aggregation (see command-post/README.md)
└── tests/
```

---

## Documentation

A full user guide, one page per tab and subsystem, lives in
**[`docs/guide/`](docs/guide/README.md)**. Start with the
[Overview](docs/guide/01-overview.md), then
[Installation](docs/guide/02-installation.md) and
[Configuration](docs/guide/03-configuration.md). The
[Authorization & safety model](docs/guide/15-authorization-and-safety.md) explains how
scope, methodology, and audit enforcement work in code. Running a team? The
**[Command Post](command-post/docs/guide/README.md)** has its own user guide and AWS
deployment runbook.

---

## Tests

```bash
uv run pytest -q
```

---

## Legal notice

Provided for **authorized security testing only**. By using Hannibal you confirm you
have explicit written authorization for every target you test, will comply with all
applicable laws, and accept that the authors carry no liability for misuse.
Unauthorized access to computer systems is a criminal offense in most jurisdictions.

**License:** Hannibal's own code is licensed under the **Apache License 2.0** (see
[`LICENSE`](LICENSE)). Bundled third-party skills (`skills/`) are also redistributed
under Apache 2.0; see [`NOTICE`](NOTICE) and `skills/LICENSE`.

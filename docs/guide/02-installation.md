# Installation

> [Documentation](README.md) / Installation

**What it is.** How to go from a fresh Kali Linux box to a running Hannibal at `http://localhost:8000`. One script installs the runtime, the Kali tools, builds the app, and seeds your config.

## Prerequisites

- A fresh **Kali Linux 2024.x+** box (bare metal or VM). Hannibal invokes Kali's offensive tooling natively, so the server must run on Linux.
- **git**: the only thing you need to have already. Kali ships with it.

Everything else (the `uv` Python runtime, Node.js 18+, and the CLI tools the app drives) is installed for you by the setup script. Ollama is optional, for fully offline LLM operation (see [LLM providers](18-llm-providers.md)).

> [!NOTE]
> The server itself does not need root. Some individual tools do (see [Privileges](#a-note-on-privileges) below), but you install and run Hannibal as your normal user.

## One-command setup

Clone the repo and run the installer as your **normal user**, not with `sudo`:

```bash
git clone https://github.com/cnmoseman/hannibal.git
cd hannibal

# Installs runtime + tools, builds the app, seeds config, sets HANNIBAL_SECRET.
./scripts/setup.sh
```

> [!WARNING]
> Do not run `setup.sh` with `sudo`. It refuses to run as root and exits. It escalates with `sudo` only for the system-level parts, so that `config.yaml`, `.env`, the Python virtualenv, and `node_modules` stay owned by you. Running the whole thing as root would leave those files owned by root and break the app when you later run it as yourself.

## What setup does

`scripts/setup.sh` is the single installer. It runs in two parts (system installs via `sudo`, then the app build as you), and every tool install is **best effort**: if one package isn't available on your box, it warns, skips it, and moves on. A missing tool disables that one feature; it never aborts the run.

In order, the script:

1. **Installs the runtime**: `uv` (to `/usr/local/bin`) and Node.js 18+ (via NodeSource, falling back to apt).
2. **Installs the CLI tools** the app invokes. The core batch includes nmap, masscan, theHarvester, subfinder, dnstwist, nuclei (and updates its templates), gobuster/ffuf/wfuzz, sqlmap, nikto, the Metasploit framework, and network/forensics utilities. Recon and browser tooling adds **gowitness + chromium** (headless screenshots), plus **s3scanner** and **cloud_enum** for cloud-asset discovery.
3. **Installs the heavier and out-of-repo tools**: roadrecon (via pipx), **AzureHound** (release binary), and **PowerShell Core (`pwsh`)** with the AADInternals / PowerZure / MicroBurst modules for the Windows/Azure tooling. Cloud-audit tools (prowler, scoutsuite, checkov, shodan) and a few upstream GitHub tools are cloned to `/opt` with their own virtualenvs.
4. **Builds the app**: `uv sync` for Python dependencies, then `npm install && npm run build` for the frontend (which FastAPI serves from `frontend/dist`).
5. **Seeds config**: copies `config.yaml.example` to `config.yaml` and `.env.example` to `.env` if they don't already exist (existing files are left untouched).
6. **Sets `HANNIBAL_SECRET`**: prompts you for a passphrase, or auto-generates a strong random one (see the warning below).

> _Screenshot pending: the terminal at the end of a successful `setup.sh` run, showing the tool-verification checklist._

> [!IMPORTANT]
> If `HANNIBAL_SECRET` is auto-generated, **back up your `.env`**. The secret encrypts your stored API credentials and **cannot be recovered**; losing it means re-entering every stored key. See [Configuration](03-configuration.md).

Reference-only tools stay reference-only. For example, mimikatz is a Windows-native binary that the assistant can *discuss* but the executor will never run on the Linux host; the installer does not wire it up. See [Adding a tool](19-adding-a-tool.md) for how the `runnable` flag works.

## First run

Edit `config.yaml` to pick your LLM provider/model, and `.env` for any API keys, then start the app **from the project root**:

```bash
uv run hannibal          # or ./run.sh
# to http://localhost:8000
```

By default the server binds to `127.0.0.1:8000` (localhost only). Open that URL in a browser and you'll land on the workspace with **Cannae**, a seeded demo engagement with fictional targets, already present.

> _Screenshot pending: the app on first load at localhost:8000 with the sample engagement._

> [!IMPORTANT]
> **Always run from the project root.** All data paths (`./config.yaml`, `./.env`, `./hannibal.db`, `./data`, `./workspaces`) are relative to the current working directory. `run.sh` and `setup.sh` handle this for you; if you launch manually, `cd` into the repo first, or the app will look for its config and database in the wrong place.

## A note on privileges

A handful of tools need root or raw-socket capability: `masscan`, `responder`, `aircrack-ng`, and SYN scans (`nmap -sS`). Run those with `sudo`. Hannibal prompts for the sudo password in the UI, feeds it to `sudo -S` over stdin, caches it briefly in memory, and never logs it (see [Commands](07-commands.md)). The server process itself does not need to be root.

## Tips & gotchas

- Run `setup.sh` as your normal user; it self-aborts if launched as root.
- Tool installs degrade gracefully. If the final verification step lists something as `NOT FOUND`, only that tool's feature is affected; the app still runs.
- Kali is a rolling distro, so a package name can occasionally be renamed or unavailable. The installer retries the batch per-package so one bad name can't sink the rest.
- GUI apps (burpsuite, wireshark, zaproxy, ghidra) are installed by the script but are launched detached on the Kali desktop when invoked. Heavy Java/Qt stacks: install them on demand if the batch skipped them.
- To rebuild the frontend after pulling changes, re-run the npm build; FastAPI serves the built `dist/`, not the source. See [Troubleshooting](21-troubleshooting.md).

---
**Related:** [03. Configuration](03-configuration.md), [18. LLM providers](18-llm-providers.md), [21. Troubleshooting](21-troubleshooting.md)

---
name: recon-ng
description: Use this skill whenever a task involves OSINT gathering, passive reconnaissance, web/footprint enumeration of a domain or company, harvesting subdomains/hosts/emails/contacts/credentials/social profiles from third-party sources and APIs, building an OSINT workspace, or any modular recon workflow. Trigger on phrases like "do OSINT on", "passive recon for", "harvest emails/subdomains for", "enumerate hosts from public sources", "what's exposed about this company", "gather intel on the domain", "run a recon framework", "check breached credentials", or any mention of recon-ng — even if the user doesn't name it, when the task is modular, API-driven open-source intelligence collection.
---

# Recon-ng

## What It Is

Recon-ng is a modular, full-featured web reconnaissance framework with a Metasploit-style console. It automates OSINT collection — subdomains, hosts, contacts, emails, credentials, netblocks, ports, vulnerabilities, social profiles — through interchangeable modules pulled from an online marketplace, storing everything in a per-workspace SQLite database so results compound across modules.

**Check installed:** `recon-ng -h` (or `recon-ng -v`)
**No root required.** Runs as any user. Most modules are passive (third-party APIs and public data) and many require **API keys** to function; without keys those modules return nothing or error.

---

## How It Works

1. **Workspace** — you create/select a named workspace (`workspaces create <name>`); its SQLite DB holds all collected entities (hosts, contacts, etc.).
2. **Marketplace** — modules are not all preinstalled; search and install them (`marketplace search`, `marketplace install <path>`). Some modules declare required API keys and Python deps.
3. **Keys** — API-backed modules read credentials from the key store (`keys add <name> <value>`).
4. **Load a module** — `modules load <path>` (e.g. `recon/domains-hosts/hackertarget`) and set its options (`options set SOURCE <target>`).
5. **Run** — `run` executes the module; results are written into the workspace DB tables, which the *next* module can consume as input (the framework feeds e.g. discovered domains into host-resolution modules).
6. **Report** — reporting modules export the gathered data (HTML, CSV, JSON, lists).

**Default behavior** (`recon-ng`): drops you into an interactive console scoped to the `default` workspace with no modules loaded. Automation is done with a **resource file** (`-r`), which runs a list of console commands non-interactively.

---

## Agent Integration — Hannibal

- **Invoke:** for automation, prefer a **resource file** — write console commands to a file and run `recon-ng -w <workspace> -r <file.rc>`. The framework is interactive by design; the resource file is the reliable headless path.
- **Privileges:** none. Runs unprivileged.
- **API keys are decisive:** most high-value modules (Shodan, Censys, Hunter, VirusTotal, BinaryEdge, HaveIBeenPwned, etc.) do nothing without a key. Add keys with `keys add <name> <value>`; check with `keys list`.
- **Timeouts:** a single passive module ~2–30s (API latency dependent); a multi-module resource script minutes; brute/resolve modules over many hosts longer. Network/API rate limits dominate. Bound long scripts.
- **Exit codes:** the console reports per-module success/failure inline (e.g. number of records added). A failed module (missing key, bad input) prints an error but does not abort the whole resource file. Inspect stdout / the workspace DB rather than relying on exit code alone.
- **Nothing found vs failure:** "0 records added" with a clean run = legitimately nothing found (or the source had no data). "API key required" / dependency errors = a setup failure for that module — add the key or install the dep, then re-run.
- **Cleanup:** all state lives in the workspace SQLite DB under `~/.recon-ng/workspaces/<name>/`. Remove that directory (or `workspaces remove <name>`) for a clean slate. No target-side state for passive modules.
- **Chain output to:** amass/subfinder (cross-check subdomains), nmap (scan resolved hosts/IPs), httpx (probe live web hosts), theHarvester (simpler email/subdomain harvest), Maltego (import the entities), or export via a reporting module into your pipeline.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Open the interactive console | `recon-ng` |
| Use a specific workspace | `recon-ng -w <workspace>` |
| Run a scripted set of commands headless | `recon-ng -w <ws> -r <file.rc>` |
| Find modules for a task | `marketplace search <keyword>` |
| Install a module | `marketplace install <module/path>` |
| See a module's required keys/deps | `marketplace info <module/path>` |
| Load a module | `modules load <module/path>` |
| Set the target | `options set SOURCE <target>` |
| Execute the loaded module | `run` |
| Add an API key | `keys add <name> <value>` |
| View collected data | `db query SELECT * FROM hosts` |
| Summary of the workspace | `dashboard` |
| Export a report | load `reporting/html` (or csv/json/list) then `run` |

---

## Command-Line Flags

| Flag | Description |
|------|-------------|
| `-w <workspace>` | Start in (and create if needed) this workspace |
| `-r <file>` | Resource file — run its commands non-interactively, line by line |
| `-c <command>` | Run a single console command at startup |
| `--no-check` | Skip the version/update check on launch |
| `--no-analytics` | Disable analytics reporting |
| `--stealth` | Prevent writing the marketplace/analytics network calls (offline-ish) |
| `--accessible` | Accessible output mode (screen-reader friendly) |
| `-v` | Print version |
| `-h` | Help |

> **Non-interactive use requires `-r <file.rc>`.** The Python-3 rewrite (v5+) has no `-m <module>` or `-o SOURCE=<target>` flags — those do not exist on any current build. The CLI only accepts the flags in the table above; module loading and option-setting live inside the console or a resource file (see the resource-file example below). Confirm with `recon-ng -h`.

---

## Console Commands

| Command | Purpose |
|---------|---------|
| `marketplace search [<kw>]` | Search the module marketplace |
| `marketplace info <path>` | Show a module's description, required keys, dependencies |
| `marketplace install <path>` | Install a module (`install all` installs everything) |
| `marketplace refresh` | Refresh the marketplace index |
| `marketplace remove <path>` | Uninstall a module |
| `modules search [<kw>]` | Search installed modules |
| `modules load <path>` | Load a module into context |
| `info` | Show the loaded module's options and metadata |
| `options list` | List the loaded module's options |
| `options set <name> <value>` | Set an option (e.g. `SOURCE`) |
| `options unset <name>` | Clear an option |
| `run` | Execute the loaded module |
| `back` | Unload the current module |
| `workspaces create/list/load/remove <name>` | Manage workspaces |
| `keys list` | List stored API keys |
| `keys add <name> <value>` | Add an API key |
| `keys remove <name>` | Delete an API key |
| `db query <SQL>` | Run SQL against the workspace DB (view/extract data) |
| `db schema` | Show DB tables and columns |
| `db notes` | Show notes attached to records |
| `dashboard` | Summary counts of collected entities and module runs |
| `snapshots` | Save/load DB snapshots |
| `spool start <file>` | Tee console output to a log file |
| `exit` | Leave the console |

---

## Module Categories & Examples

Module paths follow `category/group/name`. Browse with `marketplace search`.

| Category | What it does | Example modules |
|----------|--------------|-----------------|
| `recon/` | Core OSINT collection | `recon/domains-hosts/hackertarget`, `recon/domains-hosts/certificate_transparency`, `recon/hosts-hosts/resolve`, `recon/domains-contacts/whois_pocs`, `recon/profiles-profiles/profiler` |
| `discovery/` | Active discovery / info leaks | `discovery/info_disclosure/interesting_files` |
| `import/` | Bulk-load data into the workspace | `import/csv_file`, `import/list` |
| `exploitation/` | Light exploitation helpers | `exploitation/injection/command_injector` |
| `reporting/` | Export collected data | `reporting/html`, `reporting/csv`, `reporting/json`, `reporting/list` |

**Common SOURCE-driven entity tables:** `domains`, `companies`, `netblocks`, `hosts`, `contacts`, `credentials`, `ports`, `vulnerabilities`, `profiles` (inspect with `db schema`).

---

## Resource File — Headless Automation

A resource file is just console commands, one per line. Run with `recon-ng -w <ws> -r recon.rc`.

```text
# recon.rc — passive domain → hosts workflow
marketplace install recon/domains-hosts/hackertarget
marketplace install recon/domains-hosts/certificate_transparency
modules load recon/domains-hosts/hackertarget
options set SOURCE acme.com
run
modules load recon/domains-hosts/certificate_transparency
options set SOURCE acme.com
run
modules load recon/hosts-hosts/resolve
run
modules load reporting/html
options set FILENAME /tmp/acme_recon.html
options set CREATOR Hannibal
options set CUSTOMER Acme
run
exit
```

---

## Common Commands

```bash
# Launch the interactive console (default workspace)
recon-ng

# Start in a named workspace
recon-ng -w acme

# Run a scripted recon workflow non-interactively
recon-ng -w acme -r recon.rc

# Inside the console: find and install a module
# > marketplace search certificate
# > marketplace install recon/domains-hosts/certificate_transparency

# Inside the console: add an API key for a source
# > keys add shodan_api YOUR_KEY_HERE
# > keys list

# Inside the console: run a single passive module against a domain
# > modules load recon/domains-hosts/hackertarget
# > options set SOURCE acme.com
# > run

# Inside the console: view collected hosts via SQL
# > db query SELECT host, ip_address FROM hosts

# Inside the console: export an HTML report
# > modules load reporting/html
# > options set FILENAME /tmp/acme.html
# > run
```

---

## Caveats

- **Authorization / scope.** Even passive OSINT can be out of scope or legally sensitive (reverse-WHOIS, breach data, active discovery modules). Only collect intelligence on targets you are authorized to assess; `discovery/`, `exploitation/`, and any "resolve"/brute module touch the target directly.
- **API keys gate most value.** The best modules need keys (Shodan, Censys, Hunter, VirusTotal, HaveIBeenPwned, BinaryEdge, etc.). Without them you get a fraction of the data, or errors. Configure keys before relying on results.
- **Modules aren't all preinstalled.** You must `marketplace install` modules first; a fresh install has very few. Some need extra Python dependencies (`marketplace info` shows them).
- **Version split.** The Python-3 v5 rewrite changed the CLI and some commands from 4.x — the current CLI does **not** accept `-m` or `-o SOURCE=`; use `-r <resource_file>` for headless runs. `db query` also replaced some `show` views. Confirm syntax with `recon-ng -h` and `help` in-console.
- **Rate limits.** Hammering source APIs gets you throttled or temporarily blocked — pace multi-module runs.
- **Data is cached per workspace.** Re-running compounds into the same DB and may surface stale rows; use a fresh workspace or `db query`/`snapshots` to manage state.

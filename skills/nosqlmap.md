---
name: nosqlmap
description: Use this skill whenever a task involves NoSQL injection, testing MongoDB or CouchDB for injection, NoSQL database authentication bypass, exploiting `$where`/`$ne`/`$gt` operator injection in a web app, dumping data from a NoSQL backend, finding anonymous/unauthenticated MongoDB or CouchDB instances, NoSQL denial-of-service testing, or any use of nosqlmap. Trigger on phrases like "test for NoSQL injection", "this app uses MongoDB, check for injection", "bypass NoSQL auth", "dump the Mongo database", "find open MongoDB", "exploit a $where injection", or any mention of nosqlmap directly — even if the user doesn't name nosqlmap explicitly but the task is assessing a NoSQL (MongoDB/CouchDB) backend or a web app backed by one.
---

# NoSQLMap

## What It Is

NoSQLMap is a Python tool that automates discovery and exploitation of NoSQL injection (primarily MongoDB, with some CouchDB support) and attacks against exposed NoSQL databases. It can fingerprint a Mongo/Couch instance, bypass authentication via operator injection (`$ne`, `$gt`, `$where`), extract data, and test for anonymous-access misconfigurations.

**Check installed:** `python2 nosqlmap.py --help` (or `nosqlmap --help` if wrapped on PATH)
**No root required** for web-app injection testing. Root/elevated rights may be needed only for low-level network operations (e.g. binding privileged ports for a reverse shell). Note NoSQLMap is an older project — it targets **Python 2** and the legacy Mongo wire protocol; confirm the interpreter and that it speaks your target's MongoDB version.

---

## How It Works

1. **Set options** — you supply the target host/IP, port, web app path/URI, HTTP method, and the parameters to test (interactively via the options menu, or from a saved options file).
2. **Fingerprint** — probes whether the backend is MongoDB/CouchDB and whether it is reachable/anonymous.
3. **Injection testing** — injects NoSQL operators into chosen parameters to detect auth bypass and boolean/`$where` injection.
4. **Exploitation** — on a confirmed injection, enumerates databases/collections and extracts records; can attempt timing-based and DoS payloads.
5. **Reporting** — prints results to the console; valid findings and extracted data are shown inline.

**Default behavior** (`nosqlmap`): launches the interactive, menu-driven interface. You set options first, then pick an attack category. It does not auto-run until a target and attack are configured.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — interactive `nosqlmap` (menu) or `nosqlmap -t <host>` to preset the target host before the menu opens. NoSQLMap is fundamentally menu-driven — the `--attack` flag (where it exists) selects an attack-type *number*, not a hostname. Prefer feeding it a pre-built **options file** or driving it with the documented non-interactive flags; an agent cannot reliably navigate the live menu.
- **Privileges:** none for HTTP injection work. Elevated rights only for reverse-shell/network features.
- **Timeouts:** a single web-app injection test is usually quick (seconds to a couple of minutes); full data extraction over a confirmed injection can run much longer (boolean/`$where` extraction is one-char-at-a-time). Bound long extraction runs at the agent level.
- **Exit codes:** treat a clean termination as success; a Python traceback / connection error on stderr is a failure. Do not assume exit code alone signals "vulnerable" — parse the console output for confirmation lines.
- **Nothing found vs failure:** "no injection found" after a completed test = the parameter is likely not injectable (not a tool failure). A traceback, refused connection, or interpreter error = failure — check Python version (2 vs 3) and Mongo protocol compatibility first.
- **Cleanup:** no persistent target-side state from injection testing. If a backdoor user, reverse shell, or written record was created during exploitation, remove it. Delete any local options/output file when done.
- **Chain output to:** confirmed injectable endpoints → manual exploitation or sqlmap-style follow-up; discovered open Mongo/Couch hosts → nmap/`mongo` client for deeper enumeration; extracted credentials → reuse against other services. Often run after nmap (`-p 27017` MongoDB, `5984` CouchDB) or nikto flags a NoSQL-backed app.

---

## Decision Tree — Pick Your Command

| Goal | Approach |
|------|----------|
| Explore options interactively | `nosqlmap` (set options, then choose attack) |
| Preset the target host before the menu | `nosqlmap -t <host>` |
| Test a web app parameter for NoSQL injection | Options menu → set host/port/URI/parameter → "NoSQL Web App attacks" |
| Attack the database directly | Options menu → "NoSQL DB Access Attacks" |
| Find anonymous/unauthenticated Mongo/Couch | Options menu → "Scan for Anonymous … Access" |
| Switch backend (MongoDB ↔ other) | Options menu → "Change Platform" |
| Reuse a configuration | Save and load an options file rather than re-typing |

> Exact non-interactive flag names vary by build and are not fully documented — `-t <host>` presets the target and `--attack <n>` (where present) picks an attack-type *number*, not a hostname. **Confirm with `nosqlmap --help`** before scripting them. When in doubt, drive it via the interactive menu / an options file.

---

## Attack Categories (Interactive Menu)

The main menu groups functionality. Set options first, then pick a category.

| Menu category | What it does |
|---------------|--------------|
| **Set options** | Configure target host/IP, web port, app path/URI, HTTP method, parameters, local IP/port (for shells), and API keys. Do this first. |
| **NoSQL DB Access Attacks** | Attack the database directly — anonymous access, enumeration, and (where applicable) writing/stealing data on an exposed Mongo/Couch instance. |
| **NoSQL Web App attacks** | Inject NoSQL operators through the web application's parameters to bypass auth and extract data via injection. |
| **Scan for Anonymous Access** | Look for MongoDB/CouchDB instances reachable without authentication. |
| **Change Platform** | Switch the targeted NoSQL platform (default MongoDB). |

---

## What It Tests For

| Technique | Description |
|-----------|-------------|
| Auth bypass via operators | Injects `$ne`, `$gt`, `$in`, etc. to defeat login checks (`username[$ne]=x&password[$ne]=y`). |
| `$where` JavaScript injection | Abuses server-side `$where` evaluation for boolean/timing extraction. |
| Boolean/blind extraction | Recovers data one character at a time from true/false responses. |
| Anonymous DB access | Detects Mongo/Couch instances exposed without credentials. |
| Denial of service | Sends expensive/abusive payloads — **disruptive; authorized targets only**. |

---

## Common Commands

```bash
# Launch the interactive, menu-driven interface (set options, then attack)
nosqlmap

# Preset the target host before the menu opens (fill remaining options interactively)
nosqlmap -t target.local

# Confirm install and discover the exact supported flags for this build
nosqlmap --help

# If invoked via the script directly (older installs are Python 2)
python2 nosqlmap.py

# Typical recon lead-in: find NoSQL ports first, then point NoSQLMap at the host
nmap -p 27017,28017,5984 --open target.local
nosqlmap -t target.local
```

---

## Caveats

- **Authorization required.** Injection testing, data extraction, and DoS payloads are intrusive — only run against systems you own or are explicitly authorized to test.
- **Largely interactive.** NoSQLMap is menu-driven; reliable automation means pre-staging an options file or using only the documented non-interactive flags. Do not assume flags from other tools exist here — **verify with `nosqlmap --help`**.
- **Aging project.** It targets Python 2 and the older MongoDB wire protocol/drivers. Against modern MongoDB (auth-by-default, SCRAM, newer protocol) some attacks may not apply — verify compatibility before trusting "not vulnerable" results.
- **DoS attacks can crash the target.** Never run denial-of-service options against production or shared infrastructure.
- **Verify findings.** Boolean/`$where` extraction can misfire on noisy or rate-limited apps; corroborate an injection manually before reporting it.
- **Clean up artifacts.** Remove any backdoor user, reverse shell, or written database record created during exploitation.

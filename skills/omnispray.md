---
name: omnispray
description: Use this skill whenever a task involves password spraying, cloud account password spraying, Office 365 / Microsoft 365 / Azure AD / Entra ID user enumeration, validating which usernames or email addresses exist in a tenant, low-and-slow credential attacks against a cloud login, testing a single common password across many accounts, or any use of omnispray. Trigger on phrases like "password spray O365", "spray this password list", "enumerate valid users in the tenant", "check which emails are valid", "Azure AD user enumeration", "spray Entra ID without locking accounts", "is this account valid in M365", or any mention of omnispray (or its predecessor o365spray) directly — even if the user doesn't name omnispray explicitly but the task is cloud user enumeration or password spraying.
---

# Omnispray

## What It Is

Omnispray (0xZDH) is a modular Python framework for user enumeration and password spraying, with a strong focus on Office 365 / Microsoft 365 / Azure AD (Entra ID). It separates the workflow into pluggable **modules** (one per endpoint/technique) so you can enumerate valid accounts, then spray a single password across them with built-in lockout-avoidance controls. It is the generalized successor to o365spray.

**Check installed:** `python3 omnispray.py --list-modules` (lists modules if the install is good)
**No root required.** It only makes outbound HTTPS requests to the target's auth endpoints. Install: `git clone https://github.com/0xZDH/Omnispray && pip3 install -r requirements.txt`.

---

## How It Works

1. **Pick a type** — `--type enum` (validate which users exist) or `--type spray` (test a password against users).
2. **Pick a module** — `--module <name>` selects the endpoint/technique (e.g. an O365 Office endpoint for quiet enumeration, ActiveSync/Autodiscover for spraying).
3. **Load identities** — supply usernames/UPNs via `-u` (single) or `-uf` (file). For spray, supply password(s) via `-p` / `-pf`.
4. **Throttle** — `--sleep` and `--jitter` space out spray rounds to stay under cloud lockout thresholds; `--rate` sets concurrency.
5. **Record** — valid users/credentials are written to the `results/` directory and printed as `[+]` lines.

**Default behavior:** Omnispray does nothing until you specify a `--type` and `--module`. Enumeration confirms account existence without authenticating; spraying attempts one password per round across all loaded users.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `python3 omnispray.py --type <enum|spray> --module <name> -uf <users> [options]`.
- **Privileges:** none. Runs as any user.
- **Timeouts:** enumeration of a user list is usually minutes. **Spraying is deliberately slow** — a safe run sleeps ~1 hour between password rounds, so a multi-password campaign spans hours/days by design. Do not impose a short agent timeout that kills a paced spray; instead treat each round as a checkpoint.
- **Exit codes:** treat a clean exit as success; a Python traceback / network error on stderr is a failure. Success of the *attack* is judged by `[+]` lines and the `results/` files, not the exit code.
- **Nothing found vs failure:** an enum/spray that completes with no `[+]` lines = no valid users / no valid creds found (not a failure). A traceback, TLS error, or "module not found" = failure — check the module name with `--list-modules`.
- **Cleanup:** no target-side artifacts you control, **but every attempt writes to the tenant's Azure AD sign-in logs** — this is an audit trail you cannot remove. Locally, clean up the `results/` directory when done.
- **Lockout safety is mandatory:** Azure AD Smart Lockout default threshold is ~10 failed attempts. Spray **one password per round** and wait (default guidance ~1 hour, `--sleep`) between rounds. Never loop many passwords quickly.
- **Chain output to:** valid UPNs from enum → feed into the spray phase (`-uf results/...`); valid credentials → feed into PowerZure / az login / cloud post-exploitation, or MFA-context tools. Often follows OSINT email harvesting (e.g. theHarvester) to build the user list.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| See what modules exist | `python3 omnispray.py --list-modules` |
| Validate which users are real | `--type enum -uf users.txt --module <enum_module>` |
| Spray one password at all users | `--type spray -uf users.txt -p '<pw>' --module <spray_module>` |
| Spray several passwords (paced) | `--type spray -uf users.txt -pf pws.txt --module <spray_module> --sleep <s> --jitter <pct>` |
| Test a single account | `-u user@target.com` instead of `-uf` |
| Stay under Smart Lockout | always add `--sleep <s> --jitter <pct>`, one password per round |
| Reduce noise during enum | use the quieter Office enum module rather than login-based enum |
| Route through a proxy | add `--proxy <url>` |

---

## Core Options

| Flag | Description |
|------|-------------|
| `--type {enum,spray}` | Operation mode: enumerate users, or spray passwords |
| `--module <name>` | Module (endpoint/technique) to use — required |
| `--list-modules` | List available enum and spray modules, then exit |
| `-u <user>` | Single username / UPN / email |
| `-uf <file>` | File of usernames/UPNs, one per line |
| `-p <password>` | Single password to spray |
| `-pf <file>` | File of passwords to spray (paced across rounds) |
| `--sleep <n>` | Delay between spray rounds (use a long delay, e.g. one hour, to avoid lockout) |
| `--jitter <pct>` | Random jitter added to the sleep, to look less mechanical |
| `--rate <n>` | Concurrency / threads per round |
| `--timeout <secs>` | Per-request timeout |
| `--proxy <url>` | Route requests through a proxy |
| `-o <path>` | Output location/prefix (results also land under `results/`) |

> Module names and the exact unit of `--sleep` can vary between versions — **confirm with `python3 omnispray.py --help` and `--list-modules`** before scripting. The project's own examples treat `--sleep 3600` as roughly one hour between rounds.

---

## Common Modules

Module availability depends on your version — always confirm with `--list-modules`. Commonly present O365/Entra modules:

| Module | Type | Notes |
|--------|------|-------|
| `o365_enum_office` | enum | User enumeration via an Office endpoint — quieter, does not submit passwords |
| `o365_spray_activesync` | spray | Spray via the Exchange ActiveSync endpoint |
| `o365_spray_autodiscover` | spray | Spray via the Exchange Autodiscover endpoint |

---

## Output Parsing

- Valid results are written under the `results/` directory (e.g. `results/valid_accounts.txt`) and printed live.
- Watch for `[+] Valid user` (enum) and `[+] Valid credentials` (spray) lines.
- After a spray completes, read `results/valid_accounts.txt` for confirmed `user:password` pairs.

```bash
# Pull confirmed valid users after an enum run
grep '\[+\]' results/*  # quick scan of hits
cat results/valid_accounts.txt
```

---

## Common Commands

```bash
# Confirm install and see available modules
python3 omnispray.py --list-modules

# Enumerate valid O365/Entra users (quiet Office endpoint)
python3 omnispray.py --type enum -uf users.txt --module o365_enum_office

# Single-password spray against validated users
python3 omnispray.py --type spray -uf users.txt -p 'Spring2024!' --module o365_spray_activesync

# Paced spray with one-hour delay + jitter to dodge Smart Lockout
python3 omnispray.py --type spray -uf users.txt -p 'Welcome1!' \
  --module o365_spray_activesync --sleep 3600 --jitter 10

# Test a single account
python3 omnispray.py --type spray -u target@corp.com -p 'Autumn2024!' \
  --module o365_spray_activesync

# Route through Burp/ZAP for inspection
python3 omnispray.py --type enum -uf users.txt --module o365_enum_office --proxy http://127.0.0.1:8080

# Chain: enumerate, then spray only the valid users
python3 omnispray.py --type enum -uf candidates.txt --module o365_enum_office
python3 omnispray.py --type spray -uf results/valid_accounts.txt -p 'Winter2025!' \
  --module o365_spray_activesync --sleep 3600 --jitter 15
```

---

## Caveats

- **Authorization required and creates a permanent audit trail.** Every enum/spray attempt is logged in the tenant's Azure AD sign-in logs — you cannot remove these. Only run with explicit written authorization for the target tenant.
- **Lockout risk is real.** Azure AD Smart Lockout defaults to ~10 failed attempts before locking. Spray **one password per round** with a long `--sleep` (e.g. ~1 hour) plus `--jitter`. Never run a fast multi-password loop — you will lock out real users and alert the blue team.
- **Enumeration is quieter than spraying** but still generates sign-in telemetry; the Office enum module avoids submitting passwords.
- **Module/flag drift.** Module names and the `--sleep` unit vary by version — verify with `--list-modules` and `--help` before relying on them.
- **MFA and conditional access** may make valid credentials non-actionable; "valid creds" does not always mean "access." Plan the follow-on accordingly.
- **Defensive triggers.** Bursts of failed logins, impossible-travel, and known-bad endpoints (ActiveSync/Autodiscover) are commonly monitored — pace and source-IP hygiene matter.

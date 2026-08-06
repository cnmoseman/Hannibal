---
name: gowitness
description: Use this skill whenever a task involves taking screenshots of websites or web services, visually triaging many hosts at once, building a screenshot/recon gallery from a list of URLs or a CIDR range, eyeballing what is running on discovered web ports, spotting login panels / admin interfaces / network-device UIs across a scope, grouping live web hosts by visual similarity, or any use of gowitness. Trigger on phrases like "screenshot these hosts", "take screenshots of the web servers", "visually triage the subdomains", "what do these sites look like", "build a screenshot report", "find login panels across the scope", "screenshot the live web hosts", or any mention of gowitness directly — including when the user wants to eyeball a large list of discovered web targets rather than curl them one by one.

---

# gowitness

## What It Is

gowitness is a fast web-host reconnaissance tool: it visits each target with **headless Chrome/Chromium**, captures a **screenshot**, records the **response code, final URL, and page title**, and can store everything in a **SQLite/JSONL/CSV** database plus serve an **interactive gallery** that groups visually-similar pages via perceptual hashing. It turns a long list of live web hosts into fast visual triage. It is a **single Go binary** — no Selenium, Firefox, geckodriver, or xvfb.

**Check installed:** `gowitness version`
**No root required** for normal use — it makes browser-like HTTP(S) requests. Running as **root** often needs Chrome's no-sandbox mode.

---

## How It Works

1. **Input** — a single URL (`scan single -u`), a file of URLs/hosts (`scan file -f`), a CIDR range (`scan cidr`), or a Nessus export (`scan nessus`).
2. **Render** — each target is loaded in headless Chrome; the page is screenshotted.
3. **Record** — response code, final URL, title, headers, and the screenshot filename are captured (persisted only if a `--write-*` flag is given).
4. **Store** — screenshots go to `--screenshot-path` (default `./screenshots`); metadata to a DB/JSONL/CSV on request.
5. **Report** — `gowitness report server --db-uri …` serves a browsable gallery with perceptual-hash grouping.

**Default behavior** (`gowitness scan file -f hosts.txt`): screenshots every reachable host into `./screenshots/`, writing no metadata unless asked.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `gowitness scan file -f <targets> --screenshot-path <dir> --threads <n>`.
- **Privileges:** none required; it drives headless Chrome. As root you may need a no-sandbox Chrome.
- **It consumes what recon produces:** feed it subdomain/host lists from subfinder/amass/crt.sh or the live-hosts list you build; it's the natural next step after host/port discovery.
- **Output is files, not stdout:** PNGs land flat in `--screenshot-path`, one per reachable URL (slugified name, e.g. `https---example.com.png`). Add `--write-jsonl`/`--write-db` for a machine-readable url→file mapping.
- **Threads:** `--threads` bounds concurrency; per-host render takes a few seconds. Wrap very large scopes with an external timeout.
- **Nothing found vs failure:** an unreachable host produces no PNG; a reachable host may still render a blank/redirect page. A blank screenshot is not a failed scan.
- **Cleanup:** gowitness tidies its own Chrome processes on exit; only the local screenshot dir / DB persists.
- **Chain output to:** login panels → hydra/medusa/manual auth, CMS hits → wpscan/nuclei, interesting server versions → searchsploit/nuclei, device UIs → device-specific checks.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Screenshot one URL | `gowitness scan single -u https://target/ --screenshot-path out` |
| Screenshot a list of hosts | `gowitness scan file -f hosts.txt --screenshot-path out --threads 6` |
| Screenshot a network range | `gowitness scan cidr -c 10.0.0.0/24 --screenshot-path out` |
| Keep a queryable record | add `--write-db` (SQLite) or `--write-jsonl` |
| Browse results interactively | `gowitness report server --db-uri sqlite://gowitness.sqlite3` |
| Route through Burp/ZAP | add `--chrome-proxy http://127.0.0.1:8080` |

---

## Key Options

| Flag | Description |
|------|-------------|
| `scan single -u <url>` | Screenshot one URL |
| `scan file -f <file>` | Input file of URLs/hosts, one per line |
| `scan cidr -c <cidr>` | Screenshot an IP range |
| `--screenshot-path <dir>` / `-s` | Where PNGs are written (default `./screenshots`) |
| `--threads <n>` | Concurrent browser workers |
| `--write-db` | Persist results to SQLite (`gowitness.sqlite3`) |
| `--write-db-uri <uri>` | Custom DB URI (e.g. `sqlite://out.sqlite3`, `postgres://…`) |
| `--write-jsonl` / `--write-csv` | Persist results as JSONL / CSV |
| `--chrome-path <path>` | Use a specific Chrome/Chromium binary |
| `--chrome-proxy <url>` | Route the browser through a proxy |
| `--timeout <s>` | Per-navigation timeout |

> Confirm any uncommon flag with `gowitness scan file -h` on the installed build — v3 subcommands differ from older v2 (`gowitness file …`) syntax.

---

## Output & Parsing

Screenshots are written flat to `--screenshot-path`:

```
out/
├── https---example.com.png
├── http---10.0.0.5-8080.png
└── ...
```

For a machine-readable record, add a `--write-*` flag. With `--write-jsonl`, each line carries the `url`, `final_url`, response code, `title`, and the screenshot `file_name` — the reliable way to map a URL to its PNG:

```python
import json
with open("gowitness.jsonl") as f:
    for line in f:
        rec = json.loads(line)
        print(rec.get("url"), "->", rec.get("file_name"), rec.get("response_code"))
```

> Field/table names can shift between gowitness releases — inspect the JSONL/DB before relying on exact keys.

---

## Common Commands

```bash
# One host
gowitness scan single -u https://target.local/ --screenshot-path out

# A list of live web hosts (e.g. from subfinder/crt.sh)
gowitness scan file -f live_hosts.txt --screenshot-path out --threads 6

# A network range
gowitness scan cidr -c 10.0.0.0/24 --screenshot-path out --threads 8

# Keep a queryable DB, then browse the gallery
gowitness scan file -f hosts.txt --screenshot-path out --write-db
gowitness report server --db-uri sqlite://gowitness.sqlite3   # open http://localhost:7171

# Through Burp for inspection
gowitness scan file -f hosts.txt --screenshot-path out --chrome-proxy http://127.0.0.1:8080
```

---

## Caveats

- **Authorization.** Screenshotting is active — every host is contacted with real requests. Only run against authorized scope.
- **Chrome dependency.** Needs a working Chrome/Chromium (the Kali package pulls it in). Missing/incompatible Chrome is the usual failure — check `gowitness version` and that Chromium is installed.
- **Root needs no-sandbox.** Running as root, headless Chrome typically requires no-sandbox; if runs produce zero PNGs as root, that's the first thing to check.
- **Blank/redirect screenshots.** A bare host may redirect to a login or CDN; a blank capture is not "nothing there."
- **Big scopes are slow and loud.** Many threads against many hosts is noisy and resource-heavy — tune `--threads`/`--timeout` and split very large lists.
- **No default-credential detection.** Unlike EyeWitness, gowitness doesn't flag default creds — it triages visually and fast; follow up per finding (wpscan, nuclei, hydra, searchsploit).
- **It triages, it doesn't exploit.** gowitness tells you *what's there and what it looks like*; chain the right tool per finding.

---

## User-Agent

gowitness drives a real headless **Chromium**, so it already sends that browser's genuine, current User-Agent — no override is needed and Hannibal injects none. If you must pin one, `--user-agent "<ua>"` takes a custom string; use a current real-browser UA (refresh the pool in **Settings → “Pull current browser UAs”**), never a scanner default.

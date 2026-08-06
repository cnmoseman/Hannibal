---
name: searchsploit
description: Use this skill whenever a task involves searching for public exploits, looking up known vulnerabilities for a software/version, finding proof-of-concept code, matching a service banner to an exploit, checking Exploit-DB offline, mapping an nmap result to known CVEs, or any use of searchsploit. Trigger on phrases like "find an exploit for", "is there a public exploit", "search exploit-db", "any known vulns for Apache 2.4", "PoC for this version", "exploit for this CVE", "what can I use against this service", or any mention of searchsploit or exploitdb directly — even if the user doesn't name searchsploit, when the task is locating exploit code for a discovered service/version.
---

# Searchsploit

## What It Is

Searchsploit is the offline command-line search interface to the Exploit-DB archive — it greps a local copy of Exploit-DB (exploits + shellcode + papers) so you can find public exploit code for a specific product/version without internet access. It is the standard "I found a service version, is there an exploit?" lookup tool.

**Check installed:** `searchsploit --help` (or `which searchsploit`)
**No root required** for searching. `-u`/`--update` may need write access to the exploitdb directory (`/usr/share/exploitdb/`), which can require sudo depending on install. Purely local — sends nothing to any target.

---

## How It Works

1. **Local archive** — searchsploit reads the bundled CSV index (`files_exploits.csv`) under the exploitdb install dir; no network calls.
2. **Term matching** — each space-separated term must appear in the title/path; matching is fuzzy by default (e.g. `2.4` matches `2.4.x`). Order does not matter.
3. **Result table** — prints matching exploit titles and their EDB path (e.g. `linux/remote/12345.c`).
4. **Retrieve** — `-p` resolves the full local path, `-m` copies the file into the current dir, `-x` opens it in a pager for review.
5. **Cross-reference** — `--nmap` and `--cve` map external recon directly to exploits.

**Default behavior** (`searchsploit <terms>`): case-insensitive fuzzy AND-search across exploit titles and paths, printing a two-column table (Title | Path). No file is copied or opened unless you ask.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `searchsploit [options] <terms>`. For machine parsing, add `-j` (JSON).
- **Privileges:** none for search. `-u` may require sudo to write the archive.
- **Timeouts:** search is local and near-instant (<2s). `-u` (git/package update) can take 30s–several minutes on first run.
- **Exit codes:** `0` returned on normal completion; do not rely on exit code to mean "results found" — parse the output (or the JSON `RESULTS_EXPLOIT` array) instead.
- **Nothing found vs failure:** an empty results table with exit `0` = no matching exploit, not an error. With `-j`, an empty `"RESULTS_EXPLOIT": []` array confirms nothing matched. A non-existent exploitdb archive prints an error to stderr.
- **Cleanup:** search leaves no state. `-m` copies a file into the CWD — remove it after use if a clean workspace is needed.
- **Reduce noise:** searches like `linux` return thousands of rows. Add version numbers, use `-t` (title only), `-e` (exact), or `--exclude` to keep output parseable.
- **Chain output to:** Metasploit (many EDB exploits have MSF modules), manual compilation/run of the copied PoC, `nmap -sV` (feed its banners back in via `--nmap`), msfvenom for payloads.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Find exploits for a product/version | `searchsploit apache 2.4.49` |
| Title-only match (less noise) | `searchsploit -t struts` |
| Exact phrase match | `searchsploit -e "Apache Struts 2"` |
| Search by CVE | `searchsploit --cve 2021-41773` |
| Cross-reference an nmap scan | `searchsploit --nmap scan.xml` |
| Show full local path to an exploit | `searchsploit -p 50383` |
| Copy an exploit into the current dir | `searchsploit -m 50383` |
| Read/inspect an exploit | `searchsploit -x 50383` |
| Show exploit-db.com URL instead of path | `searchsploit -w openssh 7.2` |
| Machine-readable output | add `-j` |
| Exclude noisy terms | `searchsploit apache --exclude="dos"` |
| Refresh the local archive | `searchsploit -u` |

---

## Options Reference

| Flag | Long form | Description |
|------|-----------|-------------|
| `-c` | `--case` | Case-sensitive search |
| `-e` | `--exact` | Exact match on the full term (no fuzzy split) |
| `-s` | `--strict` | Strict version match — exact version, no super/sub-version creep |
| `-t` | `--title` | Search the exploit **title** only (ignore the path) |
| `-w` | `--www` | Show exploit-db.com URLs instead of local file paths |
| `-p` | `--path` | Print the full local path of a given EDB-ID (and copy it to clipboard if `xclip` present) |
| `-m` | `--mirror` | Copy the exploit file(s) into the current working directory |
| `-x` | `--examine` | Open the exploit in `$PAGER` for review |
| `-j` | `--json` | Output results as JSON (**agent parsing — preferred**) |
| `-o` | `--overflow` | Allow long titles to overflow the column (avoid truncation) |
|  | `--id` | Display the EDB-ID column |
|  | `--cve <CVE>` | Search by CVE number (e.g. `2021-41773`) |
|  | `--nmap <file>` | Auto-search using the service/version data in an nmap `-oX` XML file |
|  | `--exclude="term"` | Remove results containing the term (pipe-separate multiples) |
|  | `--colour` | Disable colour output (useful when piping) |
| `-u` | `--update` | Update the local Exploit-DB archive |
| `-h` | `--help` | Help |

> The EDB-ID is the number in the exploit's path (e.g. `php/webapps/50383.py` → ID `50383`). `-p`, `-m`, and `-x` all take that ID. Confirm any unfamiliar flag with `searchsploit --help`.

---

## Cross-Referencing Recon

```bash
# From an nmap service scan straight to candidate exploits:
nmap -sV -oX scan.xml target.com
searchsploit --nmap scan.xml          # parses banners, searches each

# From a CVE you already have:
searchsploit --cve 2017-0144          # EternalBlue

# From a captured banner string:
searchsploit "vsftpd 2.3.4"
```

---

## Common Commands

```bash
# Basic version lookup
searchsploit openssh 7.2

# Title-only, exclude denial-of-service noise
searchsploit -t apache --exclude="dos|brute"

# Exact match on a product name
searchsploit -e "Microsoft Exchange"

# Search by CVE
searchsploit --cve 2021-41773

# Auto-search from an nmap XML scan
searchsploit --nmap scan.xml

# Inspect an exploit before using it
searchsploit -x 50383

# Copy a PoC into the working dir to edit/run
searchsploit -m 50383

# Show the web URL (to read on exploit-db.com)
searchsploit -w struts2

# JSON output for parsing
searchsploit -j wordpress 5.7

# Update the local archive
searchsploit -u
```

---

## Caveats

- **Authorization first.** Finding an exploit is recon; running it against a system you do not own or have written permission to test is illegal. Searchsploit only searches — you are responsible for what you do with the code.
- **PoCs are not turnkey.** Many Exploit-DB entries need editing (target IP, offsets, LHOST/LPORT, compilation) and some are intentionally broken or contain mistakes — always read the code with `-x` before running it.
- **Stale archive = missed exploits.** Run `searchsploit -u` periodically; a never-updated install misses recent entries.
- **Over-broad terms flood output.** Single generic terms (`linux`, `windows`) return thousands of rows; narrow with versions, `-t`, `-e`, or `--exclude`.
- **Fuzzy matching can mislead.** Default matching is loose; use `-s`/`-e` when you need a precise version, and verify the exploit's stated target matches yours.
- **Cross-check Metasploit.** Many entries have a cleaner, maintained MSF module — check there before hand-running raw C/Python PoCs.

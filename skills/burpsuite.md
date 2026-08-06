---
name: burpsuite
description: Use this skill whenever a task involves intercepting or modifying HTTP/HTTPS traffic, proxying a browser or app through a man-in-the-middle, web application penetration testing, fuzzing request parameters, replaying/tampering web requests, scanning a web app for vulnerabilities, decoding/encoding payloads, analysing session-token randomness, or any use of Burp Suite. Trigger on phrases like "intercept the request", "proxy my browser", "tamper with this parameter", "fuzz this endpoint", "replay the request", "set up a MITM proxy", "scan this web app", "test the login form", or any mention of burp / burpsuite directly — even if the user doesn't name Burp explicitly but the task is interactive web-app testing through a proxy.
---

# Burp Suite

## What It Is

Burp Suite is an integrated web application security testing platform built around an intercepting HTTP/HTTPS proxy. It is primarily a **GUI desktop application** (Java) — the analyst drives Proxy, Repeater, Intruder, Decoder, and (Pro) Scanner interactively, while a subset of capability is automatable via the Burp REST API, command-line/headless launch, and extensions (Montoya/Extender API).

**Check installed:** `burpsuite --version` (or `which burpsuite`; on Kali the launcher is `burpsuite`)
**No root required** — runs as a normal user. It is a **GUI tool**: a desktop/X session is needed for normal use. Headless and REST-driven automation exist but are limited (Pro/Enterprise expose far more than Community).

---

## How It Works

1. **Proxy listener** — Burp listens on `127.0.0.1:8080` by default; you point a browser/app at it.
2. **CA trust** — to read HTTPS, install Burp's CA certificate (export from `http://burp` while proxying) into the browser/OS trust store.
3. **Interception** — requests/responses pause in Proxy → Intercept where you edit them, or pass through while being logged to the HTTP history.
4. **Targeting** — interesting requests are sent to **Repeater** (manual replay), **Intruder** (automated fuzzing/brute-force), **Sequencer** (token analysis), or **Scanner** (Pro, automated vuln detection).
5. **Extensions** — BApp Store / custom extensions (Java/Python/Ruby via Montoya or legacy API) add new tabs, scan checks, and automation.
6. **Output** — findings, logged traffic, and project state are saved to a `.burp` project file or exported (Pro: HTML/XML reports).

**Default behavior** (`burpsuite &`): launches the GUI with a temporary project and the proxy listener on `127.0.0.1:8080`. Nothing is captured until a client is configured to use that proxy.

---

## Agent Integration — Hannibal

- **Invoke (GUI):** `burpsuite &` (background the GUI; needs a display). For Kali, `burpsuite` resolves to the launcher script that sets the Java heap.
- **Invoke (headless/automation):** launch the JAR with options, e.g. `java -jar burpsuite_pro.jar --project-file=engagement.burp --config-file=conf.json --unpause-spider-and-scanner`. Headless requires Java in `PATH`. The **Burp REST API** (Pro/Enterprise) drives scans programmatically once enabled in User options → Misc → REST API.
- **Privileges:** none (user-level). Binding the proxy to a privileged port (<1024) would need root, but the default 8080 does not.
- **Timeouts:** GUI is interactive and long-lived — do not wrap it in a short timeout. Automated/headless scans run minutes to hours depending on scope; bound them via the REST API job, not an OS timeout that kills the JVM.
- **Exit codes:** GUI exit code is not a finding signal. For automation, rely on the REST API scan status/issue list (JSON), not the process exit code.
- **Nothing-found vs failure:** an empty issue list from a completed scan = clean (or out-of-scope), not a crash. A JVM that exits immediately usually means bad heap/`--project-file` path or a license/activation prompt blocking startup.
- **Cleanup:** Burp writes a `.burp` project file and a CA cert in the user config dir; remove the project file for a clean slate. Remember to **untrust/remove the Burp CA** from any browser when finished. The proxy stops when the process exits.
- **Chain output to:** export discovered endpoints/params to `ffuf`/`gobuster` (content discovery), `sqlmap` (`-r` saved request → SQLi), `nuclei` (-l of in-scope hosts), and feed Repeater requests into manual exploitation. Upstream, point `nmap`/`httpx`-discovered web hosts into Burp's target scope.

---

## Decision Tree — Pick Your Command / Tool

| Goal | Where in Burp / Command |
|------|--------------------------|
| Launch the GUI | `burpsuite &` |
| Capture/modify live traffic | Proxy → Intercept (proxy `127.0.0.1:8080`) |
| Read HTTPS | install Burp CA from `http://burp` (export → import to browser) |
| Replay a single request manually | right-click → Send to **Repeater** |
| Fuzz / brute-force a parameter | Send to **Intruder**, set payload positions |
| Automated vuln scan (Pro) | Send to **Scanner** / "Scan" (Dashboard) |
| Test token randomness | Send to **Sequencer** |
| Encode/decode/hash a value | **Decoder** |
| Compare two responses | **Comparer** |
| Add capability | **Extender** → BApp Store |
| Headless / CI scan | `java -jar burpsuite_pro.jar --project-file=... --config-file=...` |
| Programmatic scanning | enable + call the **REST API** (Pro/Enterprise) |
| Save a request for sqlmap/nuclei | right-click → Copy to file / Save item |

---

## Editions — What's Automatable

| Edition | Scanner | REST API | Headless scan | Notes |
|---------|---------|----------|---------------|-------|
| Community | No | No | No | Proxy, Repeater, Intruder (rate-limited), Decoder, Sequencer, Extender. Fine for manual testing. |
| Professional | Yes | Yes | Yes | Full active/passive scanner, unthrottled Intruder, REST API for automation. |
| Enterprise | Yes (CI/CD) | Yes (full) | Yes | Server product for scheduled/scaled scanning. |

---

## Core Tools (Tabs)

| Tool | Purpose |
|------|---------|
| Proxy | Intercept, view, and modify HTTP/HTTPS between client and server; HTTP history log |
| Repeater | Manually edit and resend individual requests; observe responses |
| Intruder | Automated request manipulation — fuzzing, brute-force, enumeration via payload sets |
| Scanner (Pro) | Automated passive + active vulnerability detection |
| Sequencer | Statistical randomness analysis of session tokens/CSRF tokens |
| Decoder | Encode/decode Base64, URL, HTML, ASCII-hex, gzip; hashing |
| Comparer | Word/byte-level diff of two requests or responses |
| Extender | Load BApp Store / custom extensions (Montoya API; Java/Python(Jython)/Ruby) |
| Target | Site map + scope definition that constrains all other tools |

### Intruder attack types
| Type | Behavior |
|------|----------|
| Sniper | One payload set, one position at a time (most common) |
| Battering ram | One payload set placed into all positions simultaneously |
| Pitchfork | Multiple payload sets, parallel (1st with 1st, 2nd with 2nd) |
| Cluster bomb | Multiple payload sets, all combinations (credential spraying) |

---

## Useful Launch / Headless Options

> Exact CLI flags depend on the Burp build; confirm with `java -jar burpsuite_pro.jar --help`. The launcher `burpsuite` wraps these with sane Java heap defaults.

| Option | Description |
|--------|-------------|
| `--project-file=<path>` | Open/create a disk-backed project (required for headless) |
| `--config-file=<path>` | Load a project/user config JSON (scope, scan settings) |
| `--unpause-spider-and-scanner` | Start crawl/scan immediately on launch |
| `--disable-extensions` | Start without loading installed extensions |
| `--user-config-file=<path>` | Separate user-level config |
| `-Xmx<size>` (JVM) | Set max heap, e.g. `-Xmx4g` — Burp is memory-hungry |
| `--diagnostics` | Print environment/diagnostic info |

---

## Common Commands

```bash
# Launch the GUI (default proxy 127.0.0.1:8080)
burpsuite &

# Confirm the version / that it runs
burpsuite --version

# Headless Pro scan against a disk project with a prepared config
java -jar /opt/BurpSuitePro/burpsuite_pro.jar \
  --project-file=engagement.burp \
  --config-file=scan-config.json \
  --unpause-spider-and-scanner

# Give Burp more heap for large scopes
java -Xmx4g -jar burpsuite_pro.jar --project-file=engagement.burp

# Start without extensions (troubleshooting a bad BApp)
burpsuite --disable-extensions &

# --- Configure a browser/CLI client to use the proxy ---
# curl through Burp (with Burp CA trusted, or -k to skip TLS verify)
curl -x http://127.0.0.1:8080 -k https://target.example.com/

# Drive a headless Chromium through Burp for crawling
chromium --proxy-server=127.0.0.1:8080 --ignore-certificate-errors https://target.example.com/

# --- Hand off a captured request to other tools ---
# Save a request from Repeater to a file, then run sqlmap against it
sqlmap -r saved_request.txt --batch

# Feed in-scope hosts to nuclei
nuclei -l in_scope_hosts.txt -o burp_followup.txt
```

---

## Caveats

- **Authorization required.** Only proxy/scan applications you own or are explicitly authorized to test. Active scanning and Intruder send real, potentially destructive traffic (writes, account lockouts, DoS).
- **GUI-first tool.** Most power is interactive; full automation needs Professional/Enterprise (REST API, headless scan, unthrottled Intruder). Community's scanner and API are absent and Intruder is rate-limited.
- **HTTPS needs the Burp CA.** Without installing/trusting Burp's CA in the client, TLS interception fails with certificate errors.
- **Remove the CA afterward.** Leaving Burp's CA trusted in a browser is a lasting MITM risk — untrust it when the engagement ends.
- **Memory-hungry.** Large site maps/scans can exhaust the JVM heap; raise `-Xmx` and use a disk-backed `--project-file` for big engagements.
- **Scope discipline.** Set Target scope before scanning/Intruder so you don't hit out-of-scope or third-party hosts.
- **Extensions run untrusted code.** BApps execute with Burp's privileges — only install trusted extensions on engagement machines.

---
name: xsstrike
description: Use this skill whenever a task involves cross-site scripting (XSS) testing, detecting reflected/DOM/blind XSS, fuzzing URL or POST parameters for script injection, crawling a site to find injectable inputs, context-aware XSS payload generation, WAF fingerprinting/bypass for XSS, or any use of xsstrike. Trigger on phrases like "test for XSS", "find cross-site scripting", "is this parameter injectable", "fuzz this URL for XSS", "check for reflected XSS", "scan the form for script injection", "crawl and test inputs", or any mention of xsstrike directly — even if the user doesn't name xsstrike explicitly but the task is XSS discovery or payload fuzzing against a web parameter.
---

# XSStrike

## What It Is

XSStrike is an advanced cross-site scripting (XSS) detection suite. Instead of throwing a static payload list, it analyzes where input is reflected, fingerprints the response context (HTML, attribute, script, comment), generates context-aware payloads, fuzzes parameters, fingerprints WAFs and attempts bypass, and can crawl a site to discover and test every parameter it finds.

**Check installed:** `xsstrike --help` (Kali wrapper) or `python3 xsstrike.py --help` (from a cloned repo)
**No root required.** It is a Python 3 HTTP client and runs as any user. If installed from source, invoke it via `python3 /path/to/xsstrike.py`; the Kali package provides an `xsstrike` launcher.

---

## How It Works

1. **Parameter discovery** — reads parameters from the supplied URL/POST data, or (with `--crawl`/`--params`) discovers them by spidering the site and mining forms/links.
2. **Reflection check** — sends a probe and finds where the input is reflected in the response.
3. **Context analysis** — classifies each reflection (inside HTML, an attribute, a `<script>` block, a comment, URL, etc.) to know what breaks out of it.
4. **WAF fingerprinting** — detects a WAF and adjusts/encodes payloads to attempt bypass.
5. **Payload generation & fuzzing** — builds a minimal, context-specific payload set (or runs `--fuzzer` to stress a single parameter) and confirms which execute.
6. **Reporting** — prints confirmed vectors with the working payload, efficiency %, and confidence.

**Default behavior** (`xsstrike -u <url>`): tests the parameters present in the given URL for reflected XSS using context-aware payloads. It does **not** crawl, test headers, or do blind XSS unless those flags are added.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `xsstrike -u '<url>' [options]` (single-quote the URL so `?`/`&` survive). From source: `python3 xsstrike.py -u '<url>' [options]`.
- **Privileges:** none. No sudo.
- **Interactive prompt:** XSStrike pauses for confirmation in some flows (e.g. before crawling/fuzzing a large set). Pass `--skip` so it never blocks an agent waiting for keyboard input.
- **Timeouts:** a single-parameter URL test is ~5–30s; `--crawl` over a large site or `--fuzzer` can run many minutes. Bound with `--timeout <sec>` (per request), `-t <threads>`, `-d <delay>`, and an overall subprocess timeout.
- **Exit codes:** treat output text as the source of truth, not the exit code. Confirmed findings print a line containing `Payload:` / `Vulnerable` (and "Efficiency"). No such line = nothing confirmed.
- **Nothing-found vs failure:** "No reflection / parameter is not reflected" or completing with zero confirmed payloads is a valid negative result — the parameter may be safe or DOM-only. A failure is a connection error, an unreachable host, or a Python traceback on stderr.
- **DOM blind spot:** XSStrike's static engine can miss DOM-based XSS that only triggers after browser JS executes. A clean result is not proof of no XSS — corroborate with a browser-driven tool when DOM sinks are suspected.
- **WAF/rate limits:** aggressive fuzzing trips WAFs and rate limits; lower `-t`, add `-d`, and let it use its bypass payloads.
- **Cleanup:** none server-side beyond log entries; no persistent local state besides its own log file if enabled.
- **Chain output to:** a browser/Playwright PoC to validate execution, Burp Suite Repeater/Intruder for manual refinement, dalfox/nuclei for a second opinion, or manual exploitation.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Test one URL's parameters | `xsstrike -u 'http://t/search?q=test'` |
| Test a POST body | `xsstrike -u 'http://t/login' --data 'user=a&pass=b'` |
| Crawl the site and test all inputs | `xsstrike -u 'http://t/' --crawl` |
| Limit crawl depth | add `-l <depth>` |
| Stress one parameter (fuzzer) | `xsstrike -u 'http://t/p?id=1' --fuzzer` |
| Test for blind XSS | add `--blind` |
| Test HTTP headers for XSS | add `--headers` |
| Treat POST data as JSON | add `--json` |
| Inject into the URL path | add `--path` |
| Never prompt (automation) | add `--skip` |
| Skip DOM scanning (faster) | add `--skip-dom` |
| Mine parameters automatically | add `--params` |
| Go slower / quieter (WAF) | `-t 2 -d 1 --timeout 15` |
| Load payloads from a file | `-f payloads.txt` |
| Seed crawler from a list | `--seeds seeds.txt` |

---

## Core Options

| Flag | Description |
|------|-------------|
| `-u`, `--url <url>` | Target URL (include the query string with the parameters to test) |
| `--data <data>` | POST body (e.g. `name=value&...`); switches the request to POST |
| `--json` | Treat the `--data` body as JSON |
| `--path` | Inject payloads into the URL path, not just parameters |
| `--crawl` | Crawl the target and test every discovered parameter |
| `-l`, `--level <n>` | Crawling depth |
| `--seeds <file>` | Load crawl seed URLs from a file |
| `--params` | Mine/guess parameter names to test |
| `--fuzzer` | Fuzz a parameter to study filtering/encoding behavior |
| `--blind` | Inject a blind-XSS payload (needs your out-of-band collector configured in `core/config.py`) |
| `--headers [str]` | Add/test custom HTTP headers (prompts for them if no value given) |
| `--skip-dom` | Skip the DOM XSS scan (faster) |
| `--skip` | Don't prompt for confirmation — run unattended |

## Request Control

| Flag | Description |
|------|-------------|
| `-t`, `--threads <n>` | Number of concurrent threads |
| `-d`, `--delay <sec>` | Delay between requests (rate-limit / politeness) |
| `--timeout <sec>` | Per-request timeout |
| `--proxy` | Route through the proxy configured in `core/config.py` |
| `-e`, `--encode <algo>` | Encode payloads with the named algorithm (confirm supported values with `--help`) |
| `-f`, `--file <file>` | Load payloads from a file instead of generating them |
| `-v`, `--verbose` | Verbose output |
| `--update` | Update XSStrike to the latest version |

> Flag set varies slightly by version/fork. Confirm anything uncertain with `xsstrike --help` before relying on it.

---

## Reflection Contexts (what it adapts to)

| Context | Breakout idea XSStrike targets |
|---------|-------------------------------|
| HTML body | Inject a fresh tag (`<svg/onload=...>`) |
| Tag attribute | Close the attribute/quote, add an event handler |
| `<script>` block | Break out of the JS string/statement |
| HTML comment | Close `-->` then inject a tag |
| URL / href | `javascript:` URI or attribute injection |
| DOM sink | Often missed statically — validate in a browser |

---

## Common Commands

```bash
# Test parameters in a GET URL
xsstrike -u 'http://target/search?q=test'

# Test a POST form body
xsstrike -u 'http://target/login' --data 'username=admin&password=x'

# JSON API parameter
xsstrike -u 'http://target/api/search' --data '{"q":"test"}' --json

# Crawl the whole site and test every input, no prompts
xsstrike -u 'http://target/' --crawl --skip

# Crawl with bounded depth, throttled for a WAF
xsstrike -u 'http://target/' --crawl -l 2 -t 2 -d 1 --timeout 15

# Fuzz a single parameter to study filtering/encoding
xsstrike -u 'http://target/page?id=1' --fuzzer

# Test HTTP headers (e.g. User-Agent, Referer) for reflected XSS
xsstrike -u 'http://target/' --headers

# Blind XSS (collector must be set in core/config.py)
xsstrike -u 'http://target/feedback?msg=hi' --blind --skip

# Inject into the URL path instead of a query parameter
xsstrike -u 'http://target/profile/123' --path

# From a source checkout instead of the Kali wrapper
python3 xsstrike.py -u 'http://target/search?q=test' --skip
```

---

## Caveats

- **Authorization.** Only fuzz applications you own or are explicitly authorized to test. XSS fuzzing sends many crafted requests and can submit forms, create records, or trip alerts.
- **DOM XSS is a blind spot.** The static engine cannot execute page JavaScript, so DOM-based sinks may be missed. A clean XSStrike run is not proof of "no XSS" — validate suspected DOM sinks in a real browser.
- **WAFs cause false negatives.** A blocking WAF can make a genuinely vulnerable parameter look safe. Watch for WAF-detection messages, slow down (`-d`, low `-t`), and let bypass payloads run.
- **Reflection ≠ exploitable.** A reflected probe with correct encoding/CSP may not be exploitable; confirm the reported payload actually executes before reporting it.
- **Blind XSS needs setup.** `--blind` only works if your out-of-band collector URL is configured in `core/config.py`; otherwise it injects but you never see callbacks.
- **Side effects.** `--crawl` and form testing can submit data and mutate state — avoid on production or get explicit sign-off.
- **It will prompt without `--skip`.** In automation, always pass `--skip` or it can hang waiting for input.
- **Invocation differs by install.** Kali ships an `xsstrike` launcher; a git clone runs as `python3 xsstrike.py`. Use whichever is present.

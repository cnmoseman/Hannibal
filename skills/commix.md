---
name: commix
description: Use this skill whenever a task involves command injection, OS command execution through a web app, exploiting a vulnerable parameter that runs shell commands, testing ping/lookup/diagnostic web forms, getting a shell from a web input, "command injection", "RCE via web parameter", "inject a command", "os-shell", "exploit this web form", or any use of commix. Trigger on phrases like "test for command injection", "can I run commands through this URL", "exploit the ip parameter", "get a shell from this web app", "this form runs ping", or any mention of commix directly — even if the user doesn't name commix, when the task is detecting or exploiting OS command injection in a web target.
---

# Commix

## What It Is

Commix (COMMand Injection eXploiter) automatically detects and exploits OS command-injection vulnerabilities in web applications — across GET/POST parameters, HTTP headers, and cookies — and can turn a confirmed injection into a single command run or a full interactive shell.

**Check installed:** `commix --version`
**No root required.** Commix is an HTTP client; it runs as any user. Only the *payloads* it delivers execute on the remote target (with that web service's privileges). Root is irrelevant to commix itself.

---

## How It Works

1. **Parameter parsing** — reads the target URL, POST body, headers, and cookies to find candidate injection points.
2. **Heuristic test** — injects benign separators/operators (`;`, `|`, `&&`, backticks, `$()`) and watches the response.
3. **Technique probing** — tries each injection technique (results-based, time-based blind, file-based) until one confirms code execution.
4. **Confirmation** — proves execution (e.g. echoes a token, measures induced delay, or writes/reads a temp file).
5. **Exploitation** — on confirmation, runs `--os-cmd`, drops into `--os-shell`, or escalates to a meterpreter/reverse shell.
6. **Output** — prints the injectable parameter, technique, and any command results; optionally logs the session.

**Default behavior** (`commix --url=<url>`): tests every parameter it can see with all techniques at the default level, stops at the first confirmed injection, and reports it without executing further commands unless you ask (`--os-cmd`/`--os-shell`).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `commix --url='<url>' [options]`. Always single-quote URLs (they contain `?`, `&`, `=`).
- **Non-interactive:** `--os-shell` is interactive and will hang an agent. Prefer `--os-cmd='<cmd>'` for a single deterministic command, or `--batch` to auto-accept all prompts.
- **Privileges:** none needed locally. Injected commands run with the remote web service account's rights.
- **Timeouts:** quick single-param test ~10–60s; time-based blind detection is slow (each probe waits the induced delay) — budget 2–10 min and raise with `--timeout`/`--time-sec` awareness.
- **Exit codes:** `0` on normal completion (whether or not a vuln was found); non-zero on usage/connection errors. Do not infer "vulnerable" from exit code — parse the output.
- **Nothing-found vs failure:** "all tested parameters … do not appear to be injectable" = clean target, not a tool error. A connection/timeout/HTTP error is a failure — check stderr and the target's reachability.
- **Cleanup:** file-based technique writes a temp file in the web root on the target; commix attempts to remove it but verify and delete manually if a shell was used. Sessions are cached under `~/.local/share/commix/` (use `--flush-session` for a clean re-test).
- **Chain output to:** confirmed RCE feeds into manual post-exploitation, a Metasploit reverse shell (`--msf-path`), netcat listener, or credential dumping. Discover the injectable endpoint first with nikto/dirb/ffuf or a proxy.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Test a GET parameter | `commix --url='http://t/page?id=1'` |
| Test a POST parameter | `commix --url='http://t/' --data='ip=127.0.0.1&submit=ping'` |
| Run one command on confirmed injection | `--os-cmd='id'` |
| Interactive shell (manual use only) | `--os-shell` |
| Fully unattended (auto-answer prompts) | `--batch` |
| Inject through a cookie | `--cookie='SESSION=...' -p SESSION` |
| Inject through a header | `--headers='X-Forwarded-For: 127.0.0.1'` |
| Force a specific technique | `--technique=t` (time-based blind) |
| Evade WAF / blend in | `--random-agent` and/or `--tamper=<scripts>` |
| Authenticated target | `--cookie=...` or `--auth-type basic --auth-cred user:pass` |
| Re-test cleanly | `--flush-session` |
| Mark which param to test | `-p <param>` |

---

## Targeting & Request Options

| Flag | Description |
|------|-------------|
| `--url=<url>` | Target URL with the parameter(s) to test |
| `-u <url>` | Short form of `--url` |
| `--data=<data>` | POST body (forces a POST request) |
| `-p <param>` | Test only this parameter |
| `--cookie=<cookie>` | Cookie header string |
| `--headers=<headers>` | Extra headers (newline-separated) |
| `--host=<host>` / `--referer=<ref>` / `--user-agent=<ua>` | Set those specific headers |
| `--random-agent` | Use a random User-Agent each run |
| `-m <file>` | Load a full raw HTTP request from a file (`--bulk` style) |
| `--proxy=<proxy>` | Route through an HTTP proxy (e.g. Burp at `http://127.0.0.1:8080`) |
| `--auth-type <type>` | `basic`, `digest`, `bearer` |
| `--auth-cred <user:pass>` | Credentials for `--auth-type` |

---

## Injection Techniques

Commix groups techniques into two families; select with `--technique=<letters>` (combine letters).

| Letter | Technique | Notes |
|--------|-----------|-------|
| `c` | Classic / results-based | Command output returned in the HTTP response. Fastest, clearest confirmation. |
| `e` | Eval-based | Injection inside a server-side `eval()`-style context. |
| `t` | Time-based blind | No output; confirmed by induced delay. Slow but works when responses are silent. |
| `f` | File-based | Writes output to a file in the web root, then reads it back. Leaves an artifact. |

> `--technique=ctf` enables classic + time-based + file-based. Default tries the full set. Tune the time-based threshold with `--time-sec=<n>` if the network is laggy.

---

## Exploitation / Post-Injection

| Flag | Description |
|------|-------------|
| `--os-cmd=<cmd>` | Run a single OS command and print the result (non-interactive — agent-safe) |
| `--os-shell` | Drop into a pseudo-interactive command shell (interactive — avoid in automation) |
| `--shellshock` | Test/exploit the Shellshock (CVE-2014-6271) CGI vector |
| `--msf-path=<path>` | Path to Metasploit for spawning a meterpreter/reverse shell |
| `--web-root=<path>` | Web server document root (helps file-based technique place its file) |
| `--alter-shell` | Use an alternative (often Python-based) shell payload |

---

## Detection Tuning & Evasion

| Flag | Description |
|------|-------------|
| `--level=<1-3>` | How many injection points to test (3 = also headers/cookies) |
| `--skip-calc` | Skip recalculating the time-based threshold |
| `--tamper=<scripts>` | Comma-separated tamper scripts to mutate payloads past filters/WAF |
| `--prefix=<str>` / `--suffix=<str>` | Wrap payloads with a fixed prefix/suffix to fit the injection context |
| `--maxlen=<n>` | Cap shell output length per request |
| `--batch` | Never prompt — take default answers (unattended runs) |
| `--flush-session` | Clear cached results for the target before testing |
| `--timeout=<sec>` | Per-request connection timeout |
| `--retries=<n>` | Retries on a failed request |

---

## Common Commands

```bash
# Test a GET parameter for command injection
commix --url='http://example.com/page?id=1'

# Test a POST parameter (e.g. a "ping" diagnostic form)
commix --url='http://target/' --data='ip=127.0.0.1&submit=ping'

# Unattended, agent-safe: confirm injection and run one command
commix --url='http://target/?input=1' --batch --os-cmd='id'

# Inject through a specific parameter only
commix --url='http://target/?a=1&b=2' -p b --batch

# Test a cookie value for injection (level 3 reaches cookies/headers)
commix --url='http://target/' --cookie='SESSION=abc' -p SESSION --level=3

# Header injection (X-Forwarded-For)
commix --url='http://target/' --headers='X-Forwarded-For: 127.0.0.1' --level=3

# Force time-based blind when responses show no output
commix --url='http://target/?id=1' --technique=t --time-sec=5 --batch

# Evade weak filtering: random UA + tamper scripts
commix --url='http://target/?id=1' --random-agent --tamper=space2ifs --batch

# Route through Burp for inspection
commix --url='http://target/?id=1' --proxy='http://127.0.0.1:8080'

# Authenticated target via cookie
commix --url='http://target/admin?q=1' --cookie='auth=token' --batch

# Re-test from a clean slate
commix --url='http://target/?id=1' --flush-session --batch

# Confirm exact flags on the installed build
commix --help
```

---

## Caveats

- **Authorization is mandatory.** Command injection executes arbitrary OS commands on someone else's server — only run commix against systems you own or have explicit written permission to test. It is high-impact and high-noise.
- **`--os-shell` is interactive** and will block an autonomous agent. Use `--os-cmd` + `--batch` for automation.
- **Time-based blind is slow** by design (each test waits the induced delay) and is sensitive to network jitter — tune `--time-sec`.
- **File-based technique leaves an artifact** in the web root; verify removal.
- **Confirm before exploiting.** Run detection first; only escalate to `--os-cmd`/`--os-shell` after injection is confirmed to avoid needless noise and damage.
- **WAFs and input filters** can block default payloads — adjust `--prefix`/`--suffix`, `--technique`, and `--tamper`. If a flag is uncertain, confirm with `commix --help`.
- **Cached sessions** can mask changes between runs — use `--flush-session` when re-testing a target you have modified.

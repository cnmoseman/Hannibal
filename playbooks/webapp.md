# Web App Test — Autonomous Engagement Playbook

Methodology: OWASP Web Security Testing Guide (WSTG) v4.2, adapted to the local tool kit.
Hannibal follows this as the guide for engagement **{{engagement_name}}**.

## Engagement
- Type: Web Application Security Test
- Objectives / ROE: {{objectives}}
- Intensity: {{intensity}}   |   Max duration: {{max_minutes}} min   |   Stop on first critical: {{stop_on_critical}}
- Login URL: {{login_url}}

## Scope — HARD BOUNDARY (never touch anything outside this)
In scope:
{{in_scope}}

Out of scope:
{{out_of_scope}}

Primary target: {{primary_target}}

## Credentials & Wordlists
Provided credentials:
{{credentials}}
Username wordlist: {{username_wordlist}}
Password wordlist: {{password_wordlist}}

## Rules of Engagement
- Act ONLY against in-scope hosts/URLs. Treat out-of-scope as forbidden.
- Honor the intensity setting: `passive`/`safe` → no exploitation, no brute force, no payload submission that alters data; `normal` → standard active testing; `aggressive` → exploitation + auth brute force permitted.
- Respect the time budget ({{max_minutes}} min). If `stop_on_critical` is set, halt and report on the first Critical finding.
- Never run destructive payloads (DROP, rm, shutdown), never exfiltrate real user data, throttle auth attempts to avoid lockout.

---

## Methodology

### Phase 1 — Recon & Fingerprinting
Objective: map the application surface and identify the stack.
Tools: whatweb, nmap, wpscan (if WordPress), amass/sublist3r (only if subdomains are in scope).
Techniques: technology fingerprinting, TLS/header inspection, subdomain discovery for in-scope wildcards.
Commands:
- `whatweb {{primary_target}}`
- `nmap -sV -p 80,443,8080,8443 --script http-headers,ssl-cert,ssl-enum-ciphers {{primary_target}}`
- `wpscan --url {{primary_target}} --enumerate vp,vt,u` (only if WordPress detected)
ATT&CK: T1595.002 (Vulnerability Scanning), T1592 (Gather Victim Host Info).

### Phase 2 — Content & Endpoint Discovery
Objective: enumerate directories, files, parameters, and hidden endpoints.
Tools: gobuster, ffuf, feroxbuster, dirb, nikto.
Techniques: directory/file brute-force, recursive discovery, vhost discovery, identify entry points and parameters.
Commands:
- `gobuster dir -u {{primary_target}} -w /usr/share/wordlists/dirb/common.txt -x php,txt,bak,old`
- `ffuf -u {{primary_target}}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -mc 200,301,302,401,403`
- `feroxbuster -u {{primary_target}} -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -d 2 -C 404,403` (recursive)
- `nikto -h {{primary_target}}`
ATT&CK: T1595.003 (Wordlist Scanning).

### Phase 3 — Configuration & TLS
Objective: find misconfig, weak TLS, exposed admin/default files, dangerous HTTP methods.
Tools: nmap (ssl + http scripts), nikto, whatweb.
Techniques: cipher audit, security-header review, default-file checks, HTTP verb tampering.
Commands:
- `nmap -p 443 --script ssl-enum-ciphers,ssl-heartbleed {{primary_target}}`
- `nmap -p 80,443 --script http-methods --script-args http-methods.test-all {{primary_target}}`
ATT&CK: T1590 (Gather Victim Network Info).

### Phase 4 — Authentication
Objective: test login security; use provided creds, else spray/brute with wordlists.
Tools: hydra, wpscan (WP login), the provided wordlists.
Techniques: default-credential check, password spraying, lockout/rate-limit testing, MFA presence, password-reset flaws.
Commands (only at `normal`/`aggressive` intensity):
- `hydra -L {{username_wordlist}} -P {{password_wordlist}} {{login_host}} http-post-form "{{login_path}}:user=^USER^&pass=^PASS^:F=incorrect" -t 4`
- WordPress: `wpscan --url {{primary_target}} --usernames {{username_wordlist}} --passwords {{password_wordlist}} --max-threads 5`
Notes: throttle (`-t 4`), watch for lockout, prefer provided credentials before brute force.
ATT&CK: T1110.001 (Password Guessing), T1110.003 (Password Spraying), T1078 (Valid Accounts).

### Phase 5 — Session Management
Objective: assess cookies/tokens and CSRF.
Techniques: cookie flag review (HttpOnly/Secure/SameSite), token entropy, session fixation, CSRF token presence/validation. Use an authenticated session from Phase 4 where available.
Tools: zaproxy/burpsuite (proxy + analysis), manual curl.
ATT&CK: T1539 (Steal Web Session Cookie).

### Phase 6 — Authorization
Objective: find broken access control.
Techniques: IDOR (object-ID tampering), forced browsing to privileged paths, horizontal/vertical privilege escalation, path traversal.
Tools: ffuf/wfuzz (ID enumeration), manual with authenticated cookies.
Commands:
- `wfuzz -c -z range,1-500 -b "session=<cookie>" {{primary_target}}/account?id=FUZZ`
ATT&CK: T1190 (Exploit Public-Facing App).

### Phase 7 — Input Validation (the high-value bugs)
Objective: injection and XSS.
Tools: sqlmap, xsstrike, commix, nuclei, wfuzz.
Techniques: SQLi, XSS (reflected/stored/DOM), command injection, SSTI, file-upload abuse, XXE.
Commands (exploitation gated to `normal`/`aggressive`):
- `sqlmap -u "{{primary_target}}/page?id=1" --batch --level 3 --risk 2 --dbs` (add `--cookie` for authenticated)
- `xsstrike -u "{{primary_target}}/search?q=test" --crawl`
- `commix -u "{{primary_target}}/ping?host=127.0.0.1" --batch`
- `nuclei -u {{primary_target}} -severity critical,high,medium`
ATT&CK: T1190, T1059 (Command/Scripting Interpreter).

### Phase 8 — Client-Side & API
Objective: DOM XSS, CORS misconfig, exposed API endpoints/keys, JWT flaws.
Tools: nuclei (cors/exposures templates), manual review, ffuf for API paths.
ATT&CK: T1190, T1552.001 (Credentials in Files).

---

## Reporting
Produce a findings report: Title, Severity (CVSS), OWASP WSTG / CWE reference, affected URL, evidence (request/response), impact, and remediation. Include an executive summary and order findings by severity. Map each to its ATT&CK technique ID.
Suggested kit: the Report tab / reporting agent.

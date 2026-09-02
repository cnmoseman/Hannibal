---
name: sslyze
description: Use this skill whenever a task involves a thorough TLS/SSL security analysis of a host — testing protocol and cipher support, validating the certificate chain and trust, and checking for known TLS vulnerabilities and misconfigurations (Heartbleed, ROBOT, insecure renegotiation, weak Diffie-Hellman, session resumption) — especially when structured JSON output is needed for parsing. Trigger on phrases like "deep TLS analysis", "check for Heartbleed/ROBOT", "validate the certificate chain", "test TLS misconfigurations", "sslyze json", or any mention of sslyze directly — even if unnamed, when the task is a rigorous, parseable TLS posture assessment beyond a simple cipher list.
---

# SSLyze

## What It Is

SSLyze is a thorough TLS/SSL analyzer. Beyond enumerating protocols and ciphers, it validates the certificate chain against trust stores and runs targeted checks for known TLS vulnerabilities and misconfigurations — Heartbleed, ROBOT, insecure renegotiation, weak Diffie-Hellman, session resumption, downgrade protections. It emits structured JSON, which makes it the parseable complement to sslscan and to Hannibal's native `src/osint/tls_posture.py`.

**Check installed:** `sslyze --help`
**No root required.** It opens TLS connections and runs handshake probes — active but read-only at the application layer.

---

## How It Works

1. **Connectivity** — resolves and connects to the target `host:port`.
2. **Scan commands** — runs a battery of independent checks (per-protocol cipher suites, certificate_info, heartbleed, robot, renegotiation, resumption, elliptic-curves, …).
3. **Certificate validation** — builds and verifies the chain against Mozilla/OS trust stores; reports validity and hostname match.
4. **Report** — prints a console summary and, with `--json_out`, writes a structured JSON document keyed by scan command.

**Default behavior** (`sslyze host:443`): runs the standard scan set and prints a console report.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `sslyze <host:port> --json_out out.json` for a parseable result.
- **Privileges:** none.
- **Active:** connects to the target; visible in logs. Keep behind engagement authorization.
- **Findings:** weak/legacy protocols, expired or untrusted certificates, hostname mismatch, and known-vuln hits (Heartbleed/ROBOT). A `--json_out` parser can later promote these into the tls/exposure finding category.
- **Chain from:** run after host/port discovery finds TLS services; use alongside sslscan (quick cipher table) for a fuller picture.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Full analysis, JSON for parsing | `sslyze example.com:443 --json_out out.json` |
| Quick console report | `sslyze example.com:443` |
| Certificate chain/trust only | `sslyze example.com:443 --certinfo` |
| A STARTTLS service | `sslyze --starttls=smtp mail.example.com:25` |
| Multiple hosts | `sslyze host1:443 host2:443 --json_out out.json` |

---

## ATT&CK

- **T1040** — Network Sniffing (weak or broken TLS enables interception)
- **T1557** — Adversary-in-the-Middle (exploitable TLS flaws enable on-path attacks)

---

## Caveats

- **Authorization required** — it actively probes the target.
- Some checks (Heartbleed, ROBOT) are exploit-adjacent probes; confirm they are in scope before running against fragile production services.
- A "vulnerable" verdict warrants manual confirmation before it drives remediation or exploitation.

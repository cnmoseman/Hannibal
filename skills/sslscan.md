---
name: sslscan
description: Use this skill whenever a task involves auditing a host's TLS/SSL configuration — enumerating supported protocol versions (SSLv2, SSLv3, TLS 1.0/1.1/1.2/1.3), listing cipher suites and their strength, checking key exchange and certificate details, or flagging weak/deprecated crypto on a HTTPS or other TLS service. Trigger on phrases like "check the SSL config", "what TLS versions does this support", "scan cipher suites", "is TLS 1.0 enabled", "test the certificate", "SSL scan", or any mention of sslscan directly — even if the user doesn't name sslscan, when the task is fingerprinting a TLS endpoint's protocols and ciphers.
---

# sslscan

## What It Is

sslscan is a fast TLS/SSL configuration scanner. Given a `host:port`, it enumerates the protocol versions the server accepts (SSLv2/v3, TLS 1.0–1.3), the cipher suites offered and their bit strength, key-exchange parameters, and the presented certificate (subject, issuer, validity). It highlights weak or deprecated crypto so you can spot downgrade/interception exposure. It complements Hannibal's native `src/osint/tls_posture.py`.

**Check installed:** `sslscan --version`
**No root required.** It negotiates TLS handshakes with the target — active but read-only (no application data sent).

---

## How It Works

1. **Connect** — opens TCP to the target `host:port` (default 443).
2. **Protocol probes** — attempts handshakes across each protocol version to see which are accepted.
3. **Cipher enumeration** — walks the cipher list per protocol, recording accepted/rejected and bit strength.
4. **Certificate** — retrieves and prints the certificate chain details.
5. **Report** — prints a per-protocol/per-cipher table plus certificate info to stdout.

**Default behavior** (`sslscan host:443`): full protocol + cipher enumeration with a colorized table.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `sslscan <host:port>` (add `--no-colour` for clean, parseable text).
- **Privileges:** none.
- **Active:** connects to the target; visible in server logs. Keep behind engagement authorization.
- **Findings:** weak protocols (SSLv2/v3, TLS 1.0/1.1), low-bit or deprecated ciphers, expired/self-signed certs. A `--xml` parser can later fold these into the tls/exposure category.
- **Chain from:** run after host/port discovery (nmap/masscan) identifies TLS services.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Full TLS audit of a host | `sslscan example.com:443` |
| Clean text for parsing | `sslscan --no-colour example.com:443` |
| A non-443 TLS service | `sslscan mail.example.com:993` |
| STARTTLS service | `sslscan --starttls-smtp mail.example.com:25` |

---

## ATT&CK

- **T1040** — Network Sniffing (weak/deprecated TLS enables downgrade and traffic interception)
- **T1557** — Adversary-in-the-Middle (broken TLS makes on-path attacks feasible)

---

## Caveats

- **Authorization required** — it actively connects to the target.
- Results depend on the linked OpenSSL build; very old protocols (SSLv2) may not be testable if the local library dropped them.
- Weak-cipher findings are configuration issues to report, not direct exploits — pair with a broader analyzer (sslyze) for vuln-level checks (Heartbleed, ROBOT).

---
name: offensive-tls-attacks
description: 'Audits and exploits TLS/SSL implementations and deployment misconfigurations
  across network services and mobile applications. Covers protocol downgrade attacks
  (POODLE CVE-2014-3566 against SSLv3 CBC, DROWN CVE-2016-0800 cross-protocol via SSLv2,
  FREAK CVE-2015-0204 export-cipher RSA), compression oracles (CRIME at TLS layer,
  BREACH at HTTP layer), Heartbleed CVE-2014-0160 memory disclosure, certificate validation
  bypass and pinning bypass (Frida/Objection for mobile interception), HSTS stripping,
  TLS 1.3 0-RTT replay against non-idempotent endpoints, and mTLS authentication weaknesses.
  Primary tooling: testssl.sh, sslyze, sslscan, tlsx, Frida, Objection. Use when auditing
  a target TLS stack, planning a downgrade or interception path, or validating certificate
  handling in web/mobile applications. Activates for TLS audit, SSL scan, certificate
  pinning bypass, POODLE, DROWN, Heartbleed, HSTS bypass, testssl, sslyze, and 0-RTT replay.

  '
domain: cybersecurity
subdomain: cryptography
tags:
- TLS
- SSL
- certificate-pinning
- downgrade
- Heartbleed
- POODLE
- DROWN
- testssl
- ATT&CK-T1557
- ATT&CK-T1040
- ATT&CK-T1190
version: 1.0.0
author: 'Kai Aizen (SnailSploit/Claude-Red, MIT) — re-authored for Hannibal'
license: MIT
mitre_attack:
- T1557
- T1040
- T1190
- T1553.004
related_skills:
- offensive-crypto-attacks
- offensive-network-attacks
- offensive-mobile
---
# Offensive: TLS/SSL Attacks

## When to Use

Use this skill when a target exposes TLS-protected services and you need to determine whether
the transport layer itself is exploitable -- either through protocol-level cryptographic
weaknesses, implementation bugs (Heartbleed), deployment misconfigurations (deprecated
protocols, weak ciphers, missing HSTS), or certificate handling failures in web and mobile
applications. TLS is the most common trust boundary on the network; a break here gives you
plaintext or credential access without touching application logic.

High-value targets:
- **Legacy infrastructure** still serving SSLv3/TLS 1.0 (POODLE, BEAST territory).
- **Shared-key hosts** where one SSLv2-capable server exposes all via DROWN.
- **Mobile apps** with certificate pinning that blocks proxy interception.
- **APIs accepting 0-RTT** for state-changing operations (replay surface).

**Authorization:** TLS scanning is generally low-impact, but active downgrade attacks and
MITM interception require explicit written scope covering the target hosts and any
client-side manipulation (e.g., deauth for Wi-Fi MITM chains).

## Prerequisites

- `testssl.sh` (primary scanner -- bash + OpenSSL, no deps).
- `sslyze`, `sslscan`, `tlsx` (supplementary / bulk scanning).
- `nmap` with `ssl-enum-ciphers` and `ssl-heartbleed` scripts.
- Frida + Objection (mobile certificate pinning bypass).
- `openssl` CLI (manual protocol/cipher probing, 0-RTT testing).
- A proxy (Burp Suite / mitmproxy) for interception after pinning bypass.

## The Protocol Gate (read first -- non-negotiable)

**A deprecated protocol in a scan report is not an exploitable finding by itself.** This is
the grounding discipline for TLS work: you must demonstrate *impact*, not just configuration
drift.

**NOT an attack result:**
- SSLv3/TLS 1.0 listed as supported -- that is a compliance gap, not a recovered plaintext.
- A weak cipher suite accepted -- report it, but do not call it "cracked."
- Heartbleed *detected* via banner/version -- test it; backported patches exist.
- Missing HSTS header alone -- without a demonstrated stripping/downgrade path.

**IS an attack result:**
- Plaintext recovered via a compression oracle (CRIME/BREACH) or padding oracle (POODLE).
- Process memory leaked via a confirmed Heartbleed read (show the hex dump with secrets).
- A mobile app's pinning defeated and credentials intercepted through a proxy.
- A replayed 0-RTT request that executed a duplicate state-changing operation.
- A client successfully stripped from HTTPS to HTTP via HSTS absence on first visit.

## Workflow

### Step 1 -- Comprehensive TLS enumeration
```bash
# Full scan: protocols, ciphers, vulnerabilities, certificate chain
testssl.sh --jsonfile results.json --htmlfile results.html \
  --ip one --sneaky --warnings batch target.com:443

# Quick protocol + cipher check only
testssl.sh --protocols --ciphers target.com:443

# Targeted vulnerability checks
testssl.sh --heartbleed --ccs-injection --ticketbleed \
  --robot --poodle --beast --crime --breach --drown --freak \
  --logjam --sweet32 target.com:443
```
```bash
# Bulk scan with tlsx (fast, many hosts)
cat hosts.txt | tlsx -p 443,8443,9443 -json -o tls_results.json
cat hosts.txt | tlsx -tls-version tls10    # Find hosts still accepting TLS 1.0
cat hosts.txt | tlsx -expired -self-signed -mismatched  # Certificate issues
```

### Step 2 -- Protocol downgrade attacks
**POODLE (SSLv3 CBC):** The receiver does not verify padding byte values, allowing one byte
of plaintext recovery per ~256 requests.
```bash
testssl.sh --poodle target.com:443
openssl s_client -ssl3 -connect target.com:443   # Confirm SSLv3 negotiation
```
**DROWN (SSLv2 cross-protocol):** Any server sharing the same RSA key that supports SSLv2
exposes all TLS sessions to decryption.
```bash
testssl.sh --drown target.com:443
# Check for key reuse: extract modulus hash and compare across hosts
openssl s_client -connect target.com:443 </dev/null 2>/dev/null | \
  openssl x509 -noout -modulus | md5sum
```
**FREAK (export ciphers):** Forces 512-bit RSA key exchange, factorable in hours.
```bash
testssl.sh --freak target.com:443
openssl s_client -cipher EXPORT -connect target.com:443
```

### Step 3 -- Compression oracles (CRIME / BREACH)
```bash
# CRIME: TLS-level compression (rare now, but check)
testssl.sh --crime target.com:443
openssl s_client -connect target.com:443 | grep -i compression

# BREACH: HTTP-level gzip + reflected input + secret in response body
curl -sI -H "Accept-Encoding: gzip, deflate" https://target.com/ | \
  grep -i content-encoding
```
BREACH is far more common than CRIME. The preconditions: HTTP compression enabled, a secret
(CSRF token, session ID) in the response body, and attacker-controlled text reflected in the
same response. Measure compressed response length changes to recover the secret byte by byte.

### Step 4 -- Heartbleed (CVE-2014-0160)
```bash
testssl.sh --heartbleed target.com:443
nmap -p 443 --script ssl-heartbleed target.com
sslyze --heartbleed target.com
```
A malformed heartbeat request causes OpenSSL 1.0.1-1.0.1f to return up to 64 KB of process
memory per request. Repeated requests may expose private keys, session tokens, credentials.

### Step 5 -- Certificate pinning bypass (mobile)
```bash
# Objection: automated bypass for common pinning libraries
objection -g com.target.app explore
# Inside REPL:
android sslpinning disable   # Android
ios sslpinning disable       # iOS

# Frida: custom bypass for OkHttp / TrustManager / WebView
frida -U -f com.target.app --codeshare pcipolloni/universal-android-ssl-pinning-bypass-with-frida
```
After bypass, route traffic through Burp/mitmproxy to intercept API calls.

### Step 6 -- HSTS bypass and TLS stripping
```bash
# Check HSTS configuration
curl -sI https://target.com | grep -i strict-transport-security

# Bypass vectors:
# 1. First visit (no cached HSTS, not on preload list) -> sslstrip
# 2. Subdomain scope gap (no includeSubDomains) -> http://sub.target.com
# 3. NTP manipulation -> age out the HSTS max-age
mitmproxy --mode transparent --ssl-insecure --set block_global=false
```

### Step 7 -- TLS 1.3 0-RTT replay
```bash
# Establish a session, save the ticket
openssl s_client -connect target.com:443 -tls1_3 -sess_out session.pem
# Replay early data from the saved session
openssl s_client -connect target.com:443 -tls1_3 -sess_in session.pem \
  -early_data request.txt
```
If the server processes the early data, a network attacker can replay the ClientHello +
early data to duplicate non-idempotent operations (fund transfers, order submissions).

## Vulnerability Quick-Reference

| Vulnerability | Tool / Check | Indicator |
|---------------|-------------|-----------|
| POODLE (SSLv3) | `testssl.sh --poodle` | SSLv3 + CBC cipher accepted |
| DROWN (SSLv2) | `testssl.sh --drown` | SSLv2 support or shared RSA key with SSLv2 host |
| FREAK (export) | `testssl.sh --freak` | RSA_EXPORT cipher suites accepted |
| BEAST (TLS 1.0) | `testssl.sh --beast` | TLS 1.0 + CBC cipher negotiated |
| CRIME | `testssl.sh --crime` | TLS-level compression enabled |
| BREACH | Content-Encoding + reflection | HTTP compression + secret + reflected input |
| Heartbleed | `testssl.sh --heartbleed` | OpenSSL 1.0.1-1.0.1f with heartbeat extension |
| Cert pinning | Objection / Frida | Pin bypass allows proxy interception |
| HSTS missing | `curl -sI` header check | No Strict-Transport-Security header |
| 0-RTT replay | `openssl -early_data` | Server accepts and processes early data |
| mTLS weakness | `openssl -cert rogue.pem` | Server accepts rogue client certificate |

## Validation Gate (before reporting)

1. **What did you actually recover or intercept?** Show the plaintext (POODLE/CRIME/BREACH),
   the leaked memory (Heartbleed hex dump), the intercepted credential (pinning bypass), or
   the duplicated operation (0-RTT). A scan finding without demonstrated impact is informational.
2. **What does the victim lose?** Full session decryption (all traffic readable), credential
   exposure (account takeover), memory disclosure (private key extraction), or availability
   only. State the actual impact.
3. **Reproducible in scope?** The target host is live, the protocol/cipher configuration is
   as recorded, and a second tester can repeat the attack from these steps.

## Key Concepts

| Term | Definition |
|------|-----------|
| **Protocol downgrade** | Forcing a weaker TLS/SSL version that has known cryptographic weaknesses |
| **Compression oracle** | Measuring compressed ciphertext length to recover plaintext one byte at a time |
| **Heartbleed** | OpenSSL buffer over-read in the heartbeat extension leaking up to 64 KB of process memory |
| **Certificate pinning** | Application-level enforcement of expected certificate identity, bypassed via runtime instrumentation |
| **HSTS** | HTTP Strict-Transport-Security -- trust-on-first-use; absent or misconfigured allows TLS stripping |
| **0-RTT early data** | TLS 1.3 feature allowing data in the first flight -- explicitly not replay-protected by design |

## Tools & Systems

- **testssl.sh** -- comprehensive TLS scanner; bash + OpenSSL, no dependencies, detailed output.
- **sslyze** -- Python TLS scanner with JSON output; good for CI/CD integration.
- **sslscan** -- quick cipher enumeration and protocol check.
- **tlsx** -- high-speed TLS probing at scale across many hosts.
- **Frida / Objection** -- runtime instrumentation for mobile certificate pinning bypass.
- **openssl s_client** -- manual protocol/cipher probing, 0-RTT testing, certificate inspection.
- **mitmproxy / Burp Suite** -- traffic interception after pinning defeat or TLS stripping.

## Common Pitfalls

- **Reporting SSLv3/TLS 1.0 support as "cracked."** Deprecated protocol support is a
  compliance finding; demonstrate plaintext recovery or downgrade before calling it exploitable.
- **Trusting version banners for Heartbleed.** Backported patches exist in every major distro;
  test with `testssl.sh --heartbleed`, don't infer from the OpenSSL version string.
- **Assuming HSTS is absent because the header is missing on HTTP.** Check the HTTPS response
  and the HSTS preload list before concluding stripping is possible.
- **Calling BREACH without all three preconditions.** You need HTTP compression AND a secret in
  the body AND attacker-reflected input in the same response -- missing one means no oracle.
- **Skipping the DROWN cross-key check.** The target might not serve SSLv2 itself, but a
  sibling server sharing the same RSA private key does -- check the modulus hash across all hosts.

## Related Skills & Chains

- **offensive-crypto-attacks** -- when TLS audit reveals a cryptographic implementation flaw
  (padding oracle, ECB, weak KDF) in the application layer above TLS.
- **offensive-network-attacks** -- MITM positioning (ARP spoof, LLMNR poison) is often the
  prerequisite for TLS interception on a LAN.
- **offensive-mobile** -- mobile assessment chains directly: defeat pinning here, then
  intercept and test the API with the mobile skill's methodology.

---
*Adapted under MIT from Claude-Red (github.com/SnailSploit/Claude-Red, author Kai Aizen /
SnailSploit), re-authored into Hannibal's skill format. Techniques synthesized from public
research (Moller et al. POODLE 2014, Aviram et al. DROWN 2016, Rizzo & Duong BEAST/CRIME,
CVE-2014-0160 Heartbleed, RFC 8446 TLS 1.3) and the testssl.sh/sslyze/Frida documentation.*

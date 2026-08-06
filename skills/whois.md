---
name: whois
description: Use this skill whenever a task involves domain registration lookup, IP address ownership, ASN lookup, registrar and abuse-contact discovery, name-server identification, registrant/organization attribution, domain expiry/creation dates, netblock ownership, or any use of whois. Trigger on phrases like "who owns this domain", "look up registration for", "who is the registrar", "find the abuse contact", "what org owns this IP", "ASN for", "domain expiry date", "whois lookup", "registrant details", or any mention of whois directly — even if the user doesn't name whois explicitly but the task is registration/ownership attribution for a domain, IP, or ASN.
---

# Whois

## What It Is

Whois is a command-line client that queries public WHOIS/RDAP databases to return the registration records behind a domain, IP address, or Autonomous System Number — registrar, registrant org, creation/expiry dates, name servers, and abuse contacts. It is the standard first-step OSINT tool for ownership attribution and scope validation.

**Check installed:** `whois --version`
**No root required.** Whois sends a plain TCP query (default port 43) to a WHOIS server and prints the reply. It never touches the target itself — only third-party registries, so it is fully passive.

---

## How It Works

1. **Object parsing** — whois inspects the argument (domain, IPv4/IPv6, or `ASxxxx`) to decide which registry to ask.
2. **Server selection** — it picks a WHOIS server: IANA for TLD referral, the correct RIR (ARIN, RIPE, APNIC, LACNIC, AFRINIC) for IPs/ASNs, or the registrar's server for domains.
3. **Referral following** — many TLDs return a thin record naming the authoritative registrar server; whois follows that referral automatically to get the full ("thick") record.
4. **Query send** — a one-line query is sent over TCP/43 and the raw text response is streamed back.
5. **Output** — the registry's raw text is printed verbatim; field names and layout vary by registry/TLD.

**Default behavior** (`whois <target>`): auto-selects the server, follows referrals, and prints the full text record. No flags are needed for the common case.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `whois [options] <domain|ip|asn>`
- **Privileges:** none. Runs as any user, no sudo.
- **Timeouts:** a single lookup is fast — typically 1–5s; allow up to ~15–30s for slow/referred registries. Set a hard subprocess timeout of ~30s.
- **Exit codes:** `0` = a response was received (even a "no match"); non-zero = network/connection error or server refusal/rate-limit.
- **Nothing-found vs failure:** a clean exit with text like `No match for "<domain>"`, `NOT FOUND`, or `No entries found` means the object is unregistered — that is a valid result, not a failure. A non-zero exit or `Connection refused`/timeout is a failure; retry or use a specific server with `-h`.
- **Rate limits:** registries throttle bulk querying (especially ARIN/RIPE and `.com`). Space out queries; on `Query rate exceeded` back off and retry later.
- **Cleanup:** none. Whois leaves no local or remote state.
- **Chain output to:** amass / theHarvester (reverse-WHOIS and source expansion), nmap (scan the netblock/IP you attributed), dig/dnsrecon (resolve the name servers found), or manual scope validation against the engagement's authorized targets.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Domain registration record | `whois example.com` |
| IP address ownership / netblock | `whois 8.8.8.8` |
| ASN / org behind an AS number | `whois AS15169` |
| Force a specific WHOIS server | `whois -h whois.arin.net 8.8.8.8` |
| Query IANA directly (TLD/root) | `whois -h whois.iana.org example.com` or `whois -I example.com` |
| Skip referral, show thin record only | `whois -H <target>` (also hides legal disclaimers) |
| Non-default port | `whois -p 4343 <target>` |
| Verbose (show which server is queried) | `whois -V <target>` |
| Pull only registrar/abuse contact | `whois example.com` then grep `Registrar`/`Abuse` |

---

## Common Options

| Flag | Description |
|------|-------------|
| `-h <host>` / `--host <host>` | Query the named WHOIS server instead of the auto-selected one |
| `-p <port>` / `--port <port>` | Connect to this port (default 43) |
| `-H` | Hide the legal disclaimer / boilerplate from output |
| `-I` | Query IANA first (root) before following referrals |
| `-V` | Verbose — print debugging/connection details |
| `-r` | (RIPE-style servers) disable recursive lookup into contact handles |
| `-R` | (RIPE-style) force the registry's local copy of an object |
| `-m` / `-M` | More/less specific match (RIR servers) for netblock queries |
| `--verbose` | Extra diagnostic output |

> The `-r`, `-R`, `-m`, `-M` flags are interpreted by the *remote* RIR server (RIPE/ARIN syntax), not by the local client. Behavior varies by registry — confirm with `whois --help` and the target RIR's docs.

---

## Object Types

| Argument form | What you get | Authoritative source |
|---------------|--------------|----------------------|
| `example.com` | Registrar, registrant org, create/update/expiry dates, name servers, status codes | TLD registry → registrar |
| `8.8.8.8` / `2001:4860::1` | Netblock owner, CIDR range, org, abuse contact, RIR | ARIN/RIPE/APNIC/LACNIC/AFRINIC |
| `AS15169` | AS name, holding org, country, registration | Relevant RIR |

---

## Reading the Output — Fields That Matter

| Field (varies by registry) | Why it matters |
|----------------------------|----------------|
| `Registrar` / `Sponsoring Registrar` | Who manages the domain; abuse-report path |
| `Registrant Organization` / `org:` | Ownership attribution — confirms scope |
| `Creation Date` / `Registry Expiry Date` | Age and expiry; near-expiry domains are takeover risk |
| `Name Server` / `nserver:` | DNS infrastructure — feed into DNS recon |
| `Abuse Contact Email` / `OrgAbuseEmail` | Authorized point of contact for the netblock |
| `CIDR` / `NetRange` / `inetnum:` | The owned IP range — scope for scanning |
| `Domain Status` (EPP codes) | `clientTransferProhibited` etc. — lock state |
| `Registrant ... REDACTED FOR PRIVACY` | GDPR/WHOIS-privacy masking; registrant hidden |

---

## Common Commands

```bash
# Domain registration record
whois example.com

# IP ownership and netblock
whois 8.8.8.8

# ASN holder / org
whois AS15169

# Force the right RIR for an IP (when auto-selection refers oddly)
whois -h whois.arin.net 8.8.8.8

# Ask IANA directly for TLD/root referral
whois -I example.com

# Hide legal boilerplate for cleaner parsing
whois -H example.com

# Pull the abuse contact for a netblock
whois 192.0.2.10 | grep -i abuse

# Extract name servers from a domain record
whois example.com | grep -i "name server"

# Find the owned CIDR range for an IP (scope confirmation)
whois 203.0.113.5 | grep -iE "CIDR|NetRange|inetnum"

# Use a non-standard port / private whois server
whois -h whois.internal.lab -p 4343 target.local
```

---

## Caveats

- **Authorization / scope.** WHOIS itself is passive and legal, but use the results only to validate and act within an authorized engagement scope. Attributing and then scanning a netblock you are not cleared for is out of scope.
- **WHOIS privacy / GDPR redaction.** Registrant name, email, and address are frequently masked (`REDACTED FOR PRIVACY`, privacy-proxy services). Absence of registrant detail is normal, not a tool error.
- **Format is not standardized.** Field names and layout differ across every TLD and RIR — parse defensively, never assume a fixed schema.
- **Thin vs thick registries.** Some TLDs (e.g. `.com`) return a thin record pointing to the registrar; ensure referral following (default) is on, or query the registrar server with `-h`.
- **Rate limiting / blocking.** Registries throttle automated bulk lookups and may temporarily block your IP. Throttle queries and cache results.
- **RDAP is the successor.** Many registries now prefer RDAP (JSON over HTTPS); legacy WHOIS data can be incomplete or deprecated for some TLDs. If a record looks empty, confirm with the registry's RDAP endpoint.
- **Stale / cached data.** Records can lag real ownership changes by days. Treat dates and contacts as approximate.

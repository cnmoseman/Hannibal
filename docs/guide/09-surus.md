# Surus

> [Documentation](README.md) / Surus

**What it is.** Surus is Hannibal's overtly loud offensive scan: a sequenced web-application / vulnerability pass against a single in-scope target. It is the noisy counterpart to the quiet OSINT Active funnel: where the funnel paces itself to stay stealthy, Surus makes no attempt to hide.

## Surus vs. the OSINT Active funnel

Both assess live targets, but they trade off differently:

- The **OSINT Active funnel** is a staged, stealth-governed pipeline (resolve, liveness, visual, fingerprint, select). It throttles requests to avoid tripping rate limits and WAFs. Use it when you need to stay under the radar; loud per-host scanning happens in the Scan panel you open from a selected host.
- **Surus** is loud by design; there is no stealth governor. It runs a real, sequenced web-app assessment as fast as the checks complete, streaming results as it goes. Use it when noise is acceptable and you want depth on one target.

> [!NOTE]
> Surus writes its findings to the same store as the rest of the engagement (`osint_findings`, source `surus`), so they flow into the report and the engagement intel that the chat draws on.

## Running a surus

1. Open the **Surus** tab with an engagement selected.
2. **Pick a mode:**
   - **Web Application Test** (`webapp`): content/path discovery plus web vulnerability templates. This is the fuller web-app pass.
   - **Vulnerability Scan** (`vuln`): a broad vulnerability scan (exposure, misconfiguration, default-login, CVEs). It skips content discovery.
3. **Confirm the target.** The target box is auto-populated with the engagement's primary in-scope host, IP, or CIDR (first match wins). You can edit it to any other in-scope host or full URL, for example `cannae.example.com` or `https://cannae.example.com`.
4. **Speak the oath.** Before a loud scan runs, you must type the authorization oath **`Hannibal ad portas`** into the confirmation box. The Launch button stays disabled until both a target is set and the oath matches (case- and whitespace-tolerant).
5. Click **Launch Surus**. Results stream in live; use **Halt** to stop early.

> [!IMPORTANT]
> The oath is a deliberate intent signal, not the authorization itself. Scope is still the authority for *which* target is allowed; the oath only confirms *"I mean to."* Both are enforced server-side (see below).

## What a surus actually does

Each run is a sequenced assessment that reuses Hannibal's existing scanners. The exact steps depend on the target and mode:

1. **Target resolution.** A hostname resolves to its `https://` root. A bare **IP** is service-scanned first, and each open web port becomes a URL to test, so a surus on an IP still finds and assesses the web apps running on it (up to the first three web ports).
2. **Fingerprint**: server, technologies, TLS, headers, WAF, and login-form detection for each endpoint.
3. **Content discovery** *(webapp mode only)*: common-path probing plus `ffuf` fuzzing, with wordlists selected for the fingerprinted technology stack. Catch-all ("soft-404") sites are detected and filtered so you don't get a wall of false hits.
4. **Nuclei**: templated vulnerability scan, targeted to the fingerprinted technology and server.
5. **CVE correlation**: known CVEs for the identified products.

Findings appear as they complete, one line per check (`fingerprint`, `common_paths`, `ffuf`, `nuclei`, `cve`, and `ports` for an IP target), each with a short summary. When the run finishes you'll see a "Surus complete" notice confirming the findings were saved to the report.

## Scope gating & audit

Surus is gated **twice** before anything runs, both enforced on the server:

- **Scope check.** The target is run through the engagement's scope gate. An out-of-scope target is rejected with a `403`; there is no override flag.
- **Authorization oath.** The typed phrase must match `Hannibal ad portas`, or the request is refused with a `403`.

Every tool the surus spawns (nuclei, ffuf, and the rest) runs inside the engagement's audit context, so each command lands in the [audit log](14-audit-log.md) attributed to the `surus` agent. Nothing a surus does is invisible.

## Reading results

The results panel lists each completed check with a one-line summary, for example `nuclei — 3 findings (1 high, 2 medium)`, `ports — 2 open: 80, 443`, or `common_paths — 4 interesting path(s) of 40 checked`. If a tool isn't installed (for example `ffuf` or `nuclei`), the summary says so rather than failing the whole run.

The full structured findings are persisted to the engagement, so open the [Report](12-report.md) tab to fold them into a deliverable, or ask about them in [Hannibal Chat](06-hannibal-chat.md).

## Tips & gotchas

- **Web ports only, on an IP target.** A surus against a bare IP tests web services on recognised web ports (80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 8081, 9000, plus any port whose service banner says "http"), capped at the first three. It is not a full port-by-port exploit run.
- **Missing tools degrade gracefully.** `nuclei` and `ffuf` are optional; if they're not on `PATH`, that check reports "not installed" and the surus continues.
- **Vuln mode is faster but shallower**: it skips content discovery, so use webapp mode when you want path/endpoint coverage.
- **It's meant to be noisy.** Don't run Surus where stealth matters; use the OSINT Active funnel instead.

---
**Related:** [15. Authorization & safety](15-authorization-and-safety.md), [08. OSINT](08-osint.md), [12. Report](12-report.md), [14. Audit log](14-audit-log.md)

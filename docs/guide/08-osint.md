# OSINT

> [Documentation](README.md) / OSINT

**What it is.** The reconnaissance hub. The OSINT tab groups passive collection into five sub-tabs (**Recon**, **Attribution**, **Screens**, **Dorks**, and **Breach**) — zero-touch work that never contacts the target. Two adjacent top-level tabs carry the workflow forward: **Active** (the staged stealth active-recon funnel) and **Report** (the deliverable). Active stages are paced by a single stealth dial and made to look like a real browser on the wire.

The OSINT sub-tabs, in order:

| Sub-tab | What it does |
|---|---|
| [Recon](#recon-passive) | Passive collection with no direct contact with the target. |
| [Attribution](#owner-attribution-attrib) | Turn a company name or seed domain into the other domains they own. |
| [Screens](#screens) | Web-service screenshots (gowitness). |
| [Dorks](#dorks) | Google-dork generation and optional automated execution. |
| [Breach](#breach) | Credential-breach lookups. |

The [**Active** funnel](#active-the-recon-funnel) and the [**Report**](#report) were lifted out of the OSINT sub-tabs into their own top-level tabs; both are covered below, with the full report builder on the [Report](12-report.md) page.

Set the **target** (a domain, IP, or phone number) at the top of Recon; it flows to the other sub-tabs.

> [!TIP]
> Everything on this page can be driven by hand, one step at a time. To run passive collection and the funnel as a single supervised run, with pauses where you choose, use [Surus](09-surus.md), the recon engine.

---

## Recon (passive)

Passive recon gathers everything from third-party APIs and public DNS (crt.sh, HackerTarget, DNS-over-HTTPS, RDAP/WHOIS), so **it leaves no footprint on the target**. Enter a target and click Start; findings stream into the log as they land, and the LLM proposes suggested next steps at the end.

What runs in a passive sweep includes:

- **DNS & certs**: DNS records (via DoH), WHOIS/RDAP, certificate transparency (crt.sh + CertSpotter), a rendered DNS map, reverse-IP, ASN lookup, and Wayback URLs.
- **Subdomains**: subfinder always; **amass** is opt-in (off by default: thorough but slow and prone to hanging); plus sublist3r, dnsrecon, and zone-transfer (AXFR) attempts.
- **Mail & lookalikes**: mail-auth posture (SPF/DKIM/DMARC), and dnstwist lookalike-domain generation.
- **People**: SEC EDGAR (executives/directors from filings) and ARIN Whois POC records turn a bare domain into named people with titles for the social-engineering surface. Both are keyless and never contact the target.
- **Host-intel APIs**: Shodan (keyed) and its free keyless companion InternetDB, Censys, and AbuseIPDB reputation.
- **theHarvester**: with a per-scan **source picker** so you choose which `-b` sources run.
- **Cloud & code**: s3scanner and cloud_enum for open buckets, GitHub OSINT (with trufflehog secret scanning), msftrecon, and OTX URLs.
- **AI-Recon**: an LLM-augmented web search for subdomains, credentials, and people (on by default). It runs free OSINT APIs first (OTX, RapidDNS, URLScan, GitHub code search), then LLM-generated web queries.
- **Dark-web mentions**: an opt-in Ahmia clearnet-index search that returns onion titles and URLs only (never fetched). Off by default; may surface illicit content.

Toggles on the Recon panel control amass, AI-Recon, SerpAPI-vs-DuckDuckGo, dark-web, and an optional company/brand name (LinkedIn and Indeed index the brand, not the domain). Keyed sources (Shodan, Censys, Dehashed, Hunter, …) grey out until you add a key in [Settings](13-settings.md) or the [Tools](11-tools.md) panel; adding one un-greys them live, no refresh.

After a scan, a **breach check** step lets you pick which discovered emails to query. Re-running a scan later produces a **diff** ("changes since last scan") showing new and gone subdomains, ports, web services, lookalikes, and emails.

> [!WARNING]
> A full passive sweep (amass plus the AI-Recon / intel-RAG embedding model) can exhaust memory and get Hannibal OOM-killed on a small box. If scans die mid-run, disable the intel RAG (`HANNIBAL_DISABLE_INTEL_RAG=1`) and leave amass off. See [Troubleshooting](21-troubleshooting.md).

> [!NOTE]
> **amass has no timeout** and can block indefinitely, occasionally orphaning an `amass engine` daemon. It is off by default for this reason; leave it off unless you specifically need the extra coverage. The other subdomain sources run either way.

---

## Owner attribution (ATTRIB)

The **Attribution** sub-tab turns a company **name** and/or one or more **seed domains** into the other domains that organization likely owns, each **verified against its own registration**. Everything here is passive — it reads registry data (RDAP/WHOIS), certificate transparency, and IP-intel, never the target. The output is **candidates for review**; it never changes the engagement scope.

Two ways to run it:

- **Discover + verify**: reverse-WHOIS discovery (needs a WhoisXML key) pivots on the seeds' registrant org and contact email to surface candidate domains, then verifies each.
- **Verify a list**: paste or upload a `.txt` of domains and verify them against the same owner identity. No WhoisXML key required.

**Verification** is a directed check on each candidate's *own* registration, scoring signals that survive GDPR redaction:

- a **contact-email** domain on a company domain (the strongest, redaction-proof signal),
- **nameserver ownership** (a company-domain nameserver, or an NS apex separately registered to the org),
- a **registrant / admin / tech org-name** match,
- a shared brand-protection **registrar** (weak corroboration only).

Each candidate lands as **VERIFIED**, **NEEDS REVIEW** (no public data to check — verify by hand), or **NO MATCH**, with a score and expandable signals that name the exact source server (rdap.verisign.com, the authoritative WHOIS host, …) so a verdict is auditable at a glance. When RDAP is redacted or absent, Hannibal falls back to the local `whois` binary and parses the same signals out of it. Privacy-proxy contacts, free-mail mailboxes, and third-party managed nameservers are recognized and never counted as a match.

**AI judge (primary).** Turn on **✦ AI judge** to make a web-enabled agent the *deciding* verdict: it researches each candidate on the live web — passive registry, Certificate Transparency, and IP-intel sources, never the target itself — and its call replaces the deterministic verdict. The rule-based verdict and signals stay attached for comparison and audit. It's slower and uses the configured chat model, so it's opt-in; off, you get the fast deterministic rules only.

**Clustering.** When two or more candidates surface, Hannibal groups the ones that share distinctive infrastructure — a nameserver, ASN, or certificate — under **Related clusters** ("these look like one estate"). Grouping is display-only: it never changes a verdict or adds anything to scope.

**+ seed** on any result row appends that domain to the seed box for a follow-up hop.

---

## Active (the recon funnel)

> The Active funnel is now its own top-level tab (it was lifted out of the OSINT sub-tabs). It still seeds directly from the passive Recon results.


The Active tab is a **staged stealth funnel** that takes the hosts passive recon discovered and walks them through a sequence of quiet stages, eliminating dead hosts early so you only hand-pick the ones worth loud attention afterward. Each stage either **advances**, **enriches**, or **eliminates** a host. The pipeline:

1. **Seed**: pulls hosts and resolved IPs from the passive scan into the funnel. No target contact; out-of-scope hosts are skipped, duplicates removed. Eliminates nothing.
2. **Resolve**: a DNS lookup per host (system resolver). A DNS record advances the host; no record eliminates it.
3. **Liveness**: one **batched httpx probe** capturing status, title, server, tech, TLS, CDN, and favicon in a single pass. Any response marks it alive (the rich data is kept for later stages); no response eliminates it. Falls back to a per-host GET if httpx is absent. A 403/429 triggers backoff.
4. **Visual**: gowitness screenshot plus browser-detected tech. Enrich-only; never eliminates.
5. **Fingerprint**: computes the EASM priority score from the probe data (login/WAF/TLS/headers) with no new contact. Enrich-only; attaches the score.
6. **Select**: a judgment gate with no target contact, and the funnel's terminal stage: you hand-pick the hosts worth loud attention. Nothing louder runs cohort-wide.

[![The Active tab on the Cannae demo engagement: stage counts from Seed to Select, the stealth profile, and the host table with priority scores](assets/hc-active-funnel-crop.webp)](assets/hc-active-funnel.webp)

The funnel itself stays quiet end to end; the loud work moved out of the cohort pipeline and onto individual hosts. Expand a selected host to open its **Scan panel**: per-command, AI-tailored scans (nmap, nuclei, wpscan, and the rest, keyed to that host's fingerprint) that you run one at a time through the same command executor as the Commands tab, scope-gated and audited. Each run persists on the host, tags the row with the tool it ran, feeds the Select box's per-tool counters, and folds its findings back onto the host row.

**Next step** walks the funnel through the advanceable stages in order, up to Select. Eliminated hosts drop into a collapsible bucket rather than vanishing, so you can review why. Screenshots open in a lightbox with the host's tech chips.

### The Stealth Governor

Every outbound request in the funnel passes through the **StealthGovernor**: one "stealth profile" dial that governs the whole sweep, not just one host. Per-host politeness alone isn't enough when you fan out across hundreds of hosts: the aggregate traffic from your single egress IP is what lights up a SOC. The governor adds a **global requests-per-minute budget** and a **concurrency cap** across the engagement, on top of per-host pacing, and translates the same profile into rate/thread flags for the CLI tools (nuclei, ffuf, httpx, gowitness) so one dial reprograms everything.

Five nmap-style profiles, from quietest to loudest:

| Profile | Global rpm | Max concurrency | Per-host gap |
|---|---|---|---|
| paranoid | 30 | 2 | 3.0 s |
| sneaky | 90 | 4 | 1.5 s |
| polite (default) | 240 | 8 | 0.6 s |
| normal | 600 | 16 | 0.3 s |
| aggressive | 1800 | 40 | 0.0 s |

The governor also **backs off adaptively**: a 403/429/WAF challenge grows the delay (up to 8x), and a server `Retry-After` holds the entire sweep until it elapses. Ignoring that header is the fastest way to get your egress IP blocked. Clean responses decay the backoff back toward normal so a couple of early blocks don't leave the rest of the sweep crawling.

> [!NOTE]
> The panel shows your **egress IP** (the public address a target actually sees you come from) so you know what you're presenting. Under a host-side VPN this is the VPN exit, not a local interface.

### Distributed egress (proxy pool)

Per-request stealth can't hide the biggest tell of all: one source IP touching many of a target's hosts. If you supply a **proxy pool** (in **Tools → Proxy**), the funnel spreads its target-facing requests across it so no single IP shows the whole-cohort fan-out. Two policies: **per-host** affinity (the default — a consistent hash pins each host to one proxy, so a given target always sees the same source IP while different hosts spread) and **round-robin** (one proxy per batched-tool run). An empty pool leaves every request direct, exactly as before. Only active target recon is routed; passive keyed-API calls (Shodan, Censys, and the like) never pass through the pool, so their auth is untouched.

Use **Test** on the Proxy tab before a scan: it shows the IP each proxy exits from, and flags one that fails or exits from your own address. Use `http`, `https`, `socks5` or `socks5h` proxies; `socks4` isn't supported by Hannibal's HTTP client. See [Tools → The Proxy tab](11-tools.md#the-proxy-tab-distributed-egress).

### Shodan enrichment

The funnel enriches the current-stage cohort with Shodan in **two tiers**, passively (it queries Shodan's database by IP; it never contacts the target):

- **Tier 1 (InternetDB)**: the free, keyless companion API (open ports, CVEs, CPEs, tags). No credit or rate cost, so the whole cohort is enriched concurrently.
- **Tier 2 (the keyed `/shodan/host` lookup)**: real-time depth (services, versions, HTTP data), for hosts where you have a Shodan key configured.

Results fold into each node as port/CVE/tag chips. A button triggers enrichment on demand. [CVE sources](22-cve-sources.md) covers how those CVEs, and ones matched from fingerprinted versions, get graded and flagged.

### EASM scoring & priority

The **Fingerprint** stage scores each host 0 to 100 with an explainable EASM model (Frogy/Orbis-style), the same model the report uses. Signals come from the probe fingerprint: a login panel, admin/API/dashboard role, missing security headers, expired or old TLS, a version-disclosing server banner, an unshielded origin, and 403/5xx status. The **Priority** column shows the score with a breakdown, so Select is an informed judgment call rather than a guess.

You can correct the model where it can't see:

- **Site-type override**: a per-host type dropdown (Login Portal, Admin Panel, API/Service, Dashboard, …). A manual type nudges Priority through the same explainable signals; "Other…" allows free text (label only, no score signal).
- **AI site-type**: an LLM text classifier that proposes a type and, when confident, auto-applies it. A low-confidence guess is shown but carries no score signal.
- **Inline field overrides**: edit scheme, status, title, server, and tech directly in the Active table; these are durable and re-asserted across liveness, fingerprint, and visual re-runs.

### Anti-block layers

Active fetches are made to look like a real browser so trivial bot blocks and WAF fingerprinting don't quietly drop your traffic (politeness, not evasion of authorization):

- **Browser-coherent headers**: a rotated User-Agent paired with the exact `Sec-Fetch-*` metadata and Chromium client-hint headers *that* browser actually sends. A Chrome UA missing client hints, or a Firefox UA sending them, is a cheap bot tell, so Hannibal keeps them coherent per persona.
- **HTTP/2 and brotli**: advertised only when the `h2` and `brotli` decoders are installed, because a browser UA speaking HTTP/1.1 or claiming an encoding it can't decode is itself a tell.
- **Optional curl_cffi JA3/JA4 TLS impersonation**: Python's default TLS handshake doesn't match Chrome, so a WAF that fingerprints JA3/JA4 blocks it regardless of headers. Enabling `osint.tls_impersonate` (with curl_cffi installed) replays a real Chrome ClientHello and header order. Opt-in and best effort; it's a heavy native dependency.
- **Challenge detection & warm-up**: Hannibal recognizes Cloudflare/DataDome/DDoS-Guard interstitials (a host that is alive but shielded) and flags it for the browser path rather than treating it as dead, and can warm up a session by fetching the site root first to pick up consent cookies.

> _Screenshot pending: the Active funnel dashboard: the pipeline rail, priority column with score breakdown, and a screenshot thumbnail with tech chips._

---

## Screens

The Screens sub-tab captures **web-service screenshots** with gowitness (a single Go binary driving headless Chromium, no Selenium or xvfb). It shoots the target's web endpoints plus the subdomains from your latest scan, so **run a Recon scan first** to have subdomains available.

Enter the target, click **Capture screenshots** (it can take up to ~3 minutes), and the thumbnails appear in a grid; click any to open it in a lightbox. gowitness waits a few seconds after navigation before shooting so JS single-page apps (Kibana, Grafana, React consoles) have painted their login form. If gowitness isn't installed, Hannibal tells you the install command.

PNGs are stored under `data/screenshots/<engagement_id>/` and served back through the app.

---

## Dorks

The Dorks sub-tab generates **Google dork** queries across 29 categories: document discovery, config/secret files, admin and login pages, exposed databases and cameras, API endpoints and docs, injection-prone parameters (SQLi/XSS/SSRF/LFI/RCE), cloud storage, code/paste leaks, and more.

1. Pick categories and click **Generate**; each dork comes with a description and a Google **Search** link.
2. Optionally **execute** them automatically (opt-in) via SerpAPI or a Claude-Code AI engine; an AI **relevance filter** judges each hit against a shared severity rubric, marking confident hits.
3. Optionally run agentic **verification** on the confident hits, and save queries, hits, or verified high-value findings to the [Report](#report). You can also **edit** a generated query in place, or **log a manual dork finding** you found by hand.

Generated dorks also appear as clickable link-chips; executing is always opt-in, and generation alone contacts nothing.

---

## Breach

The Breach sub-tab runs **credential-breach lookups** against Dehashed and Have I Been Pwned. Choose a query type (domain, email, …), pick your providers, and search. Dehashed uses the v2 API (POST with an `Dehashed-Api-Key` header); results can be saved to the report with full rows, not just counts. The panel also identifies a pasted hash's likely type from its shape (bcrypt, NTLM, SHA-family, …).

Provider keys are **encrypted at rest** (see [Authorization & safety](15-authorization-and-safety.md)); a provider greys out until its key is configured. Alongside the keyed lookups, the Report/link-chips include human-checkable breach portals (IntelX, LeakCheck, Snusbase, ProxyNova COMB, …).

---

## Report

The **Report** is its own top-level tab now (no longer an OSINT sub-tab). It's where saved OSINT findings — alongside Active-funnel, Parser, and manual findings — become a deliverable: a **Findings Report** (the client deliverable, driven by a section picker and editable with the AI Scribe) and a **Technical Report** (the full internal writeup plus an offline bundle), both themed HTML you can print to PDF, with commands sourced from the [audit log](14-audit-log.md). See [Report](12-report.md) for the full builder.

Saved findings carry per-finding **triage** (star, mark false-positive, tag) that filters the list and exports to CSV or JSON; **scan history** re-opens or deletes past runs; and you can add a note-type finding by hand.

### Link-chips and the DNS map

A row of **link-chips** gives one-click external lookups for the target: Shodan, VirusTotal, Censys, SecurityTrails, URLScan, DNSDumpster, ViewDNS, and breach portals. Certificate-transparency, port-scan, and DNS-graph findings render as structured blocks; the **DNS map** is a DNSDumpster-style graph of the target's DNS relationships.

---

## Pivoting a finding into scope

Any finding with a host, domain, IP, or CIDR can be **pivoted to the Commands tab**: Hannibal extracts the host, folds it into the engagement scope, and pre-fills a scan command there ready to run. This is how passive recon feeds directly into active testing without re-typing targets or re-scoping by hand.

## Tips & gotchas

- **Passive first, then Active, then Screens.** Each stage feeds the next: the funnel seeds from passive results, and Screens needs the discovered subdomains.
- **Start on `polite`.** It's the default for a reason; move to `sneaky`/`paranoid` for sensitive targets and only to `normal`/`aggressive` when noise is acceptable.
- **Watch the egress IP.** Under a VPN it's the exit address; confirm it's what you intend to present before any loud per-host scanning.
- **Keyed sources grey out** until you add a key; adding one in Settings or Tools un-greys them live.
- If scans keep dying, suspect **OOM**: disable the intel RAG and amass, and see [Troubleshooting](21-troubleshooting.md).

---
**Related:** [07. Commands](07-commands.md), [12. Report](12-report.md), [21. Troubleshooting](21-troubleshooting.md)

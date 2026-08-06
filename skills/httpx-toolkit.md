---
name: httpx-toolkit
description: Use this skill whenever a task involves probing live web hosts, HTTP fingerprinting, checking which subdomains are alive, detecting web technologies/CDN/WAF, grabbing titles/status codes/TLS/favicon/JARM/ASN across many hosts, filtering login/parked/error pages, headless screenshots, or any use of ProjectDiscovery httpx (httpx-toolkit / pd-httpx). Trigger on phrases like "which hosts are live", "probe these subdomains", "http fingerprint", "detect the tech stack", "check status codes for", "fan out over subdomains", "screenshot pipeline input", "filter out login/parked pages", or any mention of httpx / httpx-toolkit / pd-httpx directly. This is the ProjectDiscovery HTTP toolkit (Go), NOT the Python httpx library. It is the fast, concurrent front of the httpx -> gowitness -> nuclei recon pipeline.
---

# httpx-toolkit (ProjectDiscovery httpx)

## What It Is

httpx-toolkit is ProjectDiscovery's fast, concurrent, multi-purpose HTTP prober (Go, built on the retryablehttp library). You feed it a list of hosts/subdomains and it probes each over http and https in a single pass, returning rich per-host metadata. It is a **superset** of Hannibal's built-in active-scan `http_probe` and, crucially, does the http/https **subdomain fan-out** the built-in prober does not.

**This is the Go toolkit, NOT the Python `httpx` library.** On Kali the binary is `httpx-toolkit` (packaged that way to avoid colliding with `python3-httpx`, which installs `/usr/bin/httpx`). Via `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` the binary is `httpx` (needs Go >= 1.25.0).

**Check installed:** `httpx-toolkit -version` (or `which httpx-toolkit`). **No root required. MIT licensed.**

**Default probes (no flags):** even with no probe flags httpx reports a broad default set — URL, title, status code, content length, TLS certificate, CSP header, line count, location header, web server, websocket, response time, body hash, header hash, word count, IP, CNAME, request method, URL scheme, and CDN/WAF detection (`-cdn` on by default). Add explicit probe flags only to force fields the defaults omit or to keep output lean.

---

## How It Works

1. **Input** — a host/subdomain list via `-l <file>`, one/many targets via `-u`, a raw request via `-rr`, Burp XML via `-im burp`, CIDRs, or stdin (pipe a list). Subdomain fan-out = just piping the discovered subdomain list in.
2. **Probe** — concurrently requests https:// then http:// (auto-fallback) for each input, optionally following redirects, running the requested probes and matchers/filters.
3. **Output** — with `-json` emits JSONL, one object per **live** host, for line-by-line parsing. Sorted unless `-stream`. `-silent` suppresses the banner for clean parsing.

---

## Agent Integration — Hannibal

- **Invoke (standard recon probe):**
  `httpx-toolkit -l {infile} -json -silent -title -tech-detect -status-code -web-server -ip -cname -tls-grab -favicon -rl {rate}`
  For a single host use `-u {target}`. To fan out from a discovered list, pipe it on stdin.
- **SCOPE-GATE first:** only feed **in-scope** hosts. Fan-out multiplies request volume — gate the list against engagement scope *before* it reaches httpx.
- **Active recon, not passive OSINT:** it contacts every host. Never run against out-of-scope infrastructure.
- **Throttle:** `-rl`/`-rate-limit` (default 150/s), `-rlm` (per-minute), `-t`/`-threads` (default 50), `-delay 200ms`, `-timeout` (default 10s), `-retries`, `-maxhr`/`-max-host-error` (default 30). Pace to host politeness / WAF tolerance.
- **Chain output to:** gowitness (screenshots of live URLs) then nuclei (seed confirmed-live URLs + detected tech) — the reconftw pipeline Hannibal already follows. httpx's own `-ss` headless screenshot can substitute for gowitness when a browser is available.
- **Nothing-found vs failure:** empty result for a host = not live on that scheme (legitimate). Non-zero exit / no output at all = a run or parse problem, not "all dead".

---

## Flag Reference (current)

### Probes (opt-in fields on top of the defaults)
`-sc/-status-code`, `-cl/-content-length`, `-ct/-content-type`, `-location`, `-title`, `-server/-web-server`, `-td/-tech-detect` (Wappalyzer), `-cff/-custom-fingerprint-file`, `-favicon` (mmh3), `-hash <md5|mmh3|simhash|sha1|sha256|sha512>`, `-jarm`, `-asn`, `-ip`, `-cname`, `-cdn` (default on), `-method`, `-ws/-websocket`, `-rt/-response-time`, `-lc/-line-count`, `-wc/-word-count`, `-bp/-body-preview` (first 100 chars), `-efqdn/-extract-fqdn`, `-probe` (emit a live/failed marker per input).

### Matchers — keep only what matches (`-m…`)
`-mc/-match-code`, `-ml/-match-length`, `-mlc/-match-line-count`, `-mwc/-match-word-count`, `-mfc/-match-favicon`, `-ms/-match-string`, `-mr/-match-regex`, `-mcdn/-match-cdn`, `-mrt/-match-response-time` (e.g. `'< 1'`), `-mdc/-match-condition` (DSL expression).

### Filters — drop noise (`-f…`)
`-fc/-filter-code`, `-fl/-filter-length`, `-flc/-filter-line-count`, `-fwc/-filter-word-count`, `-ffc/-filter-favicon`, `-fs/-filter-string`, `-fe/-filter-regex`, `-fcdn/-filter-cdn`, `-frt/-filter-response-time` (e.g. `'> 1'`), `-fdc/-filter-condition` (DSL), **`-fpt/-filter-page-type <login|captcha|parked|…>`** (drop uninteresting page classes), **`-fd/-filter-duplicates`** (remove near-duplicate responses — pairs well with Hannibal's report fingerprint clustering), `-strip <html|xml>`.

### Extractors
`-er/-extract-regex <pattern>`, `-ep/-extract-preset <url|ipv4|mail>` — pull URLs / IPs / emails straight out of response bodies.

### Headless / screenshot
`-ss/-screenshot` (headless browser screenshot), `-system-chrome`, `-ho/-headless-options`, `-jsc/-javascript-code`, `-st/-screenshot-timeout` (10s), `-sid/-screenshot-idle` (1s), `-esb/-exclude-screenshot-bytes`, `-no-screenshot-full-page`, `-svrc/-store-vision-recon-cluster` (visual-similarity recon clusters).

### Misc / configuration
`-pa/-probe-all-ips`, `-p/-ports` (nmap syntax `http:1,2-10`), `-path`, `-tls-grab`, `-tls-probe`, `-csp-probe`, `-pipeline`, `-http2`, `-vhost`, `-r/-resolvers`, `-allow`/`-deny` (IP/CIDR list), `-e/-exclude <cdn|private-ips|cidr|ip|regex>`, `-sni`, `-random-agent` (default on), `-H/-header`, `-http-proxy/-proxy`, `-fr/-follow-redirects`, `-fhr/-follow-host-redirects`, `-maxr/-max-redirects` (10), `-rhsts/-respect-hsts`, `-x` (methods, or `all`), `-body`, `-ldv/-list-dsl-variables` (dump JSON field keys), `-resume`, `-s/-stream`, `-sd/-skip-dedupe`.

### Output
`-j/-json` (JSONL), `-o/-output`, `-oa/-output-all`, `-csv`, `-sr/-store-response` + `-srd/-store-response-dir`, `-ob/-omit-body`, `-irh/-include-response-header`, `-irr/-include-response`, `-include-chain`/`-store-chain` (redirect chain), `-lof/-list-output-fields`, `-eof/-exclude-output-fields`. Result-DB sinks: `-rdb` with `-rdbt <mongodb|postgres|mysql>` + conn string.

### Optimizations / debug
`-nf/-no-fallback` (show BOTH http and https), `-nfs/-no-fallback-scheme`, `-silent`, `-stats`, `-si/-stats-interval`, `-health-check/-hc`, `-debug`, `-nc/-no-color`, `-v/-verbose`.

### CLOUD (PDCP) — DO NOT USE for engagement data
`-auth`, `-ac/-auth-config`, `-pd/-dashboard` (upload+view results in PDCP UI), `-pdu/-dashboard-upload <file>`, `-tid/-team-id`, `-aid/-asset-id`, `-aname/-asset-name`.
**Policy:** these upload probe results to ProjectDiscovery's cloud. Per Hannibal's no-engagement-data-egress rule, **never pass any `-pd`/`-pdu`/`-dashboard`/`-auth` cloud flag** when probing a client's assets — keep httpx fully local. (Mirrors the PDCP integration decision: query-only, no uploads.)

---

## Output (JSON)

`-json` → JSONL, one object per live host. Parse line-by-line and **guard missing keys** — field presence varies with the probe flags requested. Common fields: `url`, `input`, `host`, `port`, `scheme`, `status_code`, `content_length`, `content_type`, `title`, `webserver`, `tech` (array), `cdn` (bool) + `cdn_name`, `cname` (array), `a`/`aaaa` (IP arrays), `asn` (object), `tls` (object), `hash` (object of the requested hash types), `favicon`/`favicon_mmh3`, `jarm`, `words`, `lines`, `response_time`, `method`, `location`, `chain` (with `-include-chain`), `failed` (bool). Use `-ldv`/`-list-dsl-variables` to enumerate every available field key for the current flag set.

---

## Caveats / Gotchas

- **Binary name collision:** on Kali it is `httpx-toolkit`; `/usr/bin/httpx` is the unrelated **Python** httpx library. Always invoke `httpx-toolkit` (Go install gives plain `httpx`). Match templates to what's installed.
- **Overlap with built-in probe:** its tech detection supersedes the ~11 header heuristics in Hannibal's built-in `http_probe` — either delegate to httpx when present or keep the Python probe as a no-binary fallback.
- **Guard JSON keys:** never assume a field is present — it depends on which probe flags ran. Missing key != host down.
- **Fan-out amplifies volume:** scope-gate and rate-limit before probing a large subdomain list, or you will hammer (and get WAF-blocked / flagged) an in-scope estate.
- **HTTPS-first fallback** is the default; use `-nf` to see both schemes explicitly.
- **Go dependency** on the VM (same as nuclei/subfinder) — confirm the binary is installed before relying on it.
- **After editing this skill, reindex** so the change is searchable: `scripts/reindex_skills.py` (skill docs are advisory metadata surfaced via the skill RAG index).

---

## User-Agent

httpx-toolkit sends a User-Agent on every request; set it with `-H "User-Agent: <ua>"`. Always present a **current, real browser** User-Agent. A scanner default (`Nuclei - …`, `Fuzz Faster U Fool`, `Mozilla/5.00 (Nikto/…)`, `httpx`) or a stale/malformed string — e.g. one missing the `(KHTML, like Gecko)` token — is an instant bot tell that trips WAF/anti-bot filters and skews results. Hannibal keeps a **fresh, validated UA pool**, refreshable from current browser versions via **Settings → “Pull current browser UAs”**.

Hannibal's automated funnel/Surus run of httpx-toolkit injects a rotated UA from that pool. A chat- or operator-issued httpx-toolkit command isn't auto-rewritten, so set the UA explicitly — the chat is grounded on a current one, so a suggested command already includes it.

```bash
httpx-toolkit -u https://t -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
```

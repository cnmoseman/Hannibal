---
name: uncover
description: Use this skill whenever a task involves finding exposed hosts/services for a target across internet-scan search engines (Shodan, Censys, Fofa, Quake, ZoomEye, Netlas, CriminalIP) from a single query, or any mention of uncover. Trigger on phrases like "find exposed hosts", "search Shodan/Censys for", "internet-scan lookup", "what's exposed for this org", "aggregate scan-engine data", or any use of uncover directly. Uncover is a passive, inbound-only aggregator — it queries third-party scan databases and returns hosts; it never scans the target itself and uploads nothing.
---

# Uncover

## What It Is

Uncover (ProjectDiscovery) queries multiple internet-scan search engines from one command and returns the exposed hosts/IPs/ports they already know about — Shodan, Shodan-InternetDB, Censys, Fofa, Quake, ZoomEye, Netlas, CriminalIP, Publicwww, HunterHow. It is **purely passive and inbound**: it sends a search query to third-party databases and reads results back. It never scans the target and never uploads any of your data.

**Check installed:** `uncover -version` (or `which uncover`)
**No root required.**

## Keys — important

Uncover's engines each use their **own provider API key** (e.g. `SHODAN_API_KEY`, `CENSYS_API_ID`/`CENSYS_API_SECRET`, `FOFA_KEY`), read from the environment or `~/.config/uncover/provider-config.yaml`. The **ProjectDiscovery (PDCP) key does NOT unlock these engines** — it is for Chaos/nuclei-cloud, not uncover. One engine, **`shodan-internetdb`, is keyless** and always works, so uncover degrades gracefully: with no keys it still returns InternetDB data; configured provider keys light up the rest.

## How It Works

1. **Query** — you supply an engine query (`-q ssl:"example.com"`, or engine-specific like `-shodan org:"Example Inc"`).
2. **Fan-out** — uncover asks each engine that has credentials (skipping those without) plus keyless InternetDB.
3. **Merge** — returns a deduplicated `host:port` (or `-json`) list of already-known exposed assets.

**Default safe invocation** (`uncover -q <query> -e shodan-internetdb -silent`): keyless, always works, no footprint.

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `uncover -q <query> -silent` (or `-json -o <file>` to parse).
- **Privileges:** none. Passive/inbound; safe in the OSINT/recon phase — same risk profile as Hannibal's existing Shodan/Censys lookups (a query about the target goes out; no findings are uploaded).
- **Keyless-safe:** default to `-e shodan-internetdb` so it works before any keys are set; configured Shodan/Censys/Fofa keys (in the environment) extend coverage.
- **Always parse `-json`** rather than scraping stdout; use `-silent`.
- **Exit codes:** `0` = success (even with zero results). Zero results + exit 0 = nothing found, not a failure.
- **Timeouts:** keyless ~5–20s; multi-engine 20–60s. Cap with a subprocess timeout.

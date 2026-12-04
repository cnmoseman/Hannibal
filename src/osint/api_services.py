"""Registry of external API services for OSINT enrichment + theHarvester.

Single source of truth for:
  • which credentials the app accepts (the API page renders from this),
  • how each credential maps into theHarvester's api-keys.yaml,
  • which theHarvester `-b` sources can run and whether they need a key.

Both the credentials UI and the per-scan source picker are driven by this module,
so adding a provider is a one-line change here rather than edits in five files.
"""
from __future__ import annotations

import os

# Display order for grouped UIs.
CATEGORY_ORDER = [
    "Subdomains & DNS",
    "Internet Scan",
    "Email & People",
    "Breach & Leaks",
    "Web & Tech",
    "Vulnerability Intel",
    "Certificates",
    "Phone",
]


def _k(field: str) -> dict:
    """Shorthand for a single 'API key' credential field."""
    return {"key": field, "label": "API key", "secret": True}


# ── Credentialed services ─────────────────────────────────────────────────────
# Each entry:
#   id        – status key (stable; some legacy ids differ from th_source)
#   label     – display name
#   category  – grouping bucket (see CATEGORY_ORDER)
#   note      – one-line description
#   signup    – where to get a key
#   fields    – credential input fields [{key, label, secret}]
#   th_source – theHarvester `-b` source id this enables (or None if app-native)
#   th_stanza – api-keys.yaml stanza name (defaults to th_source when omitted)
#   th_map    – {cred_field: yaml_subfield} for writing the key into api-keys.yaml
#   th_extra  – additional `-b` sources enabled by the same key (e.g. chaos)
#   recommended – default-on in the scan picker once configured
SERVICES: list[dict] = [
    # ── Subdomains & DNS ──
    {"id": "securitytrails", "label": "SecurityTrails", "category": "Subdomains & DNS",
     "note": "Passive-DNS subdomain history.", "signup": "https://securitytrails.com/",
     "fields": [_k("securitytrails_api_key")], "th_source": "securityTrails",
     "th_map": {"securitytrails_api_key": "key"}, "recommended": True},
    {"id": "virustotal", "label": "VirusTotal", "category": "Subdomains & DNS",
     "note": "Subdomains + observed URLs.", "signup": "https://www.virustotal.com/gui/my-apikey",
     "fields": [_k("virustotal_api_key")], "th_source": "virustotal",
     "th_map": {"virustotal_api_key": "key"}, "recommended": True},
    {"id": "fullhunt", "label": "FullHunt", "category": "Subdomains & DNS",
     "note": "Attack-surface subdomains.", "signup": "https://fullhunt.io/",
     "fields": [_k("fullhunt_api_key")], "th_source": "fullhunt",
     "th_map": {"fullhunt_api_key": "key"}, "recommended": True},
    {"id": "projectdiscovery", "label": "ProjectDiscovery / Chaos", "category": "Subdomains & DNS",
     "note": "Chaos subdomain dataset.", "signup": "https://chaos.projectdiscovery.io/",
     "fields": [_k("projectdiscovery_api_key")], "th_source": "chaos", "th_stanza": "projectDiscovery",
     "th_map": {"projectdiscovery_api_key": "key"}, "th_extra": ["projectdiscovery"], "recommended": True},
    {"id": "dnsdumpster", "label": "DNSDumpster", "category": "Subdomains & DNS",
     "note": "DNS map + subdomain enum.", "signup": "https://dnsdumpster.com/",
     "fields": [_k("dnsdumpster_api_key")], "th_source": "dnsdumpster",
     "th_map": {"dnsdumpster_api_key": "key"}, "recommended": True},
    {"id": "bevigil", "label": "BeVigil", "category": "Subdomains & DNS",
     "note": "Subdomains from mobile-app analysis.", "signup": "https://bevigil.com/osint-api",
     "fields": [_k("bevigil_api_key")], "th_source": "bevigil",
     "th_map": {"bevigil_api_key": "key"}},
    {"id": "whoisxml", "label": "WhoisXML", "category": "Subdomains & DNS",
     "note": "WHOIS history + subdomains.", "signup": "https://whoisxmlapi.com/",
     "fields": [_k("whoisxml_api_key")], "th_source": "whoisxml",
     "th_map": {"whoisxml_api_key": "key"}},
    {"id": "securityscorecard", "label": "SecurityScorecard", "category": "Subdomains & DNS",
     "note": "Attributed domains/subdomains.", "signup": "https://securityscorecard.com/",
     "fields": [_k("securityscorecard_api_key")], "th_source": "securityscorecard",
     "th_map": {"securityscorecard_api_key": "key"}},
    {"id": "bufferoverun", "label": "BufferOverun", "category": "Subdomains & DNS",
     "note": "Passive DNS dataset.", "signup": "https://tls.bufferover.run/",
     "fields": [_k("bufferoverun_api_key")], "th_source": "bufferoverun",
     "th_map": {"bufferoverun_api_key": "key"}},
    {"id": "windvane", "label": "Windvane", "category": "Subdomains & DNS",
     "note": "Subdomain enumeration source.", "signup": "",
     "fields": [_k("windvane_api_key")], "th_source": "windvane",
     "th_map": {"windvane_api_key": "key"}},

    # ── Internet Scan (host / service data) ──
    {"id": "shodan", "label": "Shodan", "category": "Internet Scan",
     "note": "Host ports, services, known CVEs.", "signup": "https://account.shodan.io/",
     "fields": [_k("shodan_api_key")], "th_source": "shodan",
     "th_map": {"shodan_api_key": "key"}, "recommended": True},
    {"id": "censys", "label": "Censys", "category": "Internet Scan",
     "note": "Host ASN, location, observed services.", "signup": "https://search.censys.io/account/api",
     "fields": [{"key": "censys_api_id", "label": "API ID", "secret": True},
                {"key": "censys_api_secret", "label": "API secret", "secret": True}],
     "th_source": "censys", "th_map": {"censys_api_id": "id", "censys_api_secret": "secret"},
     "recommended": True},
    {"id": "criminalip", "label": "CriminalIP", "category": "Internet Scan",
     "note": "Internet-wide host/service intel.", "signup": "https://www.criminalip.io/",
     "fields": [_k("criminalip_api_key")], "th_source": "criminalip",
     "th_map": {"criminalip_api_key": "key"}},
    {"id": "abuseipdb", "label": "AbuseIPDB", "category": "Internet Scan",
     "note": "IP abuse-confidence score, report count, usage type (runs on IP targets).",
     "signup": "https://www.abuseipdb.com/account/api", "fields": [_k("abuseipdb_api_key")],
     "th_source": None, "recommended": True},
    {"id": "onyphe", "label": "Onyphe", "category": "Internet Scan",
     "note": "Cyber-defense search engine data.", "signup": "https://www.onyphe.io/",
     "fields": [_k("onyphe_api_key")], "th_source": "onyphe",
     "th_map": {"onyphe_api_key": "key"}},
    {"id": "zoomeye", "label": "ZoomEye", "category": "Internet Scan",
     "note": "Internet-wide host/service data.", "signup": "https://www.zoomeye.org/",
     "fields": [_k("zoomeye_api_key")], "th_source": "zoomeye",
     "th_map": {"zoomeye_api_key": "key"}},
    {"id": "hunterhow", "label": "HunterHow", "category": "Internet Scan",
     "note": "Internet asset search.", "signup": "https://hunter.how/",
     "fields": [_k("hunterhow_api_key")], "th_source": "hunterhow",
     "th_map": {"hunterhow_api_key": "key"}},
    {"id": "fofa", "label": "FOFA", "category": "Internet Scan",
     "note": "Cyberspace asset search engine.", "signup": "https://fofa.info/",
     "fields": [{"key": "fofa_email", "label": "Email", "secret": False},
                {"key": "fofa_api_key", "label": "API key", "secret": True}],
     "th_source": "fofa", "th_map": {"fofa_email": "email", "fofa_api_key": "key"}},

    # ── Email & People ──
    {"id": "hunter", "label": "Hunter.io", "category": "Email & People",
     "note": "Corporate emails + patterns.", "signup": "https://hunter.io/api-keys",
     "fields": [_k("hunter_api_key")], "th_source": "hunter",
     "th_map": {"hunter_api_key": "key"}, "recommended": True},
    {"id": "tomba", "label": "Tomba", "category": "Email & People",
     "note": "Email finder/verifier.", "signup": "https://tomba.io/",
     "fields": [{"key": "tomba_api_key", "label": "API key", "secret": True},
                {"key": "tomba_secret", "label": "Secret", "secret": True}],
     "th_source": "tomba", "th_map": {"tomba_api_key": "key", "tomba_secret": "secret"}},
    {"id": "rocketreach", "label": "RocketReach", "category": "Email & People",
     "note": "Contact emails for people.", "signup": "https://rocketreach.co/api",
     "fields": [_k("rocketreach_api_key")], "th_source": "rocketreach",
     "th_map": {"rocketreach_api_key": "key"}},
    {"id": "github", "label": "GitHub", "category": "Email & People",
     "note": "Code search → subdomains & leaked secrets.", "signup": "https://github.com/settings/tokens",
     "fields": [{"key": "github_api_key", "label": "Personal access token", "secret": True}],
     "th_source": "github-code", "th_stanza": "github", "th_map": {"github_api_key": "key"},
     "recommended": True},
    {"id": "bitbucket", "label": "Bitbucket", "category": "Email & People",
     "note": "Repo search for references.", "signup": "https://bitbucket.org/account/settings/app-passwords/",
     "fields": [_k("bitbucket_api_key")], "th_source": "bitbucket",
     "th_map": {"bitbucket_api_key": "key"}},

    # ── Breach & Leaks ──
    {"id": "dehashed", "label": "Dehashed", "category": "Breach & Leaks",
     "note": "Credential breach search (v2 API).", "signup": "https://dehashed.com/",
     "fields": [{"key": "dehashed_email", "label": "Email (legacy, optional)", "secret": False},
                {"key": "dehashed_api_key", "label": "API key", "secret": True}],
     "th_source": "dehashed", "th_map": {"dehashed_api_key": "key"}, "recommended": True},
    {"id": "hibp", "label": "Have I Been Pwned", "category": "Breach & Leaks",
     "note": "Account breach exposure.", "signup": "https://haveibeenpwned.com/API/Key",
     "fields": [_k("hibp_api_key")], "th_source": "haveibeenpwned", "th_stanza": "haveibeenpwned",
     "th_map": {"hibp_api_key": "key"}},
    {"id": "intelx", "label": "IntelX", "category": "Breach & Leaks",
     "note": "Leaked emails/data, paste mentions.", "signup": "https://intelx.io/account?tab=developer",
     "fields": [_k("intelx_api_key")], "th_source": "intelx",
     "th_map": {"intelx_api_key": "key"}, "recommended": True},
    {"id": "leakix", "label": "LeakIX", "category": "Breach & Leaks",
     "note": "Exposed services + leaks.", "signup": "https://leakix.net/",
     "fields": [_k("leakix_api_key")], "th_source": "leakix",
     "th_map": {"leakix_api_key": "key"}},
    {"id": "leaklookup", "label": "Leak-Lookup", "category": "Breach & Leaks",
     "note": "Breach record search.", "signup": "https://leak-lookup.com/",
     "fields": [_k("leaklookup_api_key")], "th_source": "leaklookup",
     "th_map": {"leaklookup_api_key": "key"}},
    {"id": "venacus", "label": "Venacus", "category": "Breach & Leaks",
     "note": "Leak/data search.", "signup": "https://venacus.com/",
     "fields": [_k("venacus_api_key")], "th_source": "venacus",
     "th_map": {"venacus_api_key": "key"}},

    # ── Web & Tech ──
    {"id": "builtwith", "label": "BuiltWith", "category": "Web & Tech",
     "note": "Tech-stack profiling.", "signup": "https://api.builtwith.com/",
     "fields": [_k("builtwith_api_key")], "th_source": "builtwith",
     "th_map": {"builtwith_api_key": "key"}},
    {"id": "brave", "label": "Brave Search", "category": "Web & Tech",
     "note": "Search-engine results.", "signup": "https://brave.com/search/api/",
     "fields": [_k("brave_api_key")], "th_source": "brave",
     "th_map": {"brave_api_key": "key"}},
    {"id": "wpscan", "label": "WPScan", "category": "Web & Tech",
     "note": "WordPress vuln database (WPVulnDB) lookups for wpscan --enumerate.",
     "signup": "https://wpscan.com/api", "fields": [_k("wpscan_api_token")],
     "th_source": None},
    {"id": "pentesttools", "label": "Pentest-Tools", "category": "Web & Tech",
     "note": "Recon dataset.", "signup": "https://pentest-tools.com/",
     "fields": [_k("pentesttools_api_key")], "th_source": "pentesttools", "th_stanza": "pentestTools",
     "th_map": {"pentesttools_api_key": "key"}},
    {"id": "serpapi", "label": "SerpAPI (Google dorks)", "category": "Web & Tech",
     "note": "Runs selected Google dorks via real Google SERP + relevance filter (Dorks tab).",
     "signup": "https://serpapi.com/manage-api-key",
     "fields": [_k("serpapi_api_key")], "th_source": None},

    # ── App-native (not theHarvester) ──
    {"id": "certspotter", "label": "Certspotter", "category": "Certificates",
     "note": "CT subdomain enum — optional key raises rate limits.", "signup": "https://sslmate.com/certspotter/",
     "fields": [{"key": "certspotter_api_key", "label": "API key (optional)", "secret": True}],
     "th_source": None},
    {"id": "numverify", "label": "Numverify", "category": "Phone",
     "note": "Phone validity, carrier, line type (runs when target is a phone number).",
     "signup": "https://numverify.com/", "fields": [_k("numverify_api_key")], "th_source": None},

    # ── Vulnerability Intel (multi-source CVE enrichment; app-native, not theHarvester) ──
    # These feed the version→CVE correlation layer. GHSA reuses the GitHub token above. NVD is
    # keyless but a key lifts its rate limit; VulnCheck + CVE Crowd have their own per-key ToS.
    {"id": "nvd", "label": "NVD", "category": "Vulnerability Intel",
     "note": "US-gov CVE feed (keyless; a key raises the rate limit). No ToS restriction.",
     "signup": "https://nvd.nist.gov/developers/request-an-api-key",
     "fields": [{"key": "nvd_api_key", "label": "API key (optional)", "secret": True}],
     "th_source": None},
    {"id": "vulncheck", "label": "VulnCheck", "category": "Vulnerability Intel",
     "note": "NVD++ mirror + known-exploited intel (exploited flag). Honor your key's ToS.",
     "signup": "https://vulncheck.com/", "fields": [_k("vulncheck_api_key")], "th_source": None},
    {"id": "cvecrowd", "label": "CVE Crowd", "category": "Vulnerability Intel",
     "note": "Point-in-time trending / in-the-wild CVE signal (live-only). Honor your key's ToS.",
     "signup": "https://cvecrowd.com/", "fields": [_k("cvecrowd_api_key")], "th_source": None},
    {"id": "circl", "label": "CIRCL Vulnerability-Lookup", "category": "Vulnerability Intel",
     "note": "Known-exploited catalogues (CISA KEV, ENISA, Shadowserver, ...) for found CVEs. "
             "Off unless osint.circl_signals is on; works keyless, a key raises the rate limit.",
     "signup": "https://vulnerability.circl.lu/",
     "fields": [{"key": "circl_api_key", "label": "API key (optional)", "secret": True}],
     "th_source": None},
]


# ── Always-available keyless theHarvester sources ─────────────────────────────
# Validated against the installed theHarvester `-b` list. Editing this is the ONLY
# safe way to change keyless sources — an unknown `-b` name makes theHarvester
# abort the whole run ("[!] Invalid source") and write no output.
#
# `default: False` = the source stays selectable in the per-scan picker but is NOT
# auto-run on every scan. Measured wall times (example.com): hudsonrock ~184s (3×60s
# retries against a broken free API → 0 results), waybackarchive ~81s, commoncrawl
# ~33s. Together they blew past theHarvester's 120s wall (killing the run with zero
# output); trimmed to the fast set the run lands ~32s with identical host coverage.
KEYLESS_SOURCES: list[dict] = [
    {"id": "crtsh", "label": "crt.sh", "category": "Subdomains & DNS"},
    {"id": "certspotter", "label": "Certspotter", "category": "Certificates"},
    {"id": "hackertarget", "label": "HackerTarget", "category": "Subdomains & DNS"},
    {"id": "otx", "label": "AlienVault OTX", "category": "Subdomains & DNS"},
    {"id": "rapiddns", "label": "RapidDNS", "category": "Subdomains & DNS"},
    {"id": "subdomaincenter", "label": "Subdomain Center", "category": "Subdomains & DNS"},
    {"id": "subdomainfinderc99", "label": "Subdomain Finder C99", "category": "Subdomains & DNS"},
    {"id": "threatcrowd", "label": "ThreatCrowd", "category": "Subdomains & DNS"},
    {"id": "robtex", "label": "Robtex", "category": "Subdomains & DNS"},
    {"id": "urlscan", "label": "urlscan.io", "category": "Web & Tech"},
    {"id": "waybackarchive", "label": "Wayback Archive", "category": "Web & Tech", "default": False},
    {"id": "commoncrawl", "label": "Common Crawl", "category": "Web & Tech", "default": False},
    {"id": "duckduckgo", "label": "DuckDuckGo", "category": "Web & Tech"},
    {"id": "gitlab", "label": "GitLab", "category": "Web & Tech"},
    # Keyless search engines theHarvester scrapes for EMAILS/people — the big miss
    # that left us harvesting almost no emails (discover enables these; we didn't).
    # All verified present in the installed theHarvester -b list; the runner's
    # _supported_th_sources filter drops any that a future version renames.
    {"id": "baidu", "label": "Baidu", "category": "Email & People"},
    {"id": "yahoo", "label": "Yahoo", "category": "Email & People"},
    {"id": "brave", "label": "Brave Search", "category": "Email & People"},
    {"id": "thc", "label": "THC", "category": "Email & People"},
]

# Set of every valid `-b` source id we may emit (keyless + every keyed source,
# including extras). Used to defensively filter caller-supplied selections.
_KEYLESS_IDS = {s["id"] for s in KEYLESS_SOURCES}
_KEYED_IDS = set()
for _s in SERVICES:
    if _s.get("th_source"):
        _KEYED_IDS.add(_s["th_source"])
        _KEYED_IDS.update(_s.get("th_extra", []))
VALID_SOURCE_IDS = _KEYLESS_IDS | _KEYED_IDS


def field_value(field: str, creds: dict) -> str:
    """Resolve a credential field: stored creds first, then env (FIELD.upper())."""
    return (creds.get(field) or os.environ.get(field.upper(), "") or "").strip()


def is_configured(service: dict, creds: dict) -> bool:
    """True when every credential field of the service has a value."""
    fields = service.get("fields") or []
    if not fields:
        return False
    return all(field_value(f["key"], creds) for f in fields)


def all_field_keys() -> set[str]:
    """Every credential field name accepted by the /credentials endpoint."""
    return {f["key"] for s in SERVICES for f in (s.get("fields") or [])}


def status_map(creds: dict) -> dict[str, bool]:
    """{service_id: configured?} for the whole registry (back-compat /api-status)."""
    return {s["id"]: is_configured(s, creds) for s in SERVICES}


def services_payload(creds: dict) -> list[dict]:
    """Registry for the credentials UI — fields + configured flag, no secrets."""
    out = []
    for s in SERVICES:
        out.append({
            "id": s["id"], "label": s["label"], "category": s["category"],
            "note": s.get("note", ""), "signup": s.get("signup", ""),
            "fields": [{"key": f["key"], "label": f["label"], "secret": f.get("secret", True)}
                       for f in (s.get("fields") or [])],
            "configured": is_configured(s, creds),
            "theharvester": bool(s.get("th_source")),
        })
    return out


# App-native OSINT services (th_source: None) that ALSO run as part of the passive
# scan and are worth exposing as pickable "Other" sources — i.e. not theHarvester
# `-b` sources, but real scan checks the operator can toggle. serpapi is deliberately
# excluded (it's the engine behind the AI-Recon/Dorks toggles, not a standalone scan
# check); the app-native certspotter is excluded (it duplicates the keyless
# theHarvester certspotter already in section "theharvester").
_OTHER_SCAN_SERVICE_IDS = {"abuseipdb", "numverify"}


def theharvester_picker(creds: dict) -> list[dict]:
    """Per-scan source picker payload, split into two sections:
      - "theharvester": every theHarvester `-b` source (keyless + keyed).
      - "other": app-native OSINT checks that also run in the scan (abuseipdb,
        numverify) — NOT theHarvester sources, but toggleable scan steps.
    Each item carries whether it needs a key and whether that key is configured."""
    out: list[dict] = []
    for s in KEYLESS_SOURCES:
        out.append({"id": s["id"], "label": s["label"], "category": s["category"],
                    "section": "theharvester",
                    "key_required": False, "configured": True,
                    "recommended": s.get("default", True)})
    for s in SERVICES:
        src = s.get("th_source")
        if src:
            out.append({"id": src, "label": s["label"], "category": s["category"],
                        "section": "theharvester",
                        "key_required": True, "configured": is_configured(s, creds),
                        "recommended": bool(s.get("recommended")), "signup": s.get("signup", "")})
        elif s["id"] in _OTHER_SCAN_SERVICE_IDS:
            out.append({"id": s["id"], "label": s["label"], "category": s["category"],
                        "section": "other",
                        "key_required": bool(s.get("fields")),
                        "configured": is_configured(s, creds),
                        "recommended": bool(s.get("recommended")), "signup": s.get("signup", "")})
    return out


def default_selected_sources(creds: dict) -> list[str]:
    """Sources selected by default: keyless theHarvester sources not flagged
    `default: False` (slow/broken ones stay selectable but off by default) + every
    configured keyed theHarvester source + every configured app-native "Other" check.
    So a keyed source (theHarvester or Other) is on by default once its key exists."""
    sel = [s["id"] for s in KEYLESS_SOURCES if s.get("default", True)]
    for s in SERVICES:
        if s.get("th_source") and is_configured(s, creds):
            sel.append(s["th_source"])
            sel.extend(s.get("th_extra", []))
        elif s["id"] in _OTHER_SCAN_SERVICE_IDS and is_configured(s, creds):
            sel.append(s["id"])
    return sorted(set(sel))


def resolve_sources(selected: list[str] | None, creds: dict) -> str:
    """Build the theHarvester `-b` CSV from a caller's selection.

    Keyless sources pass through; keyed sources are included only when their key
    is configured (so a checked-but-unconfigured source can't abort the run). A
    keyed source's `th_extra` aliases (e.g. chaos↔projectdiscovery) ride along."""
    if selected is None:
        chosen = set(default_selected_sources(creds))
    else:
        want = set(selected)
        chosen = {s for s in want if s in _KEYLESS_IDS}
        for s in SERVICES:
            src = s.get("th_source")
            if not src:
                continue
            aliases = {src, *s.get("th_extra", [])}
            if (want & aliases) and is_configured(s, creds):
                chosen |= aliases
    # Guarantee at least the core keyless set so the run always produces output.
    chosen |= {"crtsh", "hackertarget", "otx", "rapiddns"}
    chosen &= VALID_SOURCE_IDS
    return ",".join(sorted(chosen))


def keys_to_sync(creds: dict) -> list[tuple[str, dict]]:
    """[(yaml_stanza, {yaml_subfield: value})] for every configured keyed source,
    ready to write into theHarvester's api-keys.yaml."""
    out: list[tuple[str, dict]] = []
    for s in SERVICES:
        if not s.get("th_source") or not is_configured(s, creds):
            continue
        stanza = s.get("th_stanza", s["th_source"])
        vals = {yaml_field: field_value(cred_field, creds)
                for cred_field, yaml_field in (s.get("th_map") or {}).items()}
        vals = {k: v for k, v in vals.items() if v}
        if vals:
            out.append((stanza, vals))
    return out

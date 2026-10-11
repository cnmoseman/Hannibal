"""Full OSINT report builder (the interactive/full HTML report) — extracted from
osint.py. Self-contained: shared low-level utils come from report_common, the DNS map
from dns_map, dork normalisation from dorks. osint.py imports _build_report_html for its
report endpoint; exec_report imports a few report-wide helpers from here.
"""
from __future__ import annotations

import io
import ipaddress
import json
import logging
import re
import zipfile

from src.api.routes.report_common import (_esc, _now, fmt_ts, _BRAND,
                                           report_head_open, REPORT_HTML_CLOSE)
from src.osint import screenshots as screenshot_svc
from src import secrets_scan
from src.api.routes.report_assets import (  # noqa: F401  re-exported + used internally
    _REPORT_RULES, _REPORT_THEME_CSS, _REPORT_PRINT_CSS, _REPORT_V2_CSS,
    _REPORT_DEDUPE_CSS, _REPORT_SCRIPT, _REPORT_V2_SCRIPT, _SURUS_REPORT_CSS,
)
from src.api.routes.report_findings_body import (  # noqa: F401  re-exported + used internally
    _nuclei_grouped_body, _cve_severity, _CVE_REF_SITES, _CVE_ID_RE,
    _cve_id_link, _cve_ref_links, _cve_grouped_body, _web_grouped_body,
)
from src.api.routes.report_scan_commands import (  # noqa: F401  re-exported + used internally
    _scan_cmd_str, _scan_cmd_result, _scan_commands, _cmd_row,
)
from src.api.routes.report_blocks import (  # noqa: F401  re-exported + used internally
    _sec_id, _REPORT_SECTION_GROUPS, report_section_catalogue,
    _sec, _table, _chip_grid, _md_lite, _SEV_RANK, _SEV_COLOR,
    REPORT_V2, REPORT_DEDUPE, REPORT_HIDE_EMPTY,
)
from src.api.routes.report_dork import (  # noqa: F401  re-exported + used internally
    _dork_findings_body, _manual_dork_entries, _manual_dork_body, _dork_verified_body,
)
from src.api.routes.report_surus import (  # all used internally; also re-exported for exec_report
    _surus_findings, _surus_commands, _surus_section_html,
)
from src.api.routes.report_people import (  # noqa: F401  re-exported + used internally
    _identify_hash, _dehashed_table_html, _hibp_html, _ai_recon_table,
    _people_table_html, _breach_table_html, _count_masked_cred_fields,
    _role_tier,  # imported by tests/test_report_bundle.py
)
from src.api.routes.report_sections import (  # noqa: F401  re-exported + used internally
    _SECTION_BUILDERS, _RATING_COLOR, _SecCtx, _active_recon_html,
    _cve_rating_chip, _dns_records_html, _finding_cve_meta, _node_findings_count,
    _node_label, _not_installed_notice, _promoted_findings_html,
)

log = logging.getLogger(__name__)

# Sentinel where the redaction banner is spliced in after the final secrets sweep. An HTML
# comment so it is inert if (defensively) it ever survives, and distinctive enough that the
# patterns sweep can never touch it.
_REDACT_BANNER_MARK = "<!--HANNIBAL_REDACT_BANNER-->"


_DEFAULT_THEME = {
    "bg": "#0a0a0a", "panel": "#111111", "surface": "#1a1a1a", "border": "#2a2a2a",
    "bronze": "#c08a3e", "bronze_bright": "#e0b063", "text": "#f0f0f0", "muted": "#888888",
    "green": "#22c55e", "red": "#ef4444", "orange": "#ff9f0a", "yellow": "#eab308", "blue": "#3b82f6",
    # Finding-severity scale ("Colorblind-Safe", dark values — matches the app --sev-* tokens).
    # Listed here so the sanitizer's key allowlist admits forwarded sev values, and so the dark
    # default fallback suits the dark default background.
    "sev_critical": "#ea5f56", "sev_high": "#f0902f", "sev_medium": "#e0c24e",
    "sev_low": "#34c39a", "sev_info": "#56a8e6",
}

# Theme values arrive from URL query params (attacker-controllable) and are spliced
# straight into the stylesheet, so they must be strictly color-shaped. Allowlist ONLY:
# hex colors, plain keywords (e.g. transparent), numbers+units, and the safe color
# functions rgb/rgba/hsl/hsla whose interior is limited to digits, commas, dots, %,
# slashes and whitespace. Everything else is rejected — notably url(...), @import,
# expression(...), javascript:, backslashes, or any other function — so a crafted
# value can't inject an active/beaconing CSS token (privacy/SSRF) into the report.
_SAFE_THEME_VALUE = re.compile(
    r"^(?:"
    r"#[0-9a-fA-F]{3,8}"                            # hex color
    r"|[a-zA-Z][a-zA-Z-]{0,30}"                     # keyword (transparent, currentColor, …)
    r"|-?\d+(?:\.\d+)?(?:%|px|em|rem|deg|vh|vw)?"    # number + optional unit
    r"|(?:rgb|rgba|hsl|hsla)\([0-9.,%/\s]{1,40}\)"  # safe color function
    r")$"
)


def _report_root_css(theme: dict | None) -> str:
    """Build the :root color block, overriding defaults with the caller-supplied
    live theme (sanitized) so the report matches the system color at generation time."""
    t = dict(_DEFAULT_THEME)
    if theme:
        for k, v in theme.items():
            # Only accept known keys and strictly color-shaped values (prevents CSS
            # injection — see _SAFE_THEME_VALUE; rejects url()/@import/expression()/…).
            if k in t and isinstance(v, str) and _SAFE_THEME_VALUE.match(v.strip()):
                t[k] = v.strip()
    return (
        ":root{"
        f"--bg:{t['bg']};--panel:{t['panel']};--surface:{t['surface']};--border:{t['border']};"
        f"--bronze:{t['bronze']};--bronze-bright:{t['bronze_bright']};--text:{t['text']};--muted:{t['muted']};"
        # --bronze-dim: a dimmed accent, derived from the theme (the bronze block used
        # to hard-set it). Defined here so the full report works without that block.
        f"--bronze-dim:color-mix(in srgb,{t['bronze']} 72%,{t['muted']});"
        f"--green:{t['green']};--red:{t['red']};--orange:{t['orange']};--yellow:{t['yellow']};--blue:{t['blue']};"
        f"--sev-critical:{t['sev_critical']};--sev-high:{t['sev_high']};--sev-medium:{t['sev_medium']};--sev-low:{t['sev_low']};--sev-info:{t['sev_info']};"
        "--mono:'IBM Plex Mono','Fira Code','Cascadia Code',Consolas,monospace;"
        "--sans:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}"
    )


def _aggregate_findings(runs: list[dict]) -> dict:
    """Parse the per-run findings_json events into structured, dedup'd collections
    so the report can render every check's data as searchable sections — with IPs
    associated to subdomains where the source provided them."""
    subs: dict[str, dict] = {}          # host -> {"ips": set, "sources": set}
    wildcards: set[str] = set()
    cohosted: set[str] = set()          # reverse-IP co-tenants (NOT real subdomains)
    ports: list[dict] = []
    web: list[dict] = []
    paths: list[dict] = []
    emails: set[str] = set()
    social: set[str] = set()
    generators: set[str] = set()
    dns: dict[str, dict] = {}           # target -> records
    dns_graph: dict = {}                # dnsdumpster-style resolved graph
    whois: dict[str, dict] = {}         # target -> parsed
    asn: list[dict] = []
    wb_urls: set[str] = set()
    wb_sensitive: list[dict] = []
    mail: list[dict] = []
    lookalikes: list[dict] = []          # dnstwist registered permutations
    uninstalled: set[str] = set()        # checks whose CLI tool reported installed=False
    zone: dict = {}                      # zone-transfer (AXFR) result
    nuclei: list[dict] = []              # nuclei vuln/misconfig findings
    cves: list[dict] = []                # CVE-correlation findings (product → known CVEs)
    shodan: list[dict] = []
    censys: list[dict] = []
    abuseipdb: list[dict] = []
    s3scanner: list[dict] = []           # open cloud-storage buckets (S3Scanner)
    cloud_enum: list[dict] = []          # multi-cloud asset exposure (cloud-enum)
    darkweb: list[dict] = []
    phone: list[dict] = []
    people: list[dict] = []              # named people (SEC EDGAR / ARIN)
    email_format: str = ""               # inferred org email naming convention
    tech_stack: set[str] = set()         # AI-Recon discovered technologies
    ai_recon_creds: list[dict] = []      # AI-Recon leaked credential references
    ai_recon_infra: list[dict] = []      # AI-Recon infrastructure findings
    manual_hosts: set[str] = set()       # operator-injected hosts (manual add-targets)
    manual_ips: set[str] = set()         # operator-injected IPs
    rdap: dict = {}                      # domain registration (RDAP)
    related_domains: list[str] = []      # reverse-WHOIS shared-registrant domains
    breach_creds: list[dict] = []        # breach lookups of discovered emails (opt-in)
    github_secrets: list[dict] = []      # trufflehog-verified secrets from public GitHub repos
    github_endpoints: set[str] = set()   # endpoints mentioning the domain (GitHub code search)
    msft: dict = {}                      # Microsoft 365 / Entra tenant map

    def add_sub(host, ip=None, source=None):
        host = str(host or "").strip().lower().rstrip(".")
        if not host or host.startswith("*."):
            return
        e = subs.setdefault(host, {"ips": set(), "sources": set()})
        if ip:
            # Store only genuine IPs. Some sources (e.g. the Pentest-Tools export)
            # put a status string like "Did not resolve." in the IP column; that's
            # not an address, so it must never land in the set — a host left with no
            # valid IP then falls out of the report's resolved-subdomains filter.
            ip_s = str(ip).strip()
            try:
                ipaddress.ip_address(ip_s)
                e["ips"].add(ip_s)
            except ValueError:
                pass
        if source:
            e["sources"].add(source)

    for r in runs:
        target = r.get("target", "")
        try:
            events = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            events = []
        for f in events:
            if not isinstance(f, dict):
                continue
            check = f.get("check", "")
            data = f.get("data", {})
            if not isinstance(data, dict):
                continue
            if data.get("installed") is False:
                uninstalled.add(check)
            if check == "breach_creds" and isinstance(data.get("results"), list):
                breach_creds.append(data)
            if check == "cert_transparency":
                for s in (data.get("subdomains") or data.get("unique_names") or []):
                    add_sub(s, source="CT")
                for w in (data.get("wildcards") or []):
                    if w:
                        wildcards.add(str(w))
            elif check == "subdomains":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "hostsearch")
                    else:
                        add_sub(s, source="hostsearch")
            elif check == "pentest_tools_subs":
                # Imported from a Pentest-Tools.com scan — treated as passive subdomains.
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "Pentest-Tools")
                    else:
                        add_sub(s, source="Pentest-Tools")
            elif check == "gowitness_subs":
                # Hosts an uploaded gowitness capture looked at (url + redirect final_url) —
                # in-scope ones not already known, folded in as confirmed live subdomains.
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "gowitness")
                    else:
                        add_sub(s, source="gowitness")
            elif check == "dns":
                recs = data.get("records") or {}
                if recs:
                    dns[target] = recs
                    for ip in recs.get("A", []):
                        add_sub(target, ip, "dns")
            elif check == "whois":
                p = data.get("parsed") or {}
                if p:
                    whois[target] = p
            elif check == "asn":
                if data.get("raw"):
                    asn.append({"ip": data.get("ip", ""), "raw": str(data.get("raw", ""))[:300]})
            elif check == "dns_graph":
                if data.get("nodes"):
                    dns_graph = data
            elif check == "reverse_ip":
                # Co-located on the same IP — kept separate from real subdomains.
                for hh in (data.get("hosts") or []):
                    if hh:
                        cohosted.add(str(hh).strip().lower())
            elif check == "port_scan":
                for p in (data.get("open_ports") or []):
                    if isinstance(p, dict):
                        ports.append({"target": target, "port": p.get("port", ""), "banner": p.get("banner", "")})
            elif check == "http_probe":
                best = data.get("best") or {}
                if isinstance(best, dict) and best.get("status"):
                    web.append({"url": best.get("url", ""), "status": best.get("status", ""),
                                "title": best.get("title", ""),
                                "tech": ", ".join(best.get("technologies", []) or [])})
            elif check == "common_paths":
                for p in (data.get("found") or []):
                    if isinstance(p, dict):
                        paths.append({"target": target, "path": p.get("path", ""), "status": p.get("status", "")})
            elif check == "theharvester":
                for h in (data.get("hosts") or []):
                    if isinstance(h, dict):
                        add_sub(h.get("host", ""), h.get("ip"), "theHarvester")
                for e in (data.get("emails") or []):
                    if e:
                        emails.add(str(e))
            elif check == "subfinder":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "subfinder")
                    else:
                        add_sub(s, source="subfinder")
            elif check == "amass":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "amass")
                    else:
                        add_sub(s, source="amass")
            elif check == "sublist3r":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "sublist3r")
                    else:
                        add_sub(s, source="sublist3r")
            elif check == "dnsrecon":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "dnsrecon")
                    else:
                        add_sub(s, source="dnsrecon")
            elif check == "ai_recon":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "AI-Recon")
                    else:
                        add_sub(s, source="AI-Recon")
                for e in (data.get("emails") or []):
                    if e:
                        emails.add(str(e))
                for p in (data.get("people") or []):
                    if isinstance(p, dict) and p.get("name"):
                        people.append({**p, "source": p.get("source", "AI-Recon")})
                for t in (data.get("tech_stack") or []):
                    if t:
                        tech_stack.add(str(t))
                for c in (data.get("credentials") or []):
                    if isinstance(c, dict) and c.get("detail"):
                        ai_recon_creds.append(c)
                for i in (data.get("infrastructure") or []):
                    if isinstance(i, dict) and i.get("detail"):
                        ai_recon_infra.append(i)
            elif check == "people":
                if data.get("email_format"):
                    email_format = str(data.get("email_format"))
                for p in (data.get("people") or []):
                    if isinstance(p, dict) and p.get("name"):
                        people.append(p)
                        for e in (p.get("emails") or []):
                            if e:
                                emails.add(str(e))
            elif check == "rdap":
                if data.get("found"):
                    rdap = data
                    for e in (data.get("emails") or []):
                        if e:
                            emails.add(str(e))
            elif check == "reverse_whois":
                for d in (data.get("domains") or []):
                    if d:
                        related_domains.append(str(d))
            elif check == "content_harvest":
                for e in (data.get("emails") or []):
                    emails.add(str(e))
                for s in (data.get("social") or []):
                    social.add(str(s))
                if data.get("generator"):
                    generators.add(str(data.get("generator")))
            elif check == "wayback":
                for u in (data.get("urls") or []):
                    if isinstance(u, dict) and u.get("url"):
                        wb_urls.add(u["url"])
                for u in (data.get("sensitive") or []):
                    if isinstance(u, dict):
                        wb_sensitive.append(u)
            elif check == "mail_auth":
                mail.append(data)
            elif check == "dnstwist":
                for r in (data.get("registered") or []):
                    if isinstance(r, dict) and r.get("domain"):
                        lookalikes.append(r)
            elif check == "zone_transfer":
                if data.get("nameservers"):
                    zone = data
            elif check == "nuclei":
                for f in (data.get("findings") or []):
                    if isinstance(f, dict) and f.get("name"):
                        nuclei.append(f)
            elif check == "cve_correlate":
                for p in (data.get("products") or []):
                    if isinstance(p, dict) and p.get("cves"):
                        cves.append(p)
            elif check == "github":
                if data.get("configured"):
                    for s in (data.get("subdomains") or []):
                        add_sub(s, source="GitHub")
                    for e in (data.get("endpoints") or []):
                        if e:
                            github_endpoints.add(str(e))
                    for sec in (data.get("secrets") or []):
                        if isinstance(sec, dict):
                            github_secrets.append(sec)
            elif check == "msft":
                if data.get("uses_m365"):
                    msft = data
            elif check == "otx_urls":
                for u in (data.get("urls") or []):    # fold OTX historical URLs into the URL set
                    if u:
                        wb_urls.add(str(u))
            elif check == "tls":
                # SAN entries on the target's cert are free, confirmed subdomains.
                for h in (data.get("san_hosts") or []):
                    if h and not str(h).startswith("*."):
                        add_sub(h, source="TLS SAN")
            elif check == "shodan" and data.get("configured") is not False:
                shodan.append(data)
            elif check == "censys" and data.get("configured") and not data.get("error"):
                # Skip 'no data'/error shells (they rendered as an empty "— AS  country:
                # services:" box). Keep only entries with real observed data.
                if data.get("asn") or data.get("services"):
                    censys.append(data)
            elif check == "abuseipdb" and data.get("configured") is not False:
                abuseipdb.append(data)
            elif check == "s3scanner" and data.get("installed") is not False:
                if data.get("buckets"):
                    s3scanner.append(data)
            elif check == "cloud_enum" and data.get("installed") is not False:
                if data.get("findings"):
                    cloud_enum.append(data)
            elif check == "darkweb":
                for it in (data.get("results") or []):
                    if isinstance(it, dict):
                        darkweb.append(it)
            elif check == "phone" and data.get("valid") is not None:
                phone.append(data)
            elif check == "manual_import":
                for hh in (data.get("hosts") or []):
                    h = str(hh).strip().lower()
                    if h:
                        manual_hosts.add(h)
                        add_sub(h, source="Manual add")     # surfaces in Subdomains if it later resolves
                for ii in (data.get("ips") or []):
                    ip_s = str(ii).strip()
                    if ip_s:
                        manual_ips.add(ip_s)

    return {
        "subs": subs, "wildcards": sorted(wildcards), "cohosted": sorted(cohosted),
        "ports": ports, "web": web, "paths": paths,
        "emails": sorted(emails), "social": sorted(social), "generators": sorted(generators),
        "dns": dns, "dns_graph": dns_graph, "whois": whois, "asn": asn,
        "wayback": {"urls": sorted(wb_urls), "sensitive": wb_sensitive},
        "mail": _dedupe_mail(mail), "lookalikes": lookalikes, "zone": zone,
        "nuclei": nuclei, "cves": cves,
        "shodan": _dedupe_by_ip(shodan), "censys": _dedupe_by_ip(censys),
        "abuseipdb": _dedupe_by_ip(abuseipdb), "s3scanner": s3scanner,
        "cloud_enum": cloud_enum,
        "darkweb": darkweb, "phone": phone,
        "people": _dedupe_people(people), "email_format": email_format,
        "rdap": rdap, "related_domains": sorted(set(related_domains)),
        "breach_creds": breach_creds, "uninstalled": sorted(uninstalled),
        "tech_stack": sorted(tech_stack),
        "ai_recon_creds": _dedupe_rows(ai_recon_creds, ("type", "detail", "url")),
        "ai_recon_infra": _dedupe_rows(ai_recon_infra, ("type", "detail", "url")),
        "github_secrets": github_secrets, "github_endpoints": sorted(github_endpoints),
        "msft": msft,
        "manual_targets": {"hosts": sorted(manual_hosts), "ips": sorted(manual_ips)},
    }


def _dedupe_people(people: list[dict]) -> list[dict]:
    """Collapse repeated person rows across runs by (name, source). Also drops role-account
    placeholders (e.g. '(role account)') so the People list stays real named individuals —
    cleans up historical scans stored before that filter moved to collection time."""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for p in people:
        name = (p.get("name") or "").strip()
        key = (name.lower(), p.get("source", ""))
        if not key[0] or name.startswith("(") or key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _dedupe_mail(mail: list[dict]) -> list[dict]:
    """One mail-auth posture per domain. Re-scanning the same target stores an
    identical mail_auth record per run, so N historical scans render N copies."""
    by_domain: dict[str, dict] = {}
    for m in mail:
        key = str(m.get("domain") or "").strip().lower() or json.dumps(m, sort_keys=True, default=str)
        by_domain[key] = m                     # last (most recent run) wins
    return list(by_domain.values())


def _dedupe_by_ip(items: list[dict]) -> list[dict]:
    """One record per IP for host-view checks (Shodan / Censys / AbuseIPDB), which
    otherwise repeat once per scan of the same target."""
    by_ip: dict[str, dict] = {}
    for d in items:
        key = str(d.get("ip") or "").strip() or json.dumps(d, sort_keys=True, default=str)
        by_ip[key] = d
    return list(by_ip.values())


def _dedupe_rows(items: list[dict], keys: tuple[str, ...]) -> list[dict]:
    """Drop exact-duplicate rows (same values across `keys`) — AI-Recon aggregates
    credential/infra hits across every query and run, producing repeat rows."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for d in items:
        sig = tuple(str(d.get(k, "")).strip() for k in keys)
        if sig in seen:
            continue
        seen.add(sig)
        out.append(d)
    return out


def rewrite_screenshot_urls(html_str: str, eng_id: str) -> str:
    """Point the report's screenshot <img>/links at bundle-relative paths instead of the
    live /api endpoint, so the report renders offline from a downloaded folder."""
    if not eng_id:
        return html_str
    return html_str.replace(f"/api/osint/screenshot/{eng_id}/", "screenshots/")


def build_report_bundle(eng: dict, runs: list[dict], findings: list[dict],
                        commands: list[dict] | None = None,
                        theme: dict | None = None, redact: bool = True) -> bytes:
    """Self-contained .zip of the full OSINT report for offline viewing.

    Contains index.html (inline CSS + JS, screenshot URLs rewritten to relative) plus the
    screenshots/ folder it references. Unzip and open index.html — the full, interactive
    report works with no server. Returns the zip bytes.

    ``redact`` (default on) masks live credentials before the report is written into the
    hand-off zip — this copy is explicitly built to be handed to anyone off-box.
    """
    eng_id = eng.get("id", "")
    # for_bundle=True drops the in-report "Download" link — this IS the downloaded
    # copy, so a link back to the live /report/bundle endpoint would be dead offline.
    page = _build_report_html(eng, runs, findings, commands=commands, theme=theme,
                              for_bundle=True, redact=redact)
    page = rewrite_screenshot_urls(page, eng_id)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.html", page)
        shot_dir = screenshot_svc.SHOT_ROOT / eng_id if eng_id else None
        if shot_dir and shot_dir.is_dir():
            from src.safeguards import artifact_store, secrets
            for p in sorted(shot_dir.glob("*.png")):
                # Ship plaintext PNGs in the offline bundle: decrypt an at-rest-encrypted file,
                # pass a legacy plaintext one through. Skip (don't abort the whole report) if the
                # vault is locked so an encrypted shot can't be decrypted.
                try:
                    data = artifact_store.read_bytes(p)
                except secrets.SecretsError:
                    continue
                if data is not None:
                    z.writestr(f"screenshots/{p.name}", data)
    return buf.getvalue()


def _build_report_html(eng: dict, runs: list[dict], findings: list[dict],
                       commands: list[dict] | None = None,
                       theme: dict | None = None, want_print: bool = False,
                       for_bundle: bool = False, tz: str = "UTC", hour: str = "24",
                       include: set[str] | None = None, redact: bool = True) -> str:
    commands = commands or []
    breach_findings = [f for f in findings if f.get("source") in ("dehashed", "hibp", "breach")]
    dork_findings = [f for f in findings if f.get("source") in ("dork", "dorks")]
    verified_findings = [f for f in findings if f.get("source") == "dork_verified"]
    manual_dork_findings = [f for f in findings if f.get("source") == "dork_manual"]
    # Recon-type entries (subdomains/assets, e.g. imported from Pentest-Tools) are NOT
    # operator findings — they belong to the Subdomains section, not Manual Findings.
    manual_findings = [f for f in findings
                       if f not in breach_findings and f not in dork_findings
                       and f not in verified_findings and f not in manual_dork_findings
                       and f.get("finding_type") not in ("subdomain", "asset")
                       # Surus raw run rows get their own section (below), not the manual blob.
                       and f.get("source") not in ("asset_score", "initial_access", "surus")]
    a = _aggregate_findings(runs)
    # Report only subdomains that RESOLVED to an IP (operator preference) — the same
    # IP-centric filter the DNS map uses; unresolved CT/PTR noise is excluded.
    subs = {h: e for h, e in (a["subs"] or {}).items() if e.get("ips")}
    ports, web = a["ports"], a["web"]
    scan_cmds = _scan_commands(runs)
    total_cmds = len(scan_cmds) + len(commands)
    eng_id = eng.get("id", "")
    shots = screenshot_svc.list_screenshots(eng_id) if eng_id else []

    # Full/operator report follows the live SYSTEM theme (dark, oxblood, etc.) passed
    # in via query params — we intentionally DON'T append _REPORT_THEME_CSS (the fixed
    # light-bronze override), unlike the Executive/parser/autopilot reports which keep
    # it as their clean client-facing palette.
    css = _report_root_css(theme) + _REPORT_RULES + _REPORT_PRINT_CSS
    if REPORT_V2:
        css += _REPORT_V2_CSS
    if REPORT_DEDUPE:
        css += _REPORT_DEDUPE_CSS

    h: list[str] = []
    h.append(report_head_open(f"{_BRAND} — Technical Report — {_esc(eng.get('name', 'Engagement'))}", css))

    # Classic keeps a floating action button; v2 folds it into the slim sticky search
    # bar rendered lower down. Both offer "Download" (a self-contained .zip of this
    # report) rather than browser Print-to-PDF; suppressed in the offline bundle copy.
    if not REPORT_V2 and not for_bundle:
        h.append("<div class='toolbar'>"
                 f"<a class='dl' href='/api/osint/report/bundle/{_esc(eng_id)}' download "
                 "title='Download this report as a self-contained .zip'>↓ Download</a></div>")
    h.append("<div class='wrap'>")

    # Header / brand
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Technical Report — {_esc(eng.get('name', 'Engagement'))}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(fmt_ts(_now(), tz, hour))} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Engagement ID: {_esc(eng.get('id', ''))}</div>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final
    # secrets sweep at the end of the function, once the mask counts are known.
    h.append(_REDACT_BANNER_MARK)

    # Summary cards. In v2 each tile deep-links to its section (native <details>
    # auto-opens on fragment nav); a severity roll-up sits above them so "is
    # anything bad here?" is answerable at a glance, before any scrolling.
    _cards = [(len(subs), "Subdomains", "Subdomains"), (len(ports), "Open ports", "Open Ports"),
              (len(web), "Web services", "Web Services"), (len(a["emails"]), "Emails", "Emails"),
              (len(shots), "Screenshots", "Screenshots"), (len(breach_findings), "Breach", "Breach Results"),
              (total_cmds, "Commands", "Commands"), (len(runs), "Scans", "Raw Findings")]
    if REPORT_V2:
        # Headline severity reflects the engagement's PROMOTED findings — the same set this
        # report renders and that the Findings tab / Findings Report / chat report — so the
        # top-of-report count is consistent across the product. (It was Nuclei-scan-only before,
        # which disagreed with everything else, e.g. 2-crit here vs 11-crit in the Findings tab.)
        try:
            from src import findings_store as _fs
            _promoted = _fs.list_findings(eng.get("id", ""), promoted_only=True)
            sev = _fs.severity_rollup(_promoted)["counts"]
        except Exception:
            _promoted, sev = [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        kev = sum(1 for p in (a.get("cves") or []) for c in (p.get("cves") or []) if c.get("kev"))
        if _promoted or a.get("cves"):
            # crit/high/med/low deep-link to the Findings section they now summarize; KEV keeps
            # its own link to CVE Correlation (a distinct, CVE-specific metric).
            find_id, cve_id = _sec_id("Findings"), _sec_id("CVE Correlation")
            h.append("<div class='sevstrip'>")
            for cls, num, lab, tgt in [("crit", sev.get("critical", 0), "Critical", find_id),
                                       ("high", sev.get("high", 0), "High", find_id),
                                       ("med", sev.get("medium", 0), "Medium", find_id),
                                       ("low", sev.get("low", 0), "Low", find_id),
                                       ("kev", kev, "KEV CVEs", cve_id)]:
                z = " z" if not num else ""
                h.append(f"<a class='sevtile {cls}{z}' href='#{tgt}'>"
                         f"<span class='n'>{num}</span><span class='l'>{lab}</span></a>")
            total_sev = sum(sev.get(k, 0) for k in ("critical", "high", "medium", "low")) + kev
            if not total_sev:
                h.append("<a class='sevtile clean' href='#" + find_id + "'>"
                         "<span class='n'>0</span><span class='l'>Flagged</span></a>")
            h.append("</div>")
        h.append("<div class='cards'>")
        for n, label, tgt in _cards:
            if REPORT_HIDE_EMPTY and not n:      # its section was dropped — no dead tile/link
                continue
            h.append(f"<a class='card' href='#{_sec_id(tgt)}'><div class='n'>{n}</div>"
                     f"<div class='l'>{label}</div></a>")
        h.append("</div>")
    else:
        h.append("<div class='cards'>")
        for n, label, _tgt in _cards:
            if REPORT_HIDE_EMPTY and not n:
                continue
            h.append(f"<div class='card'><div class='n'>{n}</div><div class='l'>{label}</div></div>")
        h.append("</div>")

    # ── Build sections: each builder appends its (name, count, body, open_)
    #    tuple(s); core sections always, enrichment only when they have data. ──
    ctx = _SecCtx(
        eng=eng, eng_id=eng_id, runs=runs, a=a, subs=subs, ports=ports, web=web,
        shots=shots, scan_cmds=scan_cmds, commands=commands,
        breach_findings=breach_findings, dork_findings=dork_findings,
        verified_findings=verified_findings, manual_dork_findings=manual_dork_findings,
        manual_findings=manual_findings, tz=tz, hour=hour, redact=redact,
        dedupe=REPORT_DEDUPE, surus_findings=_surus_findings(eng_id))
    sections: list[tuple] = []
    for _build in _SECTION_BUILDERS:
        _build(ctx, sections)

    # Section picker: when `include` is given (a set of _sec_id ids), keep only the selected
    # sections. Sections NOT in the catalogue are fail-open (always kept), so a newly-added
    # section never silently vanishes when the user picks a subset.
    if include is not None:
        _known = {_sec_id(lbl) for _grp, labels in _REPORT_SECTION_GROUPS for lbl in labels}
        sections = [s for s in sections if _sec_id(s[0]) not in _known or _sec_id(s[0]) in include]

    # Drop empty sections (count 0) — including "tool not installed" notices — so the
    # report carries only sections with real data. Done here, after every append, so the
    # TOC / filter chips / body all stay in sync from the one filtered list.
    if REPORT_HIDE_EMPTY:
        sections = [s for s in sections if s[1]]

    # ── Sticky table-of-contents rail (v2) — jump to any of the ~35 sections with
    #    live counts + a severity dot on the risk sections; scroll-spy highlights the
    #    current one. Fixed-position, so it doesn't disturb the centred column; it is
    #    hidden in print and collapses to the "☰ Contents" overlay on narrow screens. ──
    if REPORT_V2:
        _risk = ("Nuclei", "CVE", "Breach", "Zone Transfer", "Takeover", "Open Cloud", "Cloud Asset")
        h.append("<nav class='toc'><h4>Contents</h4>")
        for name, count, _b, _o in sections:
            dot = "crit" if (count and any(r in name for r in _risk)) else ""
            sid = _sec_id(name)
            h.append(f"<a href='#{sid}' data-target='{sid}'><span class='dot {dot}'></span>"
                     f"<span>{_esc(name)}</span><span class='tc'>{count}</span></a>")
        h.append("</nav>")

    # ── Search + filter toolbar (chips reflect the sections that exist) ──
    # v2: one slim sticky bar — search, a "Filter" toggle that reveals the chip row
    # (hidden by default so it isn't a 35-chip wall), Expand/Collapse all, the
    # Contents toggle (narrow screens) and Save-as-PDF. Classic: the original bar
    # with the chip row always shown and the separate floating PDF button.
    h.append("<div class='tools'><div class='searchbar'>")
    h.append("<input id='q' type='search' placeholder='Search everything — subdomains, IPs, ports, DNS, commands, breaches…'>")
    if REPORT_V2:
        h.append("<button class='tbtn' id='filterToggle'>Filter ▾</button>")
    h.append("<button class='tbtn' id='expand'>Expand all</button><button class='tbtn' id='collapse'>Collapse all</button>")
    if REPORT_V2:
        h.append("<button class='tbtn toc-toggle' id='tocToggle'>☰ Contents</button>")
        if not for_bundle:
            # Filename mirrors the bundle endpoint's Content-Disposition so the
            # fetch-blob download (see _REPORT_V2_SCRIPT) names the file identically.
            _dl_slug = re.sub(r"[^A-Za-z0-9_.-]", "_", (eng.get("name") or eng_id))[:40] or "report"
            h.append(f"<a class='tbtn' id='dlBtn' data-filename='hannibal_report_{_esc(_dl_slug)}.zip' "
                     f"href='/api/osint/report/bundle/{_esc(eng_id)}' "
                     "download title='Download this report as a self-contained .zip'>↓ Download</a>")
    h.append("</div><div class='fchips' id='fchips'>")
    for name, _c, _b, _o in sections:
        h.append(f"<span class='fchip' data-sec='{_esc(name)}'>{_esc(name)}</span>")
    h.append("</div></div>")

    # ── Emit sections. In v2 every section starts collapsed (overview-first: the
    #    tiles + TOC give the map, you open only what you want); classic keeps the
    #    per-section open/closed defaults. ──
    for name, count, body, open_ in sections:
        h.append(_sec(name, count, body, open_=(open_ and not REPORT_V2)))

    h.append(f"<div class='foot'>Authorized engagement use only · Crafted by {_BRAND}</div>")
    h.append("</div>")  # .wrap
    h.append(_REPORT_SCRIPT)
    if REPORT_V2:
        h.append(_REPORT_V2_SCRIPT)
    if want_print:
        h.append("<script>window.addEventListener('load',function(){ohOpenAll();setTimeout(function(){window.print();},350);});</script>")
    h.append(REPORT_HTML_CLOSE)
    page = "".join(h)

    # Final secrets pass. Layer 1 (cell/free-text masking above) already handled the
    # known credential cells and high-risk free-text; this Layer-2 patterns-only sweep
    # catches distinctive-shape keys/tokens still embedded anywhere in the assembled page.
    # Then splice the honest redaction banner in at its header placeholder.
    if redact:
        page, summ = secrets_scan.redact_html(page)
        masked_fields = _count_masked_cred_fields(a, breach_findings)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, masked_fields), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


# ════════════════════════════════════════════════════════════════════════════
#  SURUS REPORT  —  standalone deliverable scoped to the loud offensive pass only
#  (Nuclei vulns, correlated CVEs, exposed paths). Same clean bronze palette as the
#  Executive report; distinct from the full Technical report, which folds Surus into
#  one of its ~35 sections. This one IS the Surus findings and nothing else.
# ════════════════════════════════════════════════════════════════════════════


def _build_surus_report_html(eng: dict, theme: dict | None = None, want_print: bool = False,
                             tz: str = "UTC", hour: str = "24", redact: bool = True) -> str:
    """A focused HTML report of only the engagement's Surus findings. Reuses the shared
    report chrome + the bronze client-facing palette so it prints/PDFs cleanly."""
    eng_id = eng.get("id", "")
    items = _surus_findings(eng_id)
    count, body = _surus_section_html(items)

    css = (_report_root_css(theme) + _REPORT_RULES + _SURUS_REPORT_CSS
           + _REPORT_THEME_CSS + _REPORT_PRINT_CSS)
    h: list[str] = [report_head_open(
        f"{_BRAND} — Surus Report — {_esc(eng.get('name', 'Engagement'))}", css)]
    # Fixed Download-PDF action (hidden in print) — matches the other deliverables.
    h.append(f"<div class='rtoolbar'><a href='/api/surus/report/{_esc(eng_id)}?fmt=pdf' "
             "title='Download this Surus report as a PDF'>↓ Download PDF</a></div>")
    h.append("<div class='wrap'>")
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Surus Report — {_esc(eng.get('name', 'Engagement'))}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(fmt_ts(_now(), tz, hour))} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Engagement ID: {_esc(eng_id)}</div>")
    # Targets actually assessed (distinct finding hosts), so the report states its own scope.
    _hosts = sorted({(f.get("asset") or "").strip() for f in items if f.get("asset")})
    if _hosts:
        h.append(f"<div class='meta'>Targets assessed: {_esc(', '.join(_hosts))}</div>")
    h.append("<div class='meta'>Scope: the overt offensive scan (Surus) — content discovery, "
             "web-vuln templates, and CVE correlation against in-scope targets.</div>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final sweep.
    h.append(_REDACT_BANNER_MARK)

    # Severity roll-up tiles (mirrors the Technical report's strip).
    sev_counts: dict[str, int] = {}
    for f in items:
        s = (f.get("severity") or "info").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    h.append("<div class='sevstrip'>")
    for cls, key, lab in [("crit", "critical", "Critical"), ("high", "high", "High"),
                          ("med", "medium", "Medium"), ("low", "low", "Low")]:
        n = sev_counts.get(key, 0)
        z = " z" if not n else ""
        h.append(f"<span class='sevtile {cls}{z}'><span class='n'>{n}</span>"
                 f"<span class='l'>{lab}</span></span>")
    if not count:
        h.append("<span class='sevtile clean'><span class='n'>0</span><span class='l'>Findings</span></span>")
    h.append("</div>")

    if count:
        h.append(f"<h2>Surus / Offensive Scan <span class='sec-c'>{count}</span></h2>")
        h.append(f"<div class='block'>{body}</div>")
    else:
        h.append("<div class='empty' style='margin-top:24px'>No Surus findings yet — launch a "
                 "Surus run against an in-scope target, then refresh the findings store.</div>")

    # Commands run — every tool invocation the Surus pass recorded to the audit trail
    # (agent_name 'surus'), in execution order, so the report shows exactly what was run.
    cmd_rows = _surus_commands(eng_id)
    if cmd_rows:
        crows = "".join(
            "<tr class='srow'>"
            f"<td style='white-space:nowrap'>{_esc(fmt_ts(c['timestamp'], tz, hour))}</td>"
            f"<td style='font-family:var(--mono);word-break:break-all'>{_esc(c['command'])}</td>"
            f"<td style='word-break:break-all'>{_esc(c['target'] or '')}</td></tr>"
            for c in cmd_rows)
        h.append(f"<h2>Commands Run <span class='sec-c'>{len(cmd_rows)}</span></h2>")
        h.append("<div class='block'>"
                 "<div class='dim' style='margin-bottom:8px'>Every command the Surus pass "
                 "executed against in-scope targets, in run order.</div>"
                 + _table(["time", "command", "target"], crows) + "</div>")

    h.append(f"<div class='foot'>Authorized engagement use only · Crafted by {_BRAND}</div>")
    h.append("</div>")  # .wrap
    if want_print:
        h.append("<script>window.addEventListener('load',function(){"
                 "setTimeout(function(){window.print();},250);});</script>")
    h.append(REPORT_HTML_CLOSE)
    page = "".join(h)
    # Final secrets sweep — mirror the technical/exec deliverables so a token in a Surus finding
    # endpoint/title can't leave the box in a shareable report. Default-on; /api/surus/report
    # exposes redact=0 as the operator opt-out. Splice the honest banner at its placeholder
    # (no known credential cells in a Surus report, so masked_fields=0).
    if redact:
        page, summ = secrets_scan.redact_html(page)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, 0), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


# ════════════════════════════════════════════════════════════════════════════
#  EXECUTIVE REPORT  —  clean, paginated, client-facing deliverable
#  (title page → TOC → Executive Summary → Scope/Methodology → numbered data
#   sections → appendices). Same bronze Hannibal palette as the interactive
#   report, but laid out as a print/PDF-first document modelled on the
#   ReportTemp template. Distinct from _build_report_html (the operator tool view).
# ════════════════════════════════════════════════════════════════════════════

# Layered on top of _report_root_css + _REPORT_THEME_CSS (bronze :root). Document
# layout — Segoe-style sans body, navy→bronze headings, caption tables, callouts.

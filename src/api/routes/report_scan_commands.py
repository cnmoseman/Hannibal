"""Scan-command reconstruction for the full OSINT report — extracted verbatim
from report_full.py (stage 3 of its decomposition).

Turns each automated scan check into an audit-log-style command entry: a
representative shell command (_scan_cmd_str), a one-line result + ok flag
(_scan_cmd_result), the per-run fold over a run's findings_json (_scan_commands),
and the HTML row renderer shared by operator-run and automated commands (_cmd_row).
Pure except for _cmd_row's secret-redaction of output; depends only on _esc/fmt_ts
(report_common) and secrets_scan.

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _scan_commands` (etc.) keep working unchanged.
"""
from __future__ import annotations

import json

from src import secrets_scan
from src.api.routes.report_common import _esc, fmt_ts


def _scan_cmd_str(target: str, check: str, data: dict) -> str:
    """A representative shell command for an automated scan check (for the report's
    audit-log-style Commands list). Returns '' for checks we don't surface."""
    t = target
    if check == "reverse_ip":
        return f"curl -s 'https://api.hackertarget.com/reverseiplookup/?q={data.get('ip') or '<resolved-ip>'}'"
    if check == "theharvester":
        srcs = data.get("sources") or "<configured sources>"
        return f"theHarvester -d {t} -b {srcs}"
    if check == "subfinder":
        return f"subfinder -d {t} -all -silent"
    if check == "amass":
        return f"amass enum -passive -d {t}"
    if check == "sublist3r":
        return f"sublist3r -d {t} -n"
    if check == "dnsrecon":
        return f"dnsrecon -d {t} -t std -j /dev/stdout"
    if check == "ai_recon":
        return f"# AI-Recon: LLM-generated search queries via {data.get('search_engine', 'web')}"
    if check == "people":
        return (f"# SEC EDGAR company_tickers.json + Form 4 filings; "
                f"ARIN whois.arin.net/rest/ip/<ip> POCs for {t}")
    if check == "rdap":
        return f"curl -s -H 'Accept: application/rdap+json' https://rdap.org/domain/{t}"
    if check == "reverse_whois":
        return f"# WhoisXML Reverse WHOIS API — registrant '{data.get('term') or '<registrant>'}'"
    if check == "shodan":
        return f"shodan host {data.get('ip') or '<resolved-ip>'}"
    if check == "censys":
        return f"censys view {data.get('ip') or '<resolved-ip>'}"
    if check == "abuseipdb":
        return f"abuseipdb check {data.get('ip') or '<resolved-ip>'}"
    return {
        "whois": f"whois {t}",
        "dns": f"dig {t} A AAAA CNAME MX NS SOA TXT CAA SRV",
        "subdomains": f"curl -s 'https://api.hackertarget.com/hostsearch/?q={t}'",
        "cert_transparency": f"curl -s 'https://crt.sh/?q={t}&output=json'   # + Certspotter",
        "asn": f"curl -s 'https://api.hackertarget.com/aslookup/?q={t}'",
        "wayback": f"curl -s 'http://web.archive.org/cdx/search/cdx?url={t}/*&output=json'",
        "mail_auth": f"dig TXT {t}; dig TXT _dmarc.{t}; dig TXT <selector>._domainkey.{t}",
        "dnstwist": f"dnstwist -r {t}",
        "s3scanner": f"s3scanner -bucket-file <candidates-from-{t}> -json -threads 8",
        "cloud_enum": f"cloud_enum -k <keyword-from-{t}> -m <mutations> -f json -l <log>   # AWS/Azure/GCP",
        "zone_transfer": f"for ns in $(dig +short NS {t}); do dig AXFR {t} @$ns; done",
        "phone": f"# numverify validate {t}",
        "darkweb": f"# ahmia.fi search '{t}'",
        "http_probe": f"httpx -u {t} -title -tech-detect -status-code",
        "nuclei": f"nuclei -u https://{t} -u http://{t} -severity medium,high,critical -jsonl",
        "common_paths": f"# probe common paths on {t} (robots.txt, .git/, .env, …)",
        "port_scan": f"# TCP connect scan {t} (top ports)",
        "content_harvest": f"curl -s https://{t}/   # harvest emails / social / generator",
    }.get(check, "")


def _scan_cmd_result(check: str, data: dict, status: str) -> tuple[str, bool]:
    """A one-line result + ok flag for an automated scan check."""
    if status in ("error", "failed") or data.get("error"):
        return (str(data.get("error") or "check failed"), False)
    if check == "whois":
        p = data.get("parsed") or {}
        return (f"registrar: {p.get('registrar', '?')}" if p else "whois retrieved", True)
    if check == "dns":
        recs = data.get("records") or {}
        n = sum(len(v) for v in recs.values())
        return (f"{n} records across {len(recs)} types ({', '.join(recs.keys())})", True)
    if check == "subdomains":
        return (f"{len(data.get('subdomains') or [])} subdomains", True)
    if check == "cert_transparency":
        return (f"{data.get('total', len(data.get('subdomains') or []))} names from CT "
                f"({', '.join(f'{k}:{v}' for k, v in (data.get('sources') or {}).items())})", True)
    if check == "asn":
        return ((str(data.get("raw", "")).splitlines() or ["ok"])[0][:120], True)
    if check == "wayback":
        return (f"{data.get('total', 0)} archived URLs, {len(data.get('sensitive') or [])} sensitive", True)
    if check == "mail_auth":
        return (f"SPF {'yes' if data.get('spf') else 'no'}, "
                f"DMARC {data.get('dmarc_policy') or 'none'}, DKIM {len(data.get('dkim') or [])}", True)
    if check == "reverse_ip":
        return (f"{len(data.get('hosts') or [])} co-hosted domains", True)
    if check == "nuclei":
        if data.get("installed") is False:
            return ("nuclei not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        sc = data.get("severity_counts", {})
        return (f"{data.get('count', 0)} findings ({', '.join(f'{n} {s}' for s, n in sc.items()) or 'none'})", True)
    if check == "dnstwist":
        if data.get("installed") is False:
            return ("dnstwist not installed", False)
        return (f"{data.get('count', 0)} registered lookalikes, {data.get('with_mx', 0)} mail-capable", True)
    if check == "s3scanner":
        if data.get("installed") is False:
            return ("s3scanner not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"{data.get('open_count', 0)} open / {len(data.get('buckets') or [])} existing buckets "
                f"({data.get('candidates_scanned', 0)} candidates)", True)
    if check == "cloud_enum":
        if data.get("installed") is False:
            return ("cloud-enum not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        finds = data.get("findings") or []
        return (f"{data.get('open_count', 0)} public / {len(finds)} cloud assets discovered "
                f"(AWS/Azure/GCP)", True)
    if check == "zone_transfer":
        if data.get("vulnerable"):
            return ("VULNERABLE — zone transfer (AXFR) allowed", False)
        return (f"refused by all {len(data.get('nameservers') or [])} nameservers", True)
    if check == "theharvester":
        if data.get("installed") is False:
            return ("theHarvester not installed", False)
        return (f"{data.get('total_hosts', len(data.get('hosts') or []))} hosts, "
                f"{len(data.get('emails') or [])} emails", True)
    if check == "subfinder":
        if data.get("installed") is False:
            return ("subfinder not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "amass":
        if data.get("installed") is False:
            return ("amass not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "sublist3r":
        if data.get("installed") is False:
            return ("sublist3r not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "dnsrecon":
        if data.get("installed") is False:
            return ("dnsrecon not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "ai_recon":
        if data.get("error"):
            return (f"AI-Recon: {data['error']}", False)
        parts = []
        if data.get("subdomains"):
            parts.append(f"{len(data['subdomains'])} subs")
        if data.get("emails"):
            parts.append(f"{len(data['emails'])} emails")
        if data.get("people"):
            parts.append(f"{len(data['people'])} people")
        if data.get("credentials"):
            parts.append(f"{len(data['credentials'])} cred refs")
        if data.get("infrastructure"):
            parts.append(f"{len(data['infrastructure'])} infra")
        return (f"AI-Recon: {', '.join(parts) or 'no findings'} ({data.get('queries_run', 0)} queries)", bool(parts))
    if check == "people":
        srcs = data.get("sources") or {}
        return (f"{data.get('count', 0)} people (SEC: {srcs.get('sec', '?')}, "
                f"ARIN: {srcs.get('arin', '?')})", True)
    if check == "rdap":
        if data.get("found") is False:
            return (str(data.get("note") or "no RDAP record"), True)
        reg = data.get("registrant") or {}
        who = reg.get("email") or reg.get("org") or reg.get("name") or "redacted"
        return (f"registrar: {data.get('registrar', '?')}, registrant: {who}, "
                f"{len(data.get('emails') or [])} emails", True)
    if check == "reverse_whois":
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"{data.get('count', len(data.get('domains') or []))} domains share the registrant", True)
    if check == "shodan":
        return (f"{len(data.get('ports') or [])} ports, {len(data.get('vulns') or [])} CVEs", True)
    if check == "censys":
        return (f"AS{data.get('asn', '')} {data.get('as_name', '')}, {len(data.get('services') or [])} services", True)
    if check == "abuseipdb":
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"abuse confidence {data.get('abuse_score', 0)}%, {data.get('total_reports', 0)} reports", True)
    if check == "phone":
        return ("valid" if data.get("valid") else "invalid / not found", True)
    if check == "darkweb":
        return (f"{len(data.get('results') or [])} mentions", True)
    if check == "http_probe":
        best = data.get("best") or {}
        return (f"{best.get('url', '')} → {best.get('status', '')}" if best else "no response", True)
    if check == "common_paths":
        return (f"{len(data.get('found') or [])} paths found", True)
    if check == "port_scan":
        return (f"{len(data.get('open_ports') or [])} open ports", True)
    if check == "content_harvest":
        if data.get("challenged"):
            return ("behind anti-bot challenge (Cloudflare/DataDome) — use browser (gowitness) path", False)
        return (f"{len(data.get('emails') or [])} emails, {len(data.get('social') or [])} social links", True)
    return ("completed", True)


def _scan_commands(runs: list[dict]) -> list[dict]:
    """Turn each automated scan check into an audit-log-style command entry."""
    out: list[dict] = []
    for r in runs:
        target = r.get("target", "")
        ts = r.get("finished_at") or r.get("started_at") or ""
        try:
            events = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            events = []
        for f in events:
            if not isinstance(f, dict):
                continue
            check = f.get("check", "")
            data = f.get("data", {}) if isinstance(f.get("data"), dict) else {}
            if check in ("shodan", "censys", "abuseipdb") and data.get("configured") is False:
                continue
            cmd = _scan_cmd_str(target, check, data)
            if not cmd:
                continue
            result, ok = _scan_cmd_result(check, data, str(f.get("status", "")).lower())
            out.append({"command": cmd, "output": result, "exit_code": 0 if ok else 1,
                        "timestamp": ts, "auto": True, "source": f.get("source", "")})
    return out


def _cmd_row(c: dict, tz: str = "UTC", hour: str = "24", redact: bool = False) -> str:
    """Render one command entry (operator-run or automated scan) for the report.

    When ``redact``, the command's stdout is run through the data-layer secrets sweep
    (patterns + entropy) before escaping — tool output routinely echoes tokens/keys."""
    exit_code = c.get("exit_code")
    badge_color = "var(--green)" if exit_code == 0 else "var(--red)"
    tag = ""
    if c.get("auto"):
        src = c.get("source") or ""
        tag = ("<span style='font-family:var(--mono);font-size:9px;padding:1px 5px;border-radius:3px;flex-shrink:0;"
               "background:rgba(var(--bronze-rgb),0.14);color:var(--bronze-bright);"
               f"border:1px solid rgba(var(--bronze-rgb),0.3)'>AUTO{(' · ' + _esc(src)) if src else ''}</span>")
    output = str(c.get("output") or "")
    if redact and output:
        output = secrets_scan.redact_free_text(output)
    pre = ""
    if output.strip():
        clipped = output[:4000] + ("\n… (truncated)" if len(output) > 4000 else "")
        pre = ("<pre style='white-space:pre-wrap;word-break:break-all;margin:6px 0 0;background:var(--bg);"
               "border:1px solid var(--border);border-radius:4px;padding:8px 10px;font-family:var(--mono);"
               f"font-size:10px;color:var(--text)'>{_esc(clipped)}</pre>")
    return (
        "<div class='block srow'>"
        "<div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap'>"
        f"{tag}"
        f"<code style=\"font-family:var(--mono);font-size:12px;color:var(--text);word-break:break-all;flex:1\">$ {_esc(c.get('command', ''))}</code>"
        f"<span style='font-family:var(--mono);font-size:10px;color:{badge_color}'>exit {_esc(exit_code if exit_code is not None else '?')}</span></div>"
        f"<div class='dim' style='margin-top:3px'>{_esc(fmt_ts(c.get('timestamp', ''), tz, hour) if c.get('timestamp') else '')}</div>{pre}</div>"
    )

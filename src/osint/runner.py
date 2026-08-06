"""OSINT runner — orchestrates passive/active checks and generates next steps via LLM."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import AsyncIterator

from src.llm.provider import get_chat_model
from src.osint import passive, active
from src.osint.audit_exec import audit_context

log = logging.getLogger(__name__)

_NEXT_STEPS_PROMPT = """You are a penetration testing specialist analyzing OSINT findings for an authorized engagement.

Target: {target}
Mode: {mode}

OSINT Findings:
{findings_summary}

Based on these findings, suggest 5-8 concrete next steps as penetration testing commands.
For each step output EXACTLY this JSON format (one per line, no markdown):
{{"command": "<shell command>", "rationale": "<why this step>", "technique_id": "<ATT&CK ID or empty>"}}

Focus on: open ports, subdomains, web technologies, interesting services.
Only suggest commands for things actually found — don't hallucinate findings.
Commands must be passive/non-destructive recon only (nmap -sV, gobuster, nikto, whatweb, etc.).
"""


async def run_osint(
    target: str,
    mode: str,  # passive | active | both
    engagement_id: str,
    darkweb: bool = False,
    th_sources: list[str] | None = None,
    ai_recon: bool = True,
    use_serpapi: bool = True,
    company_name: str = "",
    amass: bool = False,
) -> AsyncIterator[dict]:
    """Stream OSINT events. Yields dicts with type in: start, finding, progress, next_steps, done, error."""

    yield {"type": "start", "target": target, "mode": mode}

    all_findings: list[dict] = []

    if mode in ("passive", "both"):
        yield {"type": "progress", "message": "Running passive OSINT (no target contact)…"}
        with audit_context(engagement_id, "osint-passive"):
            async for finding in passive.run_passive(target, darkweb=darkweb, th_sources=th_sources,
                                                      ai_recon_enabled=ai_recon, use_serpapi=use_serpapi,
                                                      company_name=company_name, amass_enabled=amass):
                all_findings.append({"source": "passive", **finding})
                yield {"type": "finding", "source": "passive", **finding}

    if mode in ("active", "both"):
        yield {"type": "progress", "message": "Running active OSINT (connecting to target)…"}
        with audit_context(engagement_id, "osint-active"):
            async for finding in active.run_active(target):
                all_findings.append({"source": "active", **finding})
                yield {"type": "finding", "source": "active", **finding}

    yield {"type": "progress", "message": "Analyzing findings and generating next steps…"}

    # Build a text summary of findings for the LLM
    summary_lines: list[str] = []
    for f in all_findings:
        check = f.get("check", "?")
        data = f.get("data", {})
        src = f.get("source", "?")
        if check == "whois":
            parsed = data.get("parsed", {})
            for k, v in list(parsed.items())[:6]:
                summary_lines.append(f"[{src}/{check}] {k}: {v}")
        elif check == "dns":
            for rtype, vals in data.get("records", {}).items():
                summary_lines.append(f"[{src}/{check}] {rtype}: {', '.join(vals[:5])}")
        elif check == "subdomains":
            subs = data.get("subdomains", [])
            summary_lines.append(f"[{src}/{check}] Found {len(subs)} subdomains: {', '.join(s['host'] for s in subs[:10])}")
        elif check == "cert_transparency":
            subs = data.get("subdomains", data.get("unique_names", []))
            srcs = data.get("sources", {})
            summary_lines.append(
                f"[{src}/{check}] {data.get('total', len(subs))} subdomains via CT "
                f"({', '.join(f'{k}:{v}' for k, v in srcs.items())}): {', '.join(subs[:12])}"
            )
        elif check == "asn":
            summary_lines.append(f"[{src}/{check}] {data.get('raw', '')[:120]}")
        elif check == "http_probe":
            best = data.get("best", {})
            if best.get("status"):
                summary_lines.append(f"[{src}/{check}] {best['url']} → {best['status']} | title: {best.get('title','')} | tech: {', '.join(best.get('technologies',[]))}")
        elif check == "common_paths":
            for found in data.get("found", []):
                summary_lines.append(f"[{src}/{check}] {found['path']} → {found['status']}")
        elif check == "port_scan":
            ports = data.get("open_ports", [])
            if ports:
                summary_lines.append(f"[{src}/{check}] Open ports: {', '.join(str(p['port']) for p in ports)}")
                for p in ports:
                    if p.get("banner"):
                        summary_lines.append(f"  port {p['port']} banner: {p['banner']}")
        elif check == "reverse_ip":
            hosts = data.get("hosts", [])
            if hosts:
                summary_lines.append(f"[{src}/{check}] Shared hosting: {', '.join(hosts[:8])}")
        elif check == "wayback":
            sens = data.get("sensitive", [])
            summary_lines.append(f"[{src}/{check}] {data.get('total', 0)} archived URLs; {len(sens)} sensitive")
            for s in sens[:8]:
                summary_lines.append(f"  sensitive: {s.get('url', '')}")
        elif check == "mail_auth":
            summary_lines.append(
                f"[{src}/{check}] SPF: {'yes' if data.get('spf') else 'no'} | "
                f"DMARC: {data.get('dmarc_policy') or 'none'} | "
                f"DKIM selectors: {len(data.get('dkim', []))} | "
                f"spoofable: {'YES' if data.get('spoofable') else 'no'}"
            )
            if data.get("spoofable"):
                summary_lines.append(f"  spoofable: {data.get('spoof_reason', '')}")
            for issue in data.get("issues", [])[:6]:
                summary_lines.append(f"  issue: {issue}")
        elif check == "content_harvest":
            emails = data.get("emails", [])
            social = data.get("social", [])
            if emails:
                summary_lines.append(f"[{src}/{check}] {len(emails)} emails: {', '.join(emails[:8])}")
            if social:
                summary_lines.append(f"[{src}/{check}] {len(social)} social/contact links")
            if data.get("generator"):
                summary_lines.append(f"[{src}/{check}] generator: {data['generator']}")
        elif check == "nuclei":
            if data.get("installed") is False:
                summary_lines.append(f"[{src}/{check}] nuclei not installed (apt install nuclei)")
            elif data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                sc = data.get("severity_counts", {})
                summ = ", ".join(f"{n} {s}" for s, n in sc.items()) or "no findings"
                summary_lines.append(f"[{src}/{check}] {data.get('count', 0)} nuclei findings ({summ})")
                for f in data.get("findings", [])[:10]:
                    summary_lines.append(f"  [{f.get('severity','')}] {f.get('name','')} → {f.get('matched_at','')}")
        elif check == "cve_correlate":
            if data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            elif data.get("count"):
                summary_lines.append(f"[{src}/{check}] {data['count']} CVEs correlated to detected "
                                     f"products (source: {data.get('source','')})")
                for p in data.get("products", []):
                    cves = p.get("cves") or []
                    if cves:
                        ids = ", ".join(str(c.get("cve_id") or (c.get("summary") or "")[:40]) for c in cves[:6])
                        summary_lines.append(f"  {p.get('product','')} {p.get('version','')}: {ids}")
        elif check == "dnstwist":
            reg = data.get("registered", [])
            if reg:
                summary_lines.append(f"[{src}/{check}] {len(reg)} registered lookalike domains "
                                     f"({data.get('with_mx', 0)} mail-capable)")
                for r in reg[:8]:
                    flag = " [MX]" if r.get("mx") else ""
                    summary_lines.append(f"  lookalike: {r.get('domain','')} ({r.get('fuzzer','')}){flag}")
        elif check == "s3scanner":
            if data.get("installed") is False:
                summary_lines.append(f"[{src}/{check}] s3scanner not installed (go install github.com/sa7mon/s3scanner@latest)")
            elif data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                buckets = data.get("buckets", [])
                opn = data.get("open_count", 0)
                summary_lines.append(f"[{src}/{check}] S3: {opn} open / "
                                     f"{len(buckets)} existing of {data.get('candidates_scanned', 0)} candidates")
                for b in buckets[:8]:
                    perms = b.get("permissions") or []
                    tag = f" [{', '.join(perms)}]" if perms else " [locked]"
                    summary_lines.append(f"  bucket: {b.get('name','')}{tag}")
        elif check == "cloud_enum":
            if data.get("installed") is False:
                summary_lines.append(f"[{src}/{check}] cloud-enum not installed (apt install cloud-enum)")
            elif data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                finds = data.get("findings", [])
                opn = data.get("open_count", 0)
                summary_lines.append(f"[{src}/{check}] Cloud assets (AWS/Azure/GCP): "
                                     f"{opn} public / {len(finds)} discovered")
                for f in finds[:8]:
                    tag = "PUBLIC" if f.get("access") == "public" else (f.get("access") or "")
                    summary_lines.append(f"  {f.get('platform','')}: {f.get('url','')} [{tag}]")
        elif check == "zone_transfer":
            if data.get("vulnerable"):
                vuln_ns = [t["ns"] for t in data.get("transfers", []) if t.get("ok")]
                summary_lines.append(f"[{src}/{check}] VULNERABLE — zone transfer (AXFR) allowed by: {', '.join(vuln_ns)}")
            elif data.get("nameservers"):
                summary_lines.append(f"[{src}/{check}] zone transfer refused by all {len(data['nameservers'])} nameservers (good)")
        elif check == "dns_graph":
            nodes = data.get("nodes", [])
            ips = data.get("ips", {})
            orgs = sorted({v.get("org", "") for v in ips.values() if v.get("org")})
            summary_lines.append(f"[{src}/{check}] {len(nodes)} hosts → {len(ips)} IPs across {len(orgs)} providers")
            for o in orgs[:8]:
                summary_lines.append(f"  provider: {o}")
        elif check == "theharvester":
            if data.get("installed") is False:
                summary_lines.append(f"[{src}/{check}] theHarvester not installed (apt install theharvester)")
            elif data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                hosts = data.get("hosts", [])
                emails = data.get("emails", [])
                summary_lines.append(f"[{src}/{check}] {len(hosts)} hosts, {len(emails)} emails via theHarvester")
                for e in emails[:8]:
                    summary_lines.append(f"  email: {e}")
                for h in hosts[:10]:
                    summary_lines.append(f"  host: {h.get('host','')}{(' → ' + h['ip']) if h.get('ip') else ''}")
        elif check == "subfinder":
            if data.get("installed") is False:
                summary_lines.append(f"[{src}/{check}] subfinder not installed (apt install subfinder)")
            elif data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                subs = data.get("subdomains", [])
                summary_lines.append(f"[{src}/{check}] {len(subs)} subdomains via subfinder: "
                                     f"{', '.join(s.get('host','') for s in subs[:12])}")
        elif check == "rdap":
            if data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            elif data.get("found"):
                reg = data.get("registrant", {})
                who = reg.get("email") or reg.get("org") or reg.get("name") or "redacted"
                summary_lines.append(f"[{src}/{check}] registrar: {data.get('registrar','?')} | "
                                     f"registrant: {who} | emails: {len(data.get('emails', []))}")
                for e in data.get("emails", [])[:6]:
                    summary_lines.append(f"  contact: {e}")
        elif check == "reverse_whois":
            if data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            else:
                doms = data.get("domains", [])
                summary_lines.append(f"[{src}/{check}] {data.get('count', len(doms))} domains share "
                                     f"registrant '{data.get('term','')}'")
                for d in doms[:12]:
                    summary_lines.append(f"  related domain: {d}")
        elif check == "people":
            ppl = data.get("people", [])
            if ppl:
                summary_lines.append(f"[{src}/{check}] {len(ppl)} named people "
                                     f"(SEC/ARIN) for {data.get('company') or data.get('org') or target}")
                for p in ppl[:10]:
                    title = f" — {p['title']}" if p.get("title") else ""
                    summary_lines.append(f"  person: {p.get('name','')}{title} [{p.get('source','')}]")
        elif check == "shodan":
            ports = data.get("ports", [])
            vulns = data.get("vulns", [])
            if ports:
                summary_lines.append(f"[{src}/{check}] {data.get('ip','')} ports: {', '.join(map(str, ports))} | org: {data.get('org','')}")
            if vulns:
                summary_lines.append(f"[{src}/{check}] known CVEs: {', '.join(vulns[:10])}")
        elif check == "censys":
            svcs = data.get("services", [])
            if svcs:
                summary_lines.append(f"[{src}/{check}] {data.get('ip','')} AS{data.get('asn','')} ({data.get('as_name','')}) services: {', '.join(str(s.get('port')) for s in svcs[:12])}")
        elif check == "abuseipdb":
            if data.get("error"):
                summary_lines.append(f"[{src}/{check}] {data['error']}")
            elif data.get("configured"):
                score = data.get("abuse_score", 0)
                summary_lines.append(
                    f"[{src}/{check}] {data.get('ip','')} abuse confidence {score}% | "
                    f"{data.get('total_reports', 0)} reports | {data.get('usage_type','')} | "
                    f"{data.get('isp','')}{' | TOR exit' if data.get('is_tor') else ''}")
        elif check == "phone":
            if data.get("valid"):
                summary_lines.append(f"[{src}/{check}] {data.get('number','')} valid | {data.get('country','')} | {data.get('carrier','')} | {data.get('line_type','')}")
        elif check == "darkweb":
            res = data.get("results", [])
            if res:
                summary_lines.append(f"[{src}/{check}] {len(res)} dark-web mentions of {data.get('query','')}")
                for item in res[:5]:
                    summary_lines.append(f"  {item.get('title','')}")
        elif check == "ai_recon":
            subs = data.get("subdomains", [])
            emails = data.get("emails", [])
            people = data.get("people", [])
            creds = data.get("credentials", [])
            infra = data.get("infrastructure", [])
            tech = data.get("tech_stack", [])
            engine = data.get("search_engine", "unknown")
            summary_lines.append(
                f"[{src}/{check}] AI Recon ({engine}): {len(subs)} subs, "
                f"{len(emails)} emails, {len(people)} people, "
                f"{len(creds)} credential refs, {len(infra)} infra, "
                f"{len(tech)} tech-stack items ({data.get('queries_run', 0)} queries)")
            for s in subs[:8]:
                summary_lines.append(f"  sub: {s.get('host','')}")
            for e in emails[:6]:
                summary_lines.append(f"  email: {e}")
            for p in people[:6]:
                summary_lines.append(f"  person: {p.get('name','')} — {p.get('role','')}")
            for c in creds[:4]:
                summary_lines.append(f"  credential: [{c.get('type','')}] {c.get('detail','')[:80]}")
            for i in infra[:4]:
                summary_lines.append(f"  infra: [{i.get('type','')}] {i.get('detail','')[:80]}")
            if tech:
                summary_lines.append(f"  tech-stack: {', '.join(tech[:12])}")
        elif check == "github":
            if data.get("configured"):
                secrets = data.get("secrets", [])
                summary_lines.append(
                    f"[{src}/{check}] GitHub: {len(data.get('subdomains', []))} subdomains, "
                    f"{len(data.get('endpoints', []))} endpoints, {len(data.get('repos', []))} repos, "
                    f"{len(secrets)} leaked secret(s)")
                for s in secrets[:8]:
                    summary_lines.append(f"  secret: [{s.get('detector','')}] {s.get('repo','')} {s.get('file','')}")
        elif check == "msft":
            if data.get("uses_m365"):
                summary_lines.append(
                    f"[{src}/{check}] Microsoft 365 tenant — {data.get('federation','')} | "
                    f"tenant_id: {data.get('tenant_id','—')} | brand: {data.get('federation_brand','') or '—'}")
        elif check == "otx_urls":
            if data.get("count"):
                summary_lines.append(f"[{src}/{check}] {data['count']} historical URL(s) from AlienVault OTX")

    findings_text = "\n".join(summary_lines) or "No significant findings."

    next_steps: list[dict] = []
    try:
        model = get_chat_model()
        from langchain_core.messages import HumanMessage
        prompt = _NEXT_STEPS_PROMPT.format(
            target=target, mode=mode, findings_summary=findings_text
        )
        resp = await asyncio.get_event_loop().run_in_executor(
            None, lambda: model.invoke([HumanMessage(content=prompt)])
        )
        raw_content = resp.content.strip()
        for line in raw_content.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    step = json.loads(line)
                    if "command" in step:
                        next_steps.append(step)
                except json.JSONDecodeError:
                    pass
    except Exception as exc:
        log.warning("LLM next-steps generation failed: %s", exc)
        next_steps = []

    yield {
        "type": "next_steps",
        "steps": next_steps,
        "findings_summary": findings_text,
    }

    yield {
        "type": "done",
        "total_checks": len(all_findings),
        "next_steps_count": len(next_steps),
    }

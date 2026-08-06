"""Fold a per-host Scan-panel run's raw output back into the host row (Phase 3).

The Scan panel runs tools with their normal (human) stdout — not `-json` — so these parsers read
the default text output. Each surviving finding lands in the SAME node.data keys the funnel's
findings model already reads, so the row's ◆ Findings count updates for free (see _node_dict).

Hybrid: the four common web tools (nuclei / ffuf / feroxbuster / nikto) parse deterministically;
anything else (wpscan, droopescan, a custom "other" command), or a deterministic parse that came
up empty on substantial output, falls back to a single LLM extraction pass (mirrors typer.py —
injectable invoke, tolerant JSON, NEVER raises). nmap is handled by its own endpoint, not here.
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Awaitable, Callable, Optional

Invoke = Callable[[str], Awaitable[str]]

_MAX_FINDINGS = 20
_MAX_PATHS = 200
_MIN_AI_OUTPUT = 40          # below this the output is a banner/empty — don't bother the LLM
_MAX_TERMINAL_OUTPUT = 200_000   # cap stored terminal-scan output (matches the Scan panel)


def _norm_path(p: str) -> str:
    p = (p or "").strip()
    if not p:
        return ""
    if p.startswith(("http://", "https://")):
        rest = p.split("://", 1)[-1]
        p = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    return p if p.startswith("/") else "/" + p


# ── deterministic parsers ─────────────────────────────────────────────────────

# ffuf default: `admin                 [Status: 200, Size: 1234, Words: 10, ...]`
_FFUF = re.compile(r"^(\S+)\s+\[Status:\s*(\d{3})", re.M)


def parse_ffuf(output: str) -> list[dict]:
    out, seen = [], set()
    for word, status in _FFUF.findall(output or ""):
        path = _norm_path(word)
        if path and path not in seen:
            seen.add(path)
            out.append({"path": path, "status": int(status)})
    return out[:_MAX_PATHS]


# feroxbuster default: `200      GET       10l       20w      300c http://host/admin`
_FEROX = re.compile(r"^\s*(\d{3})\s+\w+\s+\S+\s+\S+\s+\S+\s+(https?://\S+)", re.M)


def parse_feroxbuster(output: str) -> list[dict]:
    out, seen = [], set()
    for status, url in _FEROX.findall(output or ""):
        path = _norm_path(url)
        if path and path not in seen:
            seen.add(path)
            out.append({"path": path, "status": int(status)})
    return out[:_MAX_PATHS]


# Hit-key per content-discovery tool (where enrich_from_scan stashes {path, status} hits).
_HIT_KEY = {"ffuf": "fuzz", "feroxbuster": "ferox"}


def fuzz_hit_urls(host: str, data: dict, tool: str, statuses: set[int]) -> list[str]:
    """Rebuild absolute URLs for the ffuf/feroxbuster hits whose status is in `statuses`, so
    they can be screenshotted. Stored hits keep a bare `path` (scheme+host stripped by the
    parser), so the full URL is reconstructed from the node: its scheme (default https), the
    host value, and its port when non-standard. De-duped, order preserved."""
    hits = data.get(_HIT_KEY.get(tool, "")) or []
    scheme = str(data.get("scheme") or "https").lower()
    port = data.get("port")
    base = f"{scheme}://{host}"
    if isinstance(port, int) and port not in (80, 443):
        base = f"{scheme}://{host}:{port}"
    urls: list[str] = []
    for h in hits:
        if not isinstance(h, dict) or h.get("status") not in statuses:
            continue
        path = _norm_path(str(h.get("path") or "/")) or "/"
        urls.append(base + path)
    return list(dict.fromkeys(urls))


# nuclei default: `[template-id] [http] [high] https://host/x`
_NUCLEI = re.compile(r"^\[([^\]]+)\]\s*\[[^\]]+\]\s*\[([^\]]+)\]", re.M)
_SEVS = {"critical", "high", "medium", "low", "info", "unknown"}


def parse_nuclei(output: str) -> dict:
    findings, seen = [], set()
    for name, sev in _NUCLEI.findall(output or ""):
        sev = sev.strip().lower()
        if sev not in _SEVS:                      # 3rd bracket wasn't a severity — skip the line
            continue
        key = name.strip()
        if key and key not in seen:
            seen.add(key)
            findings.append({"name": key, "severity": sev})
    return {"count": len(findings), "findings": findings[:_MAX_FINDINGS]}


# nikto default: `+ ` prefixed lines; `+ Server: nginx/1.18.0`
_NIKTO_SERVER = re.compile(r"^\+?\s*Server:\s*(.+)$", re.M | re.I)
_CVE = re.compile(r"CVE-\d{4}-\d+", re.I)
# Lines that BEGIN with one of these tokens are nikto banner/scaffolding, not findings.
_NIKTO_SKIP = ("target ip", "target hostname", "target port", "start time", "end time",
               "server:", "ssl info", "retrieved", "nikto v", "scan terminated", "no web server")
# Banner/summary noise that sits ANYWHERE in the line — usually AFTER a leading count, so a
# startswith prefix can never catch it — or is nikto reporting on ITSELF (not the target). The
# "nikto … outdated / install is out of date" guards are scoped to nikto so a genuine
# "+ Apache appears to be outdated" server finding still survives (and still grades medium).
_NIKTO_NOISE = re.compile(
    r"host\(s\)\s*tested"                  # "+ 1 host(s) tested"
    r"|item\(s\)\s*reported"               # "+ … N item(s) reported on remote host"
    r"|\d+\s*error\(s\)"                   # "+ … 0 error(s) …"
    r"|nikto.*(?:out of date|outdated)"    # "+ Nikto v2.5.0 is outdated"
    r"|install is out of date",            # "+ Nikto install is out of date"
    re.I,
)


def parse_nikto(output: str) -> dict:
    findings = []
    server = ""
    m = _NIKTO_SERVER.search(output or "")
    if m:
        server = m.group(1).strip()[:200]
    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("+ "):
            continue
        msg = line[2:].strip()
        low = msg.lower()
        if not msg or low.startswith(_NIKTO_SKIP) or _NIKTO_NOISE.search(low):
            continue
        if _CVE.search(msg) or "osvdb" in low or "dangerous" in low:
            sev = "high"
        elif "outdated" in low or "out of date" in low:   # genuine server-outdated finding
            sev = "medium"
        else:
            sev = "info"
        findings.append({"name": msg[:300], "severity": sev})
    return {"count": len(findings), "findings": findings[:_MAX_FINDINGS], "server": server}


# ── fold results into node.data ───────────────────────────────────────────────

def _set_server(node, server: str) -> None:
    """Set the row's Server banner from a scan, unless the operator manually overrode it."""
    server = (server or "").strip()
    if server and "server" not in (node.data.get("overrides") or {}):
        node.data["server"] = server[:200]


def _default_invoke(prompt: str):
    async def run() -> str:
        from langchain_core.messages import HumanMessage
        from src.llm.provider import get_chat_model
        resp = await get_chat_model().ainvoke([HumanMessage(content=prompt)])
        return str(resp.content)
    return run()


_AI_PROMPT = """You are parsing the raw text output of the "{tool}" security scan of a single \
web host into structured findings. Extract only what the output actually states.

Return ONLY JSON, no prose:
{{"findings": [{{"name": "<short>", "severity": "<critical|high|medium|low|info>"}}],
  "paths": ["/exposed/path", ...], "server": "<server/version or empty>", "ports": [<int>, ...]}}

Scan output:
{output}"""


async def _ai_extract(tool: str, output: str, invoke: Invoke) -> Optional[dict]:
    """One tolerant LLM pass. Returns the parsed dict or None (never raises)."""
    try:
        from src.config import get_config
        timeout = get_config().execution.timeout_seconds or 90
    except Exception:
        timeout = 90
    try:
        text = await asyncio.wait_for(invoke(_AI_PROMPT.format(tool=tool, output=output[:8000])),
                                      timeout=timeout)
    except Exception:
        return None
    try:
        obj = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _fold_findings(node, findings: list) -> int:
    """Append AI/other findings into the generic node.data['nuclei'] bucket."""
    clean = []
    for f in findings or []:
        if isinstance(f, dict) and (f.get("name") or "").strip():
            clean.append({"name": str(f["name"])[:300], "severity": str(f.get("severity") or "info").lower()})
        elif isinstance(f, str) and f.strip():
            clean.append({"name": f.strip()[:300], "severity": "info"})
    if not clean:
        return 0
    blob = node.data.setdefault("nuclei", {"count": 0, "findings": []})
    existing = blob.get("findings") or []
    seen = {x.get("name") for x in existing}
    merged = existing + [c for c in clean if c["name"] not in seen]
    blob["findings"] = merged[:_MAX_FINDINGS]
    blob["count"] = len(merged)
    return len(clean)


def _fold_paths(node, paths: list) -> int:
    clean, seen = [], set()
    for p in paths or []:
        path = _norm_path(p if isinstance(p, str) else (p.get("path") if isinstance(p, dict) else ""))
        if path and path not in seen:
            seen.add(path)
            clean.append({"path": path, "status": None})
    if not clean:
        return 0
    node.data["fuzz"] = (node.data.get("fuzz") or []) + clean
    node.data["fuzz"] = node.data["fuzz"][:_MAX_PATHS]
    return len(clean)


async def enrich_from_scan(node, tool: str, output: str, *, invoke: Optional[Invoke] = None) -> dict:
    """Parse a scan's raw output and fold structured results into node.data so the row updates.
    Deterministic for nuclei/ffuf/feroxbuster/nikto; AI fallback only for other tools (wpscan,
    droopescan, custom). Never raises. Returns a small summary."""
    tool = (tool or "").strip().lower()
    output = output or ""
    added = 0
    server = ""

    if tool == "nuclei":
        res = parse_nuclei(output)
        if res["count"]:
            node.data["nuclei"] = res
            added = res["count"]
    elif tool == "ffuf":
        hits = parse_ffuf(output)
        if hits:
            node.data["fuzz"] = hits
            added = len(hits)
    elif tool == "feroxbuster":
        hits = parse_feroxbuster(output)
        if hits:
            node.data["ferox"] = hits
            added = len(hits)
    elif tool == "nikto":
        res = parse_nikto(output)
        server = res.pop("server", "")
        if res["count"]:
            node.data["nikto"] = res
            added = res["count"]
        if server:
            _set_server(node, server)

    # Hybrid: only UNKNOWN tools (wpscan / droopescan / custom "other") fall back to the LLM.
    # For the four known tools we trust the deterministic parser — zero findings is a clean scan,
    # not a parse failure, so we never pay the LLM latency on it.
    known = tool in ("nuclei", "ffuf", "feroxbuster", "nikto")
    if not known and len(output.strip()) >= _MIN_AI_OUTPUT:
        obj = await _ai_extract(tool, output, invoke or _default_invoke)
        if obj:
            added += _fold_findings(node, obj.get("findings") or [])
            added += _fold_paths(node, obj.get("paths") or [])
            ai_server = obj.get("server")
            if isinstance(ai_server, str) and ai_server.strip():
                server = server or ai_server.strip()
                _set_server(node, ai_server)

    out = {"tool": tool, "findings_added": added}
    if server:
        out["server"] = server[:200]
    return out


# ── terminal-scan bridge: fold a command-terminal scan into its funnel host ────
# When an operator runs a scanner from the generic command terminal (not the per-host Scan
# panel), the executor records it to the audit log but nothing updates the Active-funnel host.
# This bridge closes that gap: if the command's target matches exactly one funnel node and the
# tool is one we can parse deterministically, we fold its results onto that host — the same
# node.data keys the row already reads. Best-effort and deterministic-only (no LLM from the
# terminal path), and it only ever fires on an unambiguous single-host match.

# nmap default/-sV text table: `22/tcp  open  ssh  OpenSSH 8.9p1`. State must be exactly "open"
# (so `open|filtered` and `closed` are skipped). Service + trailing product/version are optional.
_NMAP_PORT = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)?(?:\s+(.*\S))?\s*$", re.M)

# Tools we auto-fold from the terminal. nmap → ports (parsed here); the four web tools →
# enrich_from_scan (deterministic). Anything else is left alone (no surprise LLM calls).
_FOLD_TOOLS = ("nmap", "nuclei", "ffuf", "feroxbuster", "nikto")


def parse_nmap_text(output: str) -> list[dict]:
    """Parse the standard nmap TEXT port table into the funnel's open_ports shape
    ({port, proto, service, product, version, cpe, scripts}). Handles the default table and the
    -sV service/version columns; ignores closed/filtered ports. Best-effort — nmap's text varies
    by flags, so any line that doesn't match is simply skipped. De-duped per (port, proto)."""
    seen: set[tuple[int, str]] = set()
    out: list[dict] = []
    for m in _NMAP_PORT.finditer(output or ""):
        port, proto = int(m.group(1)), m.group(2)
        if (port, proto) in seen:
            continue
        seen.add((port, proto))
        out.append({
            "port": port, "proto": proto,
            "service": (m.group(3) or "").strip(),
            "product": (m.group(4) or "").strip()[:120],   # "nginx 1.18.0" etc., best-effort
            "version": "", "cpe": [], "scripts": [],
        })
    out.sort(key=lambda p: (p["proto"], p["port"]))
    return out


def _detect_fold_tool(command: str) -> str:
    """The first recognized scanner binary in a command (basename, sudo/env prefixes skipped).
    httpx-toolkit maps to nothing here — only the deterministic funnel tools fold."""
    for tok in (command or "").split():
        base = tok.rsplit("/", 1)[-1].lower()
        if base in _FOLD_TOOLS:
            return base
    return ""


async def fold_terminal_scan(engagement_id: str, command: str, output: str,
                             exit_code: Optional[int] = None, *, invoke: Optional[Invoke] = None) -> Optional[str]:
    """Fold a command-terminal scan into the matching Active-funnel host. Returns a short operator
    note when something was folded, else None. Never raises — a bridge failure must not affect the
    command. Only acts on an UNAMBIGUOUS single-host match with a deterministic tool."""
    try:
        tool = _detect_fold_tool(command)
        if not tool:
            return None
        from src.safeguards.scope_gate import extract_targets
        from src.osint.active_funnel.store import load_funnel, save_funnel
        from src.database import get_conn

        targets = extract_targets(command or "")
        if not targets:
            return None
        with get_conn() as conn:
            funnel = load_funnel(engagement_id, conn=conn)
            by_value = {str(v).lower(): n for v, n in funnel.nodes.items()}
            hit = {by_value[t.lower()].value for t in targets if t.lower() in by_value}
            if len(hit) != 1:                      # not in the funnel, or ambiguous multi-host → skip
                return None
            node = funnel.nodes[next(iter(hit))]

            if tool == "nmap":
                ports = parse_nmap_text(output or "")
                if not ports:
                    return None
                merged = {(p.get("port"), p.get("proto")): p
                          for p in (node.data.get("open_ports") or []) if isinstance(p, dict)}
                merged.update({(p["port"], p["proto"]): p for p in ports})       # latest run wins
                node.data["open_ports"] = sorted(merged.values(),
                                                 key=lambda p: (p.get("proto", ""), p.get("port", 0)))
                summary = f"{len(ports)} open port(s)"
            else:
                res = await enrich_from_scan(node, tool, output or "", invoke=invoke)
                if not res.get("findings_added"):
                    return None
                summary = f"{res['findings_added']} finding(s)"

            # Tag the run on the row (mirrors the Scan panel's record_scan_result) so the tool
            # tag and Select-box counters pick it up.
            node.data.setdefault("scans", {})[tool] = {
                "tool": tool, "command": (command or "")[:2000],
                "output": (output or "")[:_MAX_TERMINAL_OUTPUT], "exit_code": exit_code,
                "ran_at": datetime.now(timezone.utc).isoformat(),
            }
            save_funnel(funnel, conn=conn)
        return f"\n[funnel] folded {summary} from {tool} into host {node.value}.\n"
    except Exception:
        return None

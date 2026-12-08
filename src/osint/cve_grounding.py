"""Ground CVE identifiers in chat replies with real NVD data.

Weak / local models confidently invent CVE IDs and mis-state CVSS. After the agent
produces a reply, scan it for `CVE-YYYY-NNNN` identifiers and append a short, factual
grounding block built from the local mirror — falling back to a lazy per-CVE GitHub
fetch (`cve_db.fetch_grade`) for anything not already mirrored.

Additive and fail-open by design: if nothing resolves, the network is down, or the pass
exceeds its time budget, the original reply is returned untouched. It never blocks a chat
turn and never raises. Real IDs get annotated with their true score/severity/KEV/category;
a fabricated ID simply resolves to nothing and is left as-is (visibly ungrounded).
"""
from __future__ import annotations

import asyncio
import logging
import re

from src.osint import cve_db, http_client
from src.osint.cve_lookup import CATEGORY_LABEL

log = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,}", re.I)
_MAX = 8              # cap the pass; sparse chat references rarely exceed this
_BUDGET_S = 8.0       # bound worst-case added latency (offline/slow) — then fail-open
_HEADER = "─ CVE grounding (real NVD data) ─"


def _extract(text: str, limit: int = _MAX) -> list[str]:
    """Unique CVE IDs in first-seen order, upper-cased, capped at `limit`. Pure."""
    seen: list[str] = []
    for m in _CVE_RE.finditer(text or ""):
        cid = m.group(0).upper()
        if cid not in seen:
            seen.append(cid)
            if len(seen) >= limit:
                break
    return seen


def _line(cid: str, g: dict) -> str:
    """One grounding line: `CVE-… CVSS 10 critical · EPSS 97% · KEV · RCE`. Pure."""
    parts: list[str] = []
    cvss, sev = g.get("cvss"), g.get("severity")
    if cvss is not None:
        parts.append(f"CVSS {cvss:g}" + (f" {sev}" if sev else ""))
    elif sev:
        parts.append(str(sev))
    epss = g.get("epss")
    if epss is not None:
        # Exploit-in-the-wild probability (FIRST.org). Shown as a percent for a quick read.
        parts.append(f"EPSS {round(float(epss) * 100)}%")
    if g.get("kev"):
        parts.append("KEV")
    # Live exploit-activity signals (CVE Crowd / CIRCL overlays): shown only when present. CIRCL
    # names the catalogues, so the model can weigh a honeypot report below CISA KEV.
    if g.get("exploited"):
        by = [str(x) for x in (g.get("exploited_by") or []) if x]
        parts.append(f"exploited ({', '.join(by)})" if by else "exploited")
    if g.get("trending"):
        parts.append("trending")
    if g.get("category"):
        parts.append(CATEGORY_LABEL.get(g["category"], g["category"]))
    return f"{cid}  " + (" · ".join(parts) if parts else "real CVE, no CVSS on record")


async def ground(text: str, *, limit: int = _MAX) -> str:
    """Append a factual grounding block for any CVE IDs in `text` that resolve against the
    mirror / lazy fetch. Returns `text` unchanged when none resolve. Never raises."""
    try:
        ids = _extract(text, limit)
        if not ids:
            return text
        # One shared IPv4-pinned client for the whole pass — avoids a TLS handshake per CVE
        # and works on the no-IPv6 box (see cve_db.fetch_grade).
        client = http_client.async_client(headers={"Accept": "application/json"},
                                          follow_redirects=True, ipv4=True)
        resolved: list[tuple[str, dict]] = []
        signals: dict = {}
        try:
            grades = await asyncio.wait_for(
                asyncio.gather(*(cve_db.fetch_grade(cid, client=client) for cid in ids),
                               return_exceptions=True),
                timeout=_BUDGET_S)
            resolved = [(cid, g) for cid, g in zip(ids, grades) if isinstance(g, dict)]
            # Live signals while the client is open (EPSS, CVE Crowd, CIRCL when enabled):
            # additive, own bounded budget. signals_for persists EPSS to the mirror itself.
            if resolved:
                try:
                    from src.osint.cve_sources import registry
                    signals = await asyncio.wait_for(
                        registry.signals_for([cid for cid, _ in resolved], client=client,
                                             skip_epss=[cid for cid, g in resolved
                                                        if g.get("epss") is not None]),
                        timeout=_BUDGET_S)
                except Exception:
                    signals = {}
        finally:
            await client.aclose()
        lines = []
        for cid, g in resolved:
            s = signals.get(cid.upper()) or {}
            if g.get("epss") is None and s.get("epss") is not None:
                g["epss"] = s["epss"]
            for k in ("exploited", "trending", "kev"):  # OR in, never clear the mirror's KEV
                if s.get(k):
                    g[k] = True
            if s.get("exploited_by"):
                g["exploited_by"] = list(s["exploited_by"])
            lines.append(_line(cid, g))
        return f"{text}\n\n{_HEADER}\n" + "\n".join(lines) if lines else text
    except Exception as exc:            # additive feature — never break the reply
        log.info("CVE grounding skipped: %s", exc)
        return text

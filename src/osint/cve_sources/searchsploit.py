"""Offline Exploit-DB discovery adapter — the air-gapped fallback.

Relocated from ``cve_lookup._lookup_searchsploit`` unchanged. The registry calls this ONLY when
every online discovery provider is unavailable (all returned None), so a scan still surfaces
exploit leads with no network. ``cve_lookup._lookup_searchsploit`` aliases here, and the registry
invokes it through that module attribute so ``monkeypatch.setattr(cve, "_lookup_searchsploit", …)``
in the tests still binds.
"""
from __future__ import annotations

import asyncio
import json
import shutil

from src.osint import audit_exec
from src.osint.cve_lookup import _MAX_CVES


async def lookup(term: str) -> list[dict]:
    """Exploit-DB via ``searchsploit --json``. Returns exploit leads (with a CVE id when the
    entry carries one). Empty list if not installed / on any error. Never raises."""
    if not shutil.which("searchsploit") or not term:
        return []
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            "searchsploit", "--json", *term.split(),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
    except Exception:
        # Kill the child on timeout/error so a slow searchsploit isn't left orphaned
        # (repeated CVE lookups would otherwise accumulate detached processes).
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        return []
    try:
        data = json.loads(out.decode("utf-8", "replace") or "{}")
    except ValueError:
        return []
    results: list[dict] = []
    for e in (data.get("RESULTS_EXPLOIT") or [])[:_MAX_CVES]:
        codes = str(e.get("Codes") or "")
        cve = next((c for c in codes.split(";") if c.strip().startswith("CVE-")), "")
        results.append({"cve_id": cve.strip() or None, "cvss": None, "severity": None,
                        "epss": None, "kev": None,
                        "summary": str(e.get("Title") or "").strip(),
                        "edb_id": e.get("EDB-ID"), "source": "exploitdb",
                        "sources": ["exploitdb"], "trending": None, "exploited": None})
    return results

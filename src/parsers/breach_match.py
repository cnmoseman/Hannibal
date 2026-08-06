"""Optional breach correlation for the file parser.

When the operator opts in (and a Dehashed API key is configured), we look up the
parsed targets' email domains in breach data ONCE per domain, then flag each
parsed account whose address appears in a breach — escalating it, because a
privileged account with a leaked (especially plaintext) password is the softest
possible entry point. This is what makes the parser more than a config review:
it ties identity exposure to attacker leverage.
"""
from __future__ import annotations

from collections import Counter

from src.parsers.common import band


def _user_emails(targets: list[dict]) -> dict[str, list[dict]]:
    """email (lowercased) → the target dicts that carry it (users with an address)."""
    out: dict[str, list[dict]] = {}
    for t in targets:
        if t.get("type") in ("az-user", "user"):
            nm = str(t.get("name", "")).strip().lower()
            if "@" in nm and "." in nm.split("@")[-1]:
                out.setdefault(nm, []).append(t)
    return out


async def correlate_breaches(result: dict, max_domains: int = 3, max_pages: int = 5) -> dict:
    """Mutate `result` in place — add breach observations to matched targets, re-rank,
    and recompute severity counts. Returns a summary dict for the UI."""
    from src.osint.breach import dehashed_domain_entries

    targets = result.get("targets") or []
    emails = _user_emails(targets)
    summary = {"checked": True, "available": True, "service": "Dehashed",
               "domains": [], "matched": 0, "plaintext": 0, "error": None}
    if not emails:
        return summary

    domains = [d for d, _ in Counter(e.split("@")[-1] for e in emails).most_common(max_domains)]
    summary["domains"] = domains

    breached: dict[str, dict] = {}     # email → {"pw": bool, "dbs": set[str]}
    for dom in domains:
        res = await dehashed_domain_entries(dom, max_pages)
        if not res.get("configured"):
            return {**summary, "checked": False, "available": False}
        if res.get("error"):
            summary["error"] = res["error"]
        for e in res.get("entries", []):
            if not isinstance(e, dict):
                continue
            em = str(e.get("email") or "").strip().lower()
            if not em:
                continue
            info = breached.setdefault(em, {"pw": False, "dbs": set()})
            if e.get("password"):
                info["pw"] = True
            db = e.get("database_name") or e.get("database")
            if db:
                info["dbs"].add(str(db))

    touched: list[dict] = []
    for em, ts in emails.items():
        info = breached.get(em)
        if not info:
            continue
        summary["matched"] += 1
        dbs = ", ".join(sorted(info["dbs"])[:4]) or "unnamed source(s)"
        if info["pw"]:
            summary["plaintext"] += 1
            text = (f"Credentials for this account are in breach data (Dehashed) WITH a plaintext "
                    f"password — source(s): {dbs}. Try the leaked password directly (credential stuffing).")
            weight, sev, tag = 40, "critical", "breach-plaintext"
        else:
            text = (f"This account appears in breach data (Dehashed) — source(s): {dbs}. A leaked hash "
                    f"or exposure exists to crack or stuff.")
            weight, sev, tag = 22, "high", "breach-exposed"
        for t in ts:
            t.setdefault("reasons", []).insert(0, {"text": text, "weight": weight, "severity": sev})
            t["score"] = round(float(t.get("score", 0)) + weight, 1)
            t["severity"] = band(t["score"])
            if tag not in t.get("tags", []):
                t.setdefault("tags", []).append(tag)
            touched.append(t)

    # Refresh ATT&CK on the touched targets, re-sort, and recompute severity counts.
    if touched:
        from src.parsers import _attack_for
        for t in touched:
            t["attack"] = _attack_for(t)
        targets.sort(key=lambda d: d.get("score", 0), reverse=True)
        counts: dict[str, int] = {}
        for t in targets:
            counts[t["severity"]] = counts.get(t["severity"], 0) + 1
        result["severity_counts"] = counts
    return summary

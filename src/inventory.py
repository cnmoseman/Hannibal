"""Asset inventory — a host → port → technology → finding PROJECTION.

Not a re-model of the data: it materializes a rollup of what the active-recon funnel already
learned (``active_funnel_nodes.data_json`` — resolved IP, CNAME, responding ports, technology
stack, takeover verdict) joined with the flat ``findings`` grouped by asset. One row per
(engagement, host) in ``inventory_assets``, each carrying a ``content_hash`` that is the stable
INCREMENTAL-DIFF key: when a host's ports / tech / CNAME / takeover-confidence change, its hash
moves, and only then does the scheduler re-attack that host (the loud incremental path).

Three entry points:
  - ``rebuild(engagement_id)`` — recompute + upsert every alive host's row.
  - ``list_inventory(engagement_id)`` — the host → port → tech → finding tree for a UI / report.
  - ``changed_since(engagement_id, prior_hashes)`` — the set of hosts whose content_hash moved.

Derived from Hannibal's own funnel node.data + findings_store patterns (no numbered migrations,
same get_conn/optional-conn idiom used across the store modules).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

from src.database import get_conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _node_ports(data: dict) -> list[int]:
    """The responding TCP ports for a host, from the funnel's per-port list (or the single
    primary port when no list was captured). Sorted + de-duped so the hash is order-stable."""
    ports: set[int] = set()
    for p in data.get("ports") or []:
        if isinstance(p, dict) and p.get("port") is not None:
            try:
                ports.add(int(p["port"]))
            except (TypeError, ValueError):
                pass
    if not ports and data.get("port") is not None:
        try:
            ports.add(int(data["port"]))
        except (TypeError, ValueError):
            pass
    return sorted(ports)


def _node_tech(data: dict) -> list[str]:
    """The host's technology stack: the union of node-level + per-port gowitness/httpx
    technologies and any product fingerprints. Sorted + de-duped so the hash is order-stable."""
    tech: set[str] = set()
    for t in data.get("technologies") or []:
        if t:
            tech.add(str(t))
    for p in data.get("ports") or []:
        if isinstance(p, dict):
            for t in p.get("technologies") or []:
                if t:
                    tech.add(str(t))
    for fp in data.get("fingerprints") or []:
        if isinstance(fp, dict) and fp.get("product"):
            tech.add(str(fp["product"]))
    return sorted(tech)


def _content_hash(ports: list[int], tech: list[str], cname: str, takeover_conf: str) -> str:
    """The incremental-diff key: sha256 over the host's (sorted ports, sorted tech, CNAME,
    takeover confidence). Any material change to the asset moves the hash → the host is
    re-attacked on the next scheduled scan; an unchanged host is skipped (quiet re-scan only)."""
    raw = json.dumps([ports, tech, cname or "", takeover_conf or ""], sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def rebuild(engagement_id: str, conn=None) -> int:
    """Recompute the inventory projection for every alive host in the funnel and upsert one
    ``inventory_assets`` row each. Hosts no longer alive in the funnel are marked alive=0
    (kept for history, never deleted). Returns the number of rows written. Best-effort: an
    empty / unseeded funnel just clears nothing and writes nothing."""
    from src.osint.active_funnel.store import load_funnel

    def _run(c) -> int:
        funnel = load_funnel(engagement_id, conn=c)
        now = _now()
        seen: set[str] = set()
        written = 0
        for n in funnel.alive_nodes():
            if n.data.get("duplicate_of"):
                continue
            host = n.value
            data = n.data or {}
            ports = _node_ports(data)
            tech = _node_tech(data)
            cname = (data.get("cname") or "")
            tko = data.get("takeover") or {}
            takeover_conf = tko.get("confidence") or ""
            chash = _content_hash(ports, tech, cname, takeover_conf)
            seen.add(host)
            existing = c.execute(
                "SELECT first_seen FROM inventory_assets WHERE engagement_id=? AND host=?",
                (engagement_id, host)).fetchone()
            first_seen = existing["first_seen"] if existing else now
            c.execute(
                "INSERT INTO inventory_assets "
                "(engagement_id, host, ip, cname, ports_json, tech_json, takeover_json, "
                " content_hash, alive, first_seen, last_seen) "
                "VALUES (?,?,?,?,?,?,?,?,1,?,?) "
                "ON CONFLICT(engagement_id, host) DO UPDATE SET "
                "ip=excluded.ip, cname=excluded.cname, ports_json=excluded.ports_json, "
                "tech_json=excluded.tech_json, takeover_json=excluded.takeover_json, "
                "content_hash=excluded.content_hash, alive=1, last_seen=excluded.last_seen",
                (engagement_id, host, data.get("ip") or "", cname,
                 json.dumps(ports), json.dumps(tech),
                 json.dumps(tko) if tko else None, chash, first_seen, now))
            written += 1
        # Rows for hosts the funnel no longer lists as alive → mark not-alive (kept for history).
        rows = c.execute(
            "SELECT host FROM inventory_assets WHERE engagement_id=? AND alive=1",
            (engagement_id,)).fetchall()
        for r in rows:
            if r["host"] not in seen:
                c.execute("UPDATE inventory_assets SET alive=0, last_seen=? "
                          "WHERE engagement_id=? AND host=?", (now, engagement_id, r["host"]))
        return written
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def list_inventory(engagement_id: str, *, alive_only: bool = True, conn=None) -> list[dict]:
    """The host → port → technology → finding tree for the UI / report. Each asset carries its
    ports, tech, CNAME, takeover verdict, content_hash, and the active findings on that host."""
    def _run(c) -> list[dict]:
        q = "SELECT * FROM inventory_assets WHERE engagement_id=?"
        args: list = [engagement_id]
        if alive_only:
            q += " AND alive=1"
        rows = c.execute(q + " ORDER BY host", args).fetchall()
        # Active findings grouped by asset (host-keyed).
        by_asset: dict[str, list[dict]] = {}
        frows = c.execute(
            "SELECT id, source, severity, category, title, asset, endpoint, port, tech "
            "FROM findings WHERE engagement_id=? AND active=1", (engagement_id,)).fetchall()
        for fr in frows:
            by_asset.setdefault((fr["asset"] or "").strip().lower(), []).append(dict(fr))
        out: list[dict] = []
        for r in rows:
            def _j(v, default):
                try:
                    return json.loads(v) if v else default
                except (ValueError, TypeError):
                    return default
            out.append({
                "host": r["host"], "ip": r["ip"], "cname": r["cname"],
                "ports": _j(r["ports_json"], []), "tech": _j(r["tech_json"], []),
                "takeover": _j(r["takeover_json"], None),
                "content_hash": r["content_hash"], "alive": bool(r["alive"]),
                "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                "findings": by_asset.get((r["host"] or "").strip().lower(), []),
            })
        return out
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def current_hashes(engagement_id: str, conn=None) -> dict[str, str]:
    """{host: content_hash} for the engagement's alive inventory — the snapshot a rescan diffs
    against (take one BEFORE the quiet re-scan, one after, and compare)."""
    def _run(c) -> dict[str, str]:
        return {r["host"]: r["content_hash"] for r in c.execute(
            "SELECT host, content_hash FROM inventory_assets WHERE engagement_id=? AND alive=1",
            (engagement_id,)).fetchall()}
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def changed_since(engagement_id: str, prior_hashes: dict, conn=None) -> set[str]:
    """The set of alive hosts whose content_hash differs from ``prior_hashes`` — i.e. a NEW
    host, or one whose ports / tech / CNAME / takeover changed. Drives the incremental loud
    re-scan: only these hosts are re-attacked. A host that vanished is not returned (nothing to
    re-attack); its finding reconciliation is handled by findings_store."""
    prior = prior_hashes or {}
    now = current_hashes(engagement_id, conn=conn)
    return {host for host, h in now.items() if prior.get(host) != h}

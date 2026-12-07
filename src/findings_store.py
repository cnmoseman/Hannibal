"""Unified findings store — the findings-bridge.

Every source (the active-recon funnel's nuclei / exposed-paths / ffuf / CVE / EASM signals, passive
OSINT dork + breach findings, autopilot, imports) DERIVES normalized findings into the one `findings`
table. Findings are DEDUPED by a deterministic per-source fingerprint (which is ALSO the rescan
reconcile key), carry orthogonal triage flags (verified / false_positive / risk_accepted /
mitigated / …), and enter the Executive + Full reports only when the operator explicitly PROMOTES
them. Re-collecting reconciles into new / updated / reactivated without clobbering human triage.

Design follows the researched patterns (DefectDojo reimport, PlexTrac finding model): one store,
fingerprint == reconcile identity, sticky triage, severity normalized on ingest, two report views.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

from src.database import get_conn
from src.severity import normalize as _sev, counts as _sev_counts, worst as _sev_worst

# Fields a re-collect is allowed to refresh on an existing finding (freshest wins). Triage flags,
# `promoted`, `first_seen` and the id are DELIBERATELY excluded — human decisions must survive.
_MUTABLE = ("title", "description", "remediation", "refs", "severity", "cvss", "epss",
            "cve_ids", "cwe", "category", "asset", "target", "endpoint", "evidence", "command",
            "unique_id_from_tool", "data_json", "port", "tech")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fp(engagement_id: str, source: str, *parts) -> str:
    """Deterministic dedup/reconcile key: sha256 of the engagement + source + the source's stable
    identity parts (e.g. asset + nuclei template-id). Same finding across rescans → same key."""
    raw = "\x1f".join(str(p or "").strip().lower() for p in (engagement_id, source, *parts))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _finding(source, fingerprint, title, *, severity="info", category="", asset="", endpoint="",
             description="", remediation="", cvss=None, cve_ids=None, cwe="", refs=None,
             unique_id_from_tool="", evidence="", command="", data=None, port=None, tech="") -> dict:
    return {
        "source": source, "fingerprint": fingerprint, "title": title[:300],
        "severity": severity, "category": category, "asset": asset, "target": asset,
        "endpoint": endpoint,
        "description": description, "remediation": remediation,
        "cvss": cvss, "cve_ids": json.dumps(cve_ids) if cve_ids else None, "cwe": cwe,
        "refs": json.dumps(refs) if refs else None,
        "unique_id_from_tool": unique_id_from_tool, "evidence": evidence, "command": command,
        "data_json": json.dumps(data) if data else None,
        # host→PORT→TECH projection: every finding sits precisely under its asset's port + tech.
        "port": port, "tech": tech or "",
    }


# ── adapters: source data → candidate findings ────────────────────────────────────────────────

# EASM score → an attack-surface finding's band (mirrors the live Active badge thresholds).
def _score_band(score) -> str:
    try:
        s = int(score)
    except (TypeError, ValueError):
        return "info"
    return "high" if s >= 70 else "medium" if s >= 40 else "low"


def derive_from_funnel(engagement_id: str, funnel) -> list[dict]:
    """Candidate findings from the active-recon funnel's alive nodes: nuclei matches, exposed
    common-paths, ffuf content-discovery hits, Shodan/CVE-graded vulns, and a per-host attack-
    surface finding from the EASM priority score. Enrichment (screenshots/tech) is NOT a finding."""
    out: list[dict] = []
    for n in funnel.alive_nodes():
        if n.data.get("duplicate_of"):
            continue
        host = n.value
        scheme = n.data.get("scheme") or "https"
        base_url = f"{scheme}://{host}"
        # host→PORT→TECH projection inputs, stamped on every finding this asset produces.
        node_port = n.data.get("port")
        if node_port is None:
            _ports = n.data.get("ports") or []
            if _ports and isinstance(_ports[0], dict):
                node_port = _ports[0].get("port")
        node_tech = ", ".join(t for t in (n.data.get("technologies") or []) if t)

        for f in (n.data.get("nuclei") or {}).get("findings") or []:
            name = f.get("name") or f.get("template") or "nuclei finding"
            tmpl = f.get("template") or f.get("template-id") or name
            out.append(_finding(
                "funnel-nuclei", _fp(engagement_id, "funnel-nuclei", host, tmpl),
                str(name), severity=_sev(f.get("severity")), category="vulnerability",
                asset=host, endpoint=f.get("matched-at") or f.get("matched_at") or base_url,
                unique_id_from_tool=str(tmpl), evidence=f.get("matched-at") or "",
                data={"template": tmpl}, port=node_port, tech=node_tech))

        for p in n.data.get("paths") or []:
            path = p.get("path") if isinstance(p, dict) else p
            if not path:
                continue
            out.append(_finding(
                "funnel-path", _fp(engagement_id, "funnel-path", host, path),
                f"Exposed path {path}", severity="low", category="exposure",
                asset=host, endpoint=f"{base_url}{path}",
                description="A sensitive/common path responded — review for information exposure.",
                port=node_port, tech=node_tech))

        for p in n.data.get("fuzz") or []:
            path = p.get("path") if isinstance(p, dict) else p
            if not path:
                continue
            out.append(_finding(
                "funnel-fuzz", _fp(engagement_id, "funnel-fuzz", host, path),
                f"Content discovered {path}", severity="low", category="exposure",
                asset=host, endpoint=f"{base_url}{path}", port=node_port, tech=node_tech))

        meta = (n.data.get("shodan") or {}).get("cve_meta") or {}
        for cve, m in meta.items():
            # Which known-exploited catalogues list it (CIRCL). EPSS is left out on purpose: it
            # moves daily, and a changing description would re-push the finding every run.
            by = [str(x) for x in (m.get("exploited_by") or []) if x]
            out.append(_finding(
                "funnel-cve", _fp(engagement_id, "funnel-cve", host, cve),
                f"{cve}" + (" (CISA-KEV)" if m.get("kev") else ""),
                severity=_sev(m.get("severity"), m.get("cvss")), category="vulnerability",
                asset=host, endpoint=base_url, cvss=m.get("cvss"), cve_ids=[cve],
                unique_id_from_tool=cve,
                description=f"{cve} affects a service on {host}"
                            + (f" (CVSS {m.get('cvss')})" if m.get("cvss") is not None else "")
                            + (" — known exploited (CISA KEV)." if m.get("kev")
                               else " — known exploited." if m.get("exploited") else ".")
                            + (f" Listed by: {', '.join(by)}." if by else ""),
                data={"kev": bool(m.get("kev")), "category": m.get("category"),
                      **({"exploited": True} if m.get("exploited") else {}),
                      **({"exploited_by": by} if by else {})},
                port=node_port, tech=node_tech))

        # Dangling-CNAME subdomain takeover → a first-class finding (the takeover sweep writes
        # node.data['takeover']). Confirmed = critical; a 'potential' verdict (dangling CNAME
        # with no body fingerprint) stays HIGH and is never promoted to critical. Fingerprinted
        # on (host, cname) so a rescan reconciles it, and it flows through the findings-bridge —
        # inheriting CP push + withdraw-never-delete for free.
        tko = n.data.get("takeover") or {}
        conf = tko.get("confidence")
        if conf in ("confirmed", "potential"):
            cname = tko.get("cname") or n.data.get("cname") or ""
            svc = tko.get("service") or "third-party service"
            out.append(_finding(
                "funnel-takeover", _fp(engagement_id, "funnel-takeover", host, cname),
                f"Subdomain takeover ({svc}): {host}",
                severity="critical" if conf == "confirmed" else "high",
                category="takeover", asset=host, endpoint=cname,
                description=(f"{host} has a dangling CNAME to {cname} ({svc}). "
                             f"{tko.get('detail') or ''}").strip(),
                remediation="Reclaim or remove the dangling CNAME / claim the third-party resource",
                data={"service": tko.get("service"), "confidence": conf, "cname": cname},
                port=node_port, tech=node_tech))

        if n.data.get("score") is not None:
            band = _score_band(n.data["score"])
            if band in ("high", "medium"):             # low-priority hosts aren't worth a finding
                out.append(_finding(
                    "funnel-easm", _fp(engagement_id, "funnel-easm", host),
                    f"High-exposure asset: {host}" if band == "high" else f"Exposed asset: {host}",
                    severity=band, category="attack-surface", asset=host, endpoint=base_url,
                    description=f"EASM priority {n.data['score']}/100"
                                + (f" · {n.data.get('server')}" if n.data.get("server") else ""),
                    data={"score": n.data["score"], "server": n.data.get("server"),
                          "hosting": n.data.get("hosting")},
                    port=node_port, tech=node_tech))
    return out


def derive_from_osint(engagement_id: str, conn=None) -> list[dict]:
    """Candidate findings from the passive OSINT store (osint_findings): high/critical dork
    exposures and breached-credential findings. Low-signal rows are left for the operator's OSINT
    sections; only report-worthy items become promotable findings."""
    def _run(c) -> list[dict]:
        rows = c.execute(
            "SELECT source, finding_type, title, data_json FROM osint_findings WHERE engagement_id=?",
            (engagement_id,)).fetchall()
        out: list[dict] = []
        for r in rows:
            src = (r["source"] or "").lower()
            try:
                data = json.loads(r["data_json"] or "{}")
            except (ValueError, TypeError):
                data = {}
            if src in ("dehashed", "hibp", "breach"):
                dom = data.get("domain") or ""
                n = data.get("records") or len(data.get("sample") or [])
                out.append(_finding(
                    "osint-breach", _fp(engagement_id, "osint-breach", dom or r["title"]),
                    r["title"] or "Breached credentials", severity="high", category="credential",
                    asset=dom, description=f"{n} breached credential record(s) reference this domain.",
                    data={"records": n}))
            elif src in ("dork", "dorks", "dork_verified", "dork_manual"):
                sev = _sev(data.get("severity"))
                if sev in ("critical", "high", "medium"):   # skip info/low dork noise
                    out.append(_finding(
                        "osint-dork", _fp(engagement_id, "osint-dork", r["title"]),
                        r["title"] or "Search-exposed content", severity=sev, category="exposure",
                        asset=data.get("domain") or "", endpoint=data.get("url") or "",
                        description=data.get("note") or ""))
            elif src == "surus":
                # A Surus run bundles a list of {check, data} steps in data_json. Derive per-check
                # findings (nuclei vulns, exposed paths, CVEs) so Surus data is first-class in the
                # findings-bridge — counted, shown in the Findings section, and promotable — just
                # like the active-funnel adapter. Host comes from the title "Surus <mode> — <host>".
                steps = data if isinstance(data, list) else []
                host = (r["title"] or "").split("—")[-1].strip()
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    check, d = step.get("check") or "", step.get("data")
                    if check == "nuclei":
                        for f in ((d or {}).get("findings") if isinstance(d, dict) else None) or []:
                            name = f.get("name") or f.get("template") or "nuclei finding"
                            tmpl = f.get("template") or f.get("template-id") or name
                            out.append(_finding(
                                "surus-nuclei", _fp(engagement_id, "surus-nuclei", host, tmpl),
                                str(name), severity=_sev(f.get("severity")), category="vulnerability",
                                asset=host, endpoint=f.get("matched-at") or f.get("matched_at") or "",
                                unique_id_from_tool=str(tmpl), evidence=f.get("matched-at") or "",
                                data={"template": tmpl}))
                    elif check in ("common_paths", "ffuf"):
                        for p in d or []:
                            path = p.get("path") if isinstance(p, dict) else p
                            if not path:
                                continue
                            ep = str(path) if str(path).startswith("http") else f"https://{host}{path}"
                            out.append(_finding(
                                "surus-path", _fp(engagement_id, "surus-path", host, path),
                                f"Exposed path {path}", severity="low", category="exposure",
                                asset=host, endpoint=ep,
                                description="A sensitive/common path responded — review for exposure."))
                    elif check == "cve" and isinstance(d, dict):
                        for cve, m in d.items():
                            if not isinstance(m, dict):
                                continue
                            out.append(_finding(
                                "surus-cve", _fp(engagement_id, "surus-cve", host, cve),
                                f"{cve}" + (" (CISA-KEV)" if m.get("kev") else ""),
                                severity=_sev(m.get("severity"), m.get("cvss")), category="vulnerability",
                                asset=host, endpoint=f"https://{host}", cvss=m.get("cvss"),
                                cve_ids=[cve], unique_id_from_tool=cve))
        return out
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


# ── upsert / reconcile ─────────────────────────────────────────────────────────────────────────

def upsert(engagement_id: str, findings: list[dict], conn=None) -> dict:
    """Insert/reconcile candidate findings by (engagement_id, fingerprint). NEW → inserted (active,
    unpromoted, first_seen=last_seen=now). EXISTING → mutable fields refreshed + last_seen bumped,
    but triage flags / promoted / first_seen preserved; a previously-mitigated finding that
    reappears is REACTIVATED unless it's flagged do_not_reactivate. Returns the delta counts."""
    def _run(c) -> dict:
        now = _now()
        delta = {"new": 0, "updated": 0, "reactivated": 0}
        # N+1 removal: load every existing fingerprint for the engagement in ONE query, then decide
        # insert-vs-update in memory and flush the writes in executemany batches. The insert/update
        # split, the reactivation rule, and the delta counts are byte-for-byte what the old
        # per-finding SELECT→write loop produced — including its within-batch semantics: the first
        # occurrence of a fingerprint drives the insert/reactivation decision (against the ORIGINAL
        # row state) and every later occurrence of the same fingerprint is an 'updated' whose values
        # win (last-write-wins), exactly as the sequential loop did by re-reading its own writes.
        # Keep the LOWEST-rowid row per fingerprint (ORDER BY id + setdefault), matching the old
        # per-finding `WHERE fingerprint=?`.fetchone(), which returned the first-inserted row when
        # duplicate (engagement_id, fingerprint) rows exist — the schema has no UNIQUE constraint,
        # so concurrent inserts can create them. Skip NULL-fingerprint rows (autopilot/import rows):
        # the old fp-keyed lookup never matched them.
        existing: dict = {}
        for r in c.execute(
                "SELECT fingerprint, id, mitigated, do_not_reactivate FROM findings "
                "WHERE engagement_id=? AND fingerprint IS NOT NULL ORDER BY id",
                (engagement_id,)).fetchall():
            existing.setdefault(r["fingerprint"], r)
        insert_rows: list = []          # one entry per NEW fingerprint (final, last-wins values)
        seen_new: dict = {}             # fingerprint → index into insert_rows
        plain_updates: list = []        # (id, finding) — mutable + last_seen only
        react_updates: list = []        # (id, finding) — also active=1, mitigated=0, reopened_at
        seen_existing: dict = {}        # fingerprint → ("plain"|"react", index)
        for f in findings:
            fp = f["fingerprint"]
            if fp in existing:
                if fp not in seen_existing:
                    row = existing[fp]
                    reactivate = row["mitigated"] and not row["do_not_reactivate"]
                    if reactivate:
                        delta["reactivated"] += 1
                        seen_existing[fp] = ("react", len(react_updates))
                        react_updates.append([row["id"], f])
                    else:
                        delta["updated"] += 1
                        seen_existing[fp] = ("plain", len(plain_updates))
                        plain_updates.append([row["id"], f])
                else:
                    # A repeat of an already-decided existing fingerprint: the old loop's second
                    # SELECT saw the row state its own first write left behind (post-reactivation
                    # mitigated=0), so it was always a plain 'updated' whose values overwrote the
                    # first — our single UPDATE-per-row already carries the reactivation from the
                    # first occurrence, so we only need last-wins values + the count.
                    delta["updated"] += 1
                    kind, idx = seen_existing[fp]
                    (react_updates if kind == "react" else plain_updates)[idx][1] = f
            elif fp not in seen_new:
                delta["new"] += 1
                seen_new[fp] = len(insert_rows)
                insert_rows.append(f)
            else:
                # Repeat of a not-yet-persisted new fingerprint: the old loop inserted the first
                # then UPDATEd it to the later values (last-wins), counting an 'updated'. We fold
                # that into the single insert by keeping the latest values.
                delta["updated"] += 1
                insert_rows[seen_new[fp]] = f

        if insert_rows:
            # source + fingerprint are the immutable IDENTITY (kept out of _MUTABLE so a re-collect
            # never rewrites them) — but they MUST be written on insert or the dedup/reconcile
            # lookups could never match this row again.
            cols = ["engagement_id", "source", "fingerprint", "created_at",
                    "first_seen", "last_seen", "active", *_MUTABLE]
            sql = (f"INSERT INTO findings ({', '.join(cols)}) "
                   f"VALUES ({', '.join('?' for _ in cols)})")
            c.executemany(sql, [
                [engagement_id, f.get("source"), f["fingerprint"], now, now, now, 1,
                 *[f.get(k) for k in _MUTABLE]]
                for f in insert_rows])
        if plain_updates:
            sets = ", ".join(f"{k}=?" for k in _MUTABLE) + ", last_seen=?"
            c.executemany(
                f"UPDATE findings SET {sets} WHERE id=?",
                [[*(f.get(k) for k in _MUTABLE), now, fid] for fid, f in plain_updates])
        if react_updates:
            sets = (", ".join(f"{k}=?" for k in _MUTABLE)
                    + ", last_seen=?, active=1, mitigated=0, reopened_at=?")
            c.executemany(
                f"UPDATE findings SET {sets} WHERE id=?",
                [[*(f.get(k) for k in _MUTABLE), now, now, fid] for fid, f in react_updates])
        return delta
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def reconcile_resolved(engagement_id: str, source, present_fingerprints, conn=None) -> int:
    """Deactivate (close as mitigated) the active findings of a SPECIFIC source that no longer
    appear in the latest (re)derivation — i.e. the underlying issue was fixed between scans.

    Scoped to EXPLICIT source name(s): only the rescan-owned sources passed here are ever
    deactivated, so collect()'s historical never-deactivate contract still holds for every other
    source (autopilot / import / manual / the other funnel adapters). A closed finding is set
    active=0 + mitigated=1 + mitigated_at/closed_at, and its status_updated_at is bumped so the
    Command Post sees a distinct withdrawal event (sync.py `_withdrawn = ... or not active`). If
    the same finding reappears on a later scan, upsert() REACTIVATES it — unless the operator
    flagged do_not_reactivate, which is respected there. Returns the number of findings closed."""
    sources = [source] if isinstance(source, str) else list(source)
    if not sources:
        return 0
    present = set(present_fingerprints or [])

    def _run(c) -> int:
        now = _now()
        closed = 0
        for src in sources:
            rows = c.execute(
                "SELECT id, fingerprint FROM findings "
                "WHERE engagement_id=? AND source=? AND active=1",
                (engagement_id, src)).fetchall()
            for r in rows:
                if r["fingerprint"] in present:
                    continue
                c.execute(
                    "UPDATE findings SET active=0, mitigated=1, mitigated_at=?, closed_at=?, "
                    "status_updated_at=? WHERE id=?",
                    (now, now, now, r["id"]))
                closed += 1
        return closed
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def collect(engagement_id: str, conn=None) -> dict:
    """Derive candidate findings from ALL sources and reconcile them into the store. The single
    'refresh findings' entry point the API/UI calls. Returns delta counts + the store total."""
    from src.osint.active_funnel.store import load_funnel
    from src import inventory

    def _run(c) -> dict:
        funnel = load_funnel(engagement_id, conn=c)
        cands = derive_from_funnel(engagement_id, funnel) + derive_from_osint(engagement_id, conn=c)
        delta = upsert(engagement_id, cands, conn=c)
        # Takeover findings are fully re-derived from the current funnel each pass, so a takeover
        # that was FIXED between scans no longer appears here — close it (→ CP withdrawal). Scoped
        # to 'funnel-takeover' ONLY, so every other source keeps the never-deactivate contract.
        tko_present = [f["fingerprint"] for f in cands if f.get("source") == "funnel-takeover"]
        delta["resolved"] = reconcile_resolved(engagement_id, "funnel-takeover", tko_present, conn=c)
        # Refresh the host→port→tech→finding inventory projection (the incremental-diff key).
        inventory.rebuild(engagement_id, conn=c)
        delta["candidates"] = len(cands)
        delta["total"] = c.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id=? AND active=1",
            (engagement_id,)).fetchone()[0]
        return delta
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


# ── queries + promote ────────────────────────────────────────────────────────────────────────

_STATUS_FLAGS = ("active", "verified", "false_positive", "risk_accepted", "mitigated",
                 "out_of_scope", "do_not_reactivate", "promoted")


def _row_to_finding(r) -> dict:
    d = dict(r)
    for k in ("cve_ids", "refs"):
        if d.get(k):
            try:
                d[k] = json.loads(d[k])
            except (ValueError, TypeError):
                d[k] = []
    for k in _STATUS_FLAGS:
        if k in d:
            d[k] = bool(d[k])
    # exploitable is TRI-STATE (NULL=unassessed / 1=exploitable / 0=not) — keep None
    # distinct from False so the UI can show "unassessed" vs an explicit "not exploitable".
    if "exploitable" in d and d["exploitable"] is not None:
        d["exploitable"] = bool(d["exploitable"])
    return d


def list_findings(engagement_id: str, *, promoted_only: bool = False, active_only: bool = True,
                  conn=None) -> list[dict]:
    """Findings for an engagement, most-severe first, then newest. Filters for the report
    (promoted+active) or the triage UI (all)."""
    def _run(c) -> list[dict]:
        q = "SELECT * FROM findings WHERE engagement_id=?"
        args: list = [engagement_id]
        if active_only:
            q += " AND active=1 AND false_positive=0 AND out_of_scope=0"
        if promoted_only:
            q += " AND promoted=1"
        rows = [_row_to_finding(r) for r in c.execute(q, args).fetchall()]
        from src.severity import rank
        rows.sort(key=lambda f: (rank(f.get("severity")), -(f.get("id") or 0)))
        return rows
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def set_promoted(engagement_id: str, finding_ids: list[int], promoted: bool, conn=None) -> int:
    """Promote/unpromote findings into the reports (explicit operator gate). Returns rows changed."""
    if not finding_ids:
        return 0

    def _run(c) -> int:
        marks = ",".join("?" for _ in finding_ids)
        cur = c.execute(
            f"UPDATE findings SET promoted=? WHERE engagement_id=? AND id IN ({marks})",
            [1 if promoted else 0, engagement_id, *finding_ids])
        return cur.rowcount
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def add_manual(engagement_id: str, *, title: str, severity: str = "info", asset: str = "",
               endpoint: str = "", description: str = "", remediation: str = "",
               category: str = "finding", cvss=None, cve_ids=None, promoted: bool = True,
               conn=None) -> dict:
    """Insert an operator-authored finding (source='manual'). Fingerprinted on asset+title so
    re-adding the same one reconciles instead of duplicating. Promoted by default (the operator
    created it deliberately). Returns the stored finding."""
    fp = _fp(engagement_id, "manual", asset, title)
    f = _finding("manual", fp, title.strip(), severity=_sev(severity, cvss),
                 category=category or "finding", asset=asset.strip(), endpoint=endpoint.strip(),
                 description=description.strip(), remediation=remediation.strip(),
                 cvss=cvss, cve_ids=cve_ids)

    def _run(c) -> dict:
        upsert(engagement_id, [f], conn=c)
        if promoted:
            c.execute("UPDATE findings SET promoted=1 WHERE engagement_id=? AND fingerprint=?",
                      (engagement_id, fp))
        row = c.execute("SELECT * FROM findings WHERE engagement_id=? AND fingerprint=?",
                        (engagement_id, fp)).fetchone()
        return _row_to_finding(row)
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def import_scan_findings(engagement_id: str, items: list[dict], conn=None) -> dict:
    """Upsert scanner-parsed vulnerability findings from the Parser tab (source='import').

    Fingerprinted on (asset, first-CVE | title) so a re-import RECONCILES (lands in `updated`,
    preserving operator triage/promoted/first_seen) and two different CVEs on one host don't
    collide. Findings enter active + UNPROMOTED — the operator promotes them through the same
    /api/findings gate as every other source. Deliberately NEVER passed to reconcile_resolved,
    so an import never auto-closes a finding (a scanner export is a point-in-time snapshot, not a
    rescan the store owns). Inherits CP push + withdraw-never-delete via the findings-bridge.

    Each item: {asset, title, severity, [cvss], [cve_ids], [category], [endpoint], [description]}.
    Returns the upsert delta {new, updated, reactivated}.
    """
    cands = []
    for it in items:
        asset = it.get("asset") or ""
        title = it.get("title") or "Imported finding"
        cve_ids = it.get("cve_ids") or None
        ident = (cve_ids or [title])[0]
        cands.append(_finding(
            "import", _fp(engagement_id, "import", asset, ident),
            title, severity=_sev(it.get("severity"), it.get("cvss")),
            category=it.get("category") or "finding",
            asset=asset, endpoint=it.get("endpoint") or "",
            cvss=it.get("cvss"), cve_ids=cve_ids,
            description=it.get("description") or ""))

    def _run(c) -> dict:
        return upsert(engagement_id, cands, conn=c)
    if conn is not None:
        return _run(conn)
    with get_conn() as c:
        return _run(c)


def severity_rollup(findings: list[dict]) -> dict:
    """Exec-report rollup over a finding list: count-by-band, worst (posture) band, total."""
    bands = [f.get("severity") for f in findings]
    return {"counts": _sev_counts(bands), "worst": _sev_worst(bands), "total": len(findings)}

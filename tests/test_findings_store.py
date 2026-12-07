"""Unified findings store — derivation, dedup/reconcile, promote, rollup."""
from __future__ import annotations

import pytest

from src import database, findings_store
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    return "e1"


def _funnel_with_findings(eid="e1"):
    f = Funnel(eid)
    f.seed(["app.acme.com"], [])
    n = f.nodes["app.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
        n.advance_to(s)
    n.data.update({
        "scheme": "https", "score": 82, "server": "nginx",
        "nuclei": {"count": 1, "findings": [
            {"name": "Exchange ProxyLogon", "severity": "critical", "template": "cve-2021-26855",
             "matched-at": "https://app.acme.com/owa"}]},
        "paths": [{"path": "/.git/HEAD", "status": 200}],
        "shodan": {"vulns": ["CVE-2021-26855"],
                   "cve_meta": {"CVE-2021-26855": {"cvss": 9.8, "severity": "critical", "kev": True}}},
    })
    return f


def test_derive_from_funnel_produces_typed_findings(db):
    cands = findings_store.derive_from_funnel(db, _funnel_with_findings())
    cats = {c["category"] for c in cands}
    assert {"vulnerability", "exposure", "attack-surface"} <= cats
    nuclei = next(c for c in cands if c["source"] == "funnel-nuclei")
    assert nuclei["severity"] == "critical" and nuclei["asset"] == "app.acme.com"
    cve = next(c for c in cands if c["source"] == "funnel-cve")
    assert cve["cvss"] == 9.8 and "CVE-2021-26855" in cve["title"]


def test_collect_dedupes_and_is_idempotent(db):
    save_funnel(_funnel_with_findings(), None) if False else None
    with database.get_conn() as c:
        save_funnel(_funnel_with_findings(), c)
    first = findings_store.collect(db)
    assert first["new"] >= 3 and first["updated"] == 0
    # Re-collect with no change → everything reconciles as 'updated', nothing new (dedup by fingerprint).
    second = findings_store.collect(db)
    assert second["new"] == 0 and second["updated"] == first["new"]
    assert second["total"] == first["total"]


def test_reconcile_reactivates_mitigated_unless_sticky(db):
    with database.get_conn() as c:
        save_funnel(_funnel_with_findings(), c)
    findings_store.collect(db)
    rows = findings_store.list_findings(db)
    a, b = rows[0]["id"], rows[1]["id"]
    with database.get_conn() as c:
        c.execute("UPDATE findings SET mitigated=1, active=0 WHERE id=?", (a,))
        c.execute("UPDATE findings SET mitigated=1, active=0, do_not_reactivate=1 WHERE id=?", (b,))
    delta = findings_store.collect(db)              # same findings reappear
    assert delta["reactivated"] == 1               # a reopened; b stayed closed (sticky)
    with database.get_conn() as c:
        assert c.execute("SELECT active FROM findings WHERE id=?", (a,)).fetchone()[0] == 1
        assert c.execute("SELECT active FROM findings WHERE id=?", (b,)).fetchone()[0] == 0


def test_promote_gates_report_visibility(db):
    with database.get_conn() as c:
        save_funnel(_funnel_with_findings(), c)
    findings_store.collect(db)
    all_ids = [f["id"] for f in findings_store.list_findings(db)]
    assert findings_store.list_findings(db, promoted_only=True) == []      # nothing promoted yet
    findings_store.set_promoted(db, all_ids[:2], True)
    promoted = findings_store.list_findings(db, promoted_only=True)
    assert len(promoted) == 2
    # Promote survives a re-collect (triage flags are sticky).
    findings_store.collect(db)
    assert len(findings_store.list_findings(db, promoted_only=True)) == 2


def test_severity_rollup(db):
    roll = findings_store.severity_rollup([{"severity": "critical"}, {"severity": "low"},
                                           {"severity": "critical"}])
    assert roll["worst"] == "critical" and roll["counts"]["critical"] == 2 and roll["total"] == 3


def test_derive_from_osint_promotes_breach_and_high_dork(db):
    import json
    with database.get_conn() as c:
        c.executemany(
            "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) "
            "VALUES (?,?,?,?,?,?)",
            [(db, "dehashed", "credential", "Breached creds", json.dumps({"domain": "acme.com", "records": 42}), "now"),
             (db, "dork", "exposure", "Exposed .env", json.dumps({"severity": "high", "url": "http://x/.env"}), "now"),
             (db, "dork", "exposure", "Boring page", json.dumps({"severity": "info"}), "now")])
    cands = findings_store.derive_from_osint(db)
    titles = {c["title"] for c in cands}
    assert "Breached creds" in titles and "Exposed .env" in titles
    assert "Boring page" not in titles                # info-level dork noise excluded


def test_surus_findings_derive_into_bridge(db):
    """Surus scan findings (osint_findings source=surus, checks bundled in data_json) must
    derive into the unified findings-bridge like the funnel does — so they are counted,
    shown in the Findings section, and promotable (previously they were orphaned)."""
    import json
    results = [
        {"check": "nuclei", "data": {"count": 1, "findings": [
            {"name": "Admin RCE", "severity": "critical", "template": "cve-2021-9999",
             "matched-at": "https://target.acme.com/admin"}]}},
        {"check": "common_paths", "data": ["/.git/", "/backup.zip"]},
    ]
    with database.get_conn() as c:
        c.execute("INSERT INTO osint_findings (engagement_id,source,finding_type,title,data_json,created_at) "
                  "VALUES (?,?,?,?,?,?)",
                  (db, "surus", "vuln", "Surus vuln — target.acme.com", json.dumps(results), "now"))
    cands = findings_store.derive_from_osint(db)
    titles = {c["title"] for c in cands}
    assert "Admin RCE" in titles                       # nuclei hit became a finding
    crit = [c for c in cands if c["severity"] == "critical"]
    assert crit and crit[0]["asset"] == "target.acme.com"   # scoped to the surus target host
    assert any("/.git/" in (c.get("endpoint") or "") or "/.git/" in c["title"] for c in cands)


# ── W6: takeover findings via collect + inventory.rebuild + reconcile_resolved ──

def _funnel_with_takeover(eid="e1", confidence="confirmed"):
    f = Funnel(eid)
    f.seed(["blog.acme.com"], [])
    n = f.nodes["blog.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
        n.advance_to(s)
    n.data.update({"scheme": "https", "cname": "acme.github.io",
                   "ports": [{"port": 443, "scheme": "https"}], "technologies": ["nginx"],
                   "takeover": {"service": "github-pages", "confidence": confidence,
                                "detail": "unclaimed", "cname": "acme.github.io"}})
    return f


def test_collect_emits_takeover_and_rebuilds_inventory(db):
    from src import inventory
    with database.get_conn() as c:
        save_funnel(_funnel_with_takeover(db), c)
    findings_store.collect(db)
    rows = findings_store.list_findings(db, active_only=False)
    tko = next(r for r in rows if r["source"] == "funnel-takeover")
    assert tko["severity"] == "critical" and tko["category"] == "takeover"
    # collect() also refreshed the host->port->tech inventory projection.
    tree = inventory.list_inventory(db)
    assert tree and tree[0]["host"] == "blog.acme.com"
    assert tree[0]["ports"] == [443] and tree[0]["tech"] == ["nginx"]


def test_collect_stamps_port_and_tech_on_findings(db):
    with database.get_conn() as c:
        save_funnel(_funnel_with_findings(), c)
    findings_store.collect(db)
    rows = findings_store.list_findings(db, active_only=False)
    nuclei = next(r for r in rows if r["source"] == "funnel-nuclei")
    assert nuclei["port"] is None or isinstance(nuclei["port"], int)   # column populated/nullable
    # tech column is a comma-joined string projection (empty when the node had no tech).
    assert "tech" in nuclei


def test_reconcile_resolved_scoped_to_source(db):
    # A takeover finding + a manual finding, both active.
    findings_store.add_manual(db, title="hand-authored", asset="blog.acme.com")
    with database.get_conn() as c:
        save_funnel(_funnel_with_takeover(db), c)
    findings_store.collect(db)

    # Reconcile ONLY the takeover source against an empty present set.
    closed = findings_store.reconcile_resolved(db, "funnel-takeover", [])
    assert closed == 1
    rows = {r["source"]: r for r in findings_store.list_findings(db, active_only=False)}
    assert rows["funnel-takeover"]["active"] is False    # scoped source deactivated
    assert rows["funnel-takeover"]["mitigated"] is True
    assert rows["manual"]["active"] is True              # other sources untouched


def test_collect_withdraws_fixed_takeover(db):
    with database.get_conn() as c:
        save_funnel(_funnel_with_takeover(db), c)
    findings_store.collect(db)
    assert next(r for r in findings_store.list_findings(db, active_only=False)
                if r["source"] == "funnel-takeover")["active"] is True
    # Host fixed → takeover gone from the funnel → collect closes the finding (CP withdrawal).
    f = _funnel_with_takeover(db)
    f.nodes["blog.acme.com"].data.pop("takeover")
    with database.get_conn() as c:
        save_funnel(f, c)
    delta = findings_store.collect(db)
    assert delta["resolved"] == 1
    assert next(r for r in findings_store.list_findings(db, active_only=False)
                if r["source"] == "funnel-takeover")["active"] is False


def test_funnel_cve_finding_names_the_exploited_catalogues(db):
    f = _funnel_with_findings()
    f.nodes["app.acme.com"].data["shodan"]["cve_meta"]["CVE-2021-26855"].update(
        {"exploited": True, "exploited_by": ["cisa-kev", "shadowserver"], "epss": 0.97})
    cve = next(c for c in findings_store.derive_from_funnel(db, f) if c["source"] == "funnel-cve")
    assert "Listed by: cisa-kev, shadowserver." in cve["description"]
    assert "0.97" not in cve["description"]          # EPSS moves daily: kept out of the text
    import json
    data = json.loads(cve["data_json"])
    assert data.get("exploited") is True and data.get("exploited_by") == ["cisa-kev", "shadowserver"]


def test_funnel_cve_finding_unchanged_without_signals(db):
    cve = next(c for c in findings_store.derive_from_funnel(db, _funnel_with_findings())
               if c["source"] == "funnel-cve")
    assert "Listed by" not in cve["description"]
    import json
    assert set(json.loads(cve["data_json"]).keys()) == {"kev", "category"}

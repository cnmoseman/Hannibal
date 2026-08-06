"""Active Recon section in the Full + Executive reports.

The section is a SUMMARY of the staged active-recon funnel — coverage stats, active-finding
severity, and a compact top-priority-hosts highlight — not the full host inventory. It is omitted
entirely when the engagement has no funnel.
"""
from __future__ import annotations

import pytest

from src import database, findings_store
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel
from src.api.routes.report_full import _active_recon_html
from src.api.routes.exec_report import _build_exec_report_html


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")
    return "e1"


def _seed_funnel(eid="e1") -> Funnel:
    """A funnel with: a scored/fingerprinted/selected host carrying findings, a lower-scored live
    host with none, and a dead host eliminated at resolve."""
    f = Funnel(eid)
    f.seed(["app.acme.com", "vpn.acme.com", "dead.acme.com"], [])

    app = f.nodes["app.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT, Stage.SELECT):
        app.advance_to(s)
    app.selected = True
    app.data.update({
        "scheme": "https", "score": 82, "server": "nginx",
        "fingerprints": [{"product": "Microsoft Exchange"}],
        "nuclei": {"count": 1, "findings": [
            {"name": "Exchange ProxyLogon", "severity": "critical", "template": "cve-2021-26855",
             "matched-at": "https://app.acme.com/owa"}]},
        "paths": [{"path": "/.git/HEAD", "status": 200}],
    })

    vpn = f.nodes["vpn.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.FINGERPRINT):
        vpn.advance_to(s)
    vpn.data.update({"scheme": "https", "score": 40, "title": "VPN Portal"})

    f.nodes["dead.acme.com"].eliminate(Stage.RESOLVE, "no DNS resolution")
    return f


def _promote_all(eid: str) -> None:
    findings_store.collect(eid)
    ids = [x["id"] for x in findings_store.list_findings(eid)]
    findings_store.set_promoted(eid, ids, True)


def test_active_recon_html_renders_stats_and_top_hosts(db):
    with database.get_conn() as c:
        save_funnel(_seed_funnel(), c)
    _promote_all(db)

    n, html = _active_recon_html(db)
    assert n == 3                                   # count == Surface (total nodes)
    for lab in ("Surface", "Alive", "Selected", "Findings"):
        assert lab in html
    # Top-priority hosts: the highest-scored host, its score, and its product-fingerprint label.
    assert "Top-priority hosts" in html
    assert "app.acme.com" in html and ">82<" in html and "Microsoft Exchange" in html
    # Severity strip over the active-derived promoted findings (one critical funnel-nuclei match).
    assert "sevstrip" in html and "Critical" in html


def test_active_recon_html_omitted_without_funnel(db):
    assert _active_recon_html(db) == (0, "")
    assert _active_recon_html("no-such-eng") == (0, "")


def test_exec_report_includes_active_recon(db):
    with database.get_conn() as c:
        save_funnel(_seed_funnel(), c)
    _promote_all(db)

    out = _build_exec_report_html({"id": db, "name": "Acme", "scope_json": "{}"}, [], [])
    assert "Active Reconnaissance" in out
    assert "Top-Priority Hosts" in out
    assert "app.acme.com" in out and "Microsoft Exchange" in out


def test_exec_report_omits_active_recon_without_funnel(db):
    out = _build_exec_report_html({"id": db, "name": "Acme", "scope_json": "{}"}, [], [])
    assert "Active Reconnaissance" not in out

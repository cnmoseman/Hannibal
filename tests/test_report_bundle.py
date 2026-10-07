"""Offline report bundle — a self-contained .zip (HTML + screenshots) of the full OSINT
report that opens and works without a server."""
from __future__ import annotations

import io
import json
import zipfile

import pytest

import src.database as db
import src.osint.screenshots as ss
from src.api.routes.report_full import rewrite_screenshot_urls, build_report_bundle

_PNG = b"\x89PNG\r\n\x1a\n fake-image-bytes"


def test_rewrite_screenshot_urls_to_relative():
    html = ("<img src='/api/osint/screenshot/eng1/a.png'> x "
            "<a href='/api/osint/screenshot/eng1/b.png'>b</a>")
    out = rewrite_screenshot_urls(html, "eng1")
    assert "/api/osint/screenshot/" not in out
    assert "screenshots/a.png" in out and "screenshots/b.png" in out


def test_rewrite_noop_without_eng_id():
    assert rewrite_screenshot_urls("<img src='x'>", "") == "<img src='x'>"


def test_build_report_bundle_is_self_contained(monkeypatch, tmp_path):
    shot_dir = tmp_path / "eng1"
    shot_dir.mkdir()
    (shot_dir / "https.example.com.png").write_bytes(_PNG)
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path)

    data = build_report_bundle({"id": "eng1", "name": "Acme"}, [], [], commands=[], theme=None)

    z = zipfile.ZipFile(io.BytesIO(data))
    names = z.namelist()
    assert "index.html" in names
    assert "screenshots/https.example.com.png" in names
    page = z.read("index.html").decode("utf-8")
    # The HTML points at the bundled screenshot, not the live API.
    assert "screenshots/https.example.com.png" in page
    assert "/api/osint/screenshot/" not in page
    # The bundled image bytes round-trip.
    assert z.read("screenshots/https.example.com.png") == _PNG


def test_build_report_bundle_without_screenshots(monkeypatch, tmp_path):
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path)  # empty — no eng dir
    data = build_report_bundle({"id": "eng9", "name": "Empty"}, [], [], commands=[], theme=None)
    z = zipfile.ZipFile(io.BytesIO(data))
    assert z.namelist() == ["index.html"]


def test_report_bundle_endpoint_returns_zip(monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from src.api.routes.osint import router

    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme Corp','{}','active','now','now')")
    shots = tmp_path / "shots" / "e1"
    shots.mkdir(parents=True)
    (shots / "shot.png").write_bytes(_PNG)
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path / "shots")

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    r = client.get("/api/osint/report/bundle/e1")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "attachment" in r.headers["content-disposition"]
    assert "hannibal_report_Acme_Corp.zip" in r.headers["content-disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert "index.html" in z.namelist()
    assert "screenshots/shot.png" in z.namelist()


def test_subdomain_findings_excluded_from_manual_findings():
    from src.api.routes.report_full import _build_report_html
    findings = [
        {"source": "pentest-tools", "finding_type": "subdomain", "title": "sub.example.com",
         "data_json": json.dumps({"target": "sub.example.com"}), "severity": "info", "created_at": "now"},
        {"source": "pentest-tools", "finding_type": "vulnerability", "title": "SQLiVuln",
         "data_json": json.dumps({"severity": "high"}), "severity": "high", "created_at": "now"},
    ]
    page = _build_report_html({"id": "e1", "name": "Acme"}, [], findings)
    assert "SQLiVuln" in page          # a real finding still renders
    assert "sub.example.com" not in page   # subdomain is NOT lumped into Manual Findings


def test_subdomain_section_shows_inferred_category():
    from src.api.routes.report_full import _build_report_html
    run = {"target": "example.com", "findings_json": json.dumps([
        {"type": "finding", "check": "pentest_tools_subs", "data": {"subdomains": [
            {"host": "api.example.com", "ip": "1.1.1.1"},
            {"host": "cdn.example.com", "ip": "2.2.2.2"}]}}])}
    page = _build_report_html({"id": "e1", "name": "Acme"}, [run], [])
    assert "api.example.com" in page and "cdn.example.com" in page
    assert "api surface" in page      # api.example.com categorized as api surface (high)
    assert "content delivery" in page  # cdn.example.com categorized as content delivery (low)
    # the Subdomains table gained a category column
    assert "category" in page


def test_role_tier_buckets():
    from src.api.routes.report_full import _role_tier
    assert _role_tier("Chief Executive Officer") == "Executive"
    assert _role_tier("VP of Engineering") == "VP / Director"
    assert _role_tier("Senior Software Engineer") == "Technical / IT"
    assert _role_tier("Marketing Manager") == "Management"
    assert _role_tier("") == "Unknown"
    assert _role_tier("Sales Associate") == "Other"


def test_people_section_has_role_source_breakdown():
    from src.api.routes.report_full import _build_report_html
    run = {"target": "acme.com", "findings_json": json.dumps([
        {"type": "finding", "check": "people", "data": {"people": [
            {"name": "Jane CEO", "title": "Chief Executive Officer", "source": "SEC"},
            {"name": "Bob Eng", "title": "Software Engineer", "source": "LinkedIn"},
            {"name": "Pat POC", "title": "", "source": "ARIN"}]}}])}
    page = _build_report_html({"id": "e1", "name": "Acme"}, [run], [])
    assert "By role" in page and "By source" in page
    assert "Executive" in page and "Technical / IT" in page  # role tiers shown
    assert "Jane CEO" in page  # the list itself is still there


def test_uninstalled_tool_shows_notice_when_not_hiding_empty():
    # The 'tool not installed' notice mechanism still exists, but only surfaces in the
    # full-layout mode; the default now omits empty sections (REPORT_HIDE_EMPTY), notices
    # included, per operator preference — see test_report_time_and_empty.
    from src.api.routes import report_full as rf
    original = rf.REPORT_HIDE_EMPTY
    rf.REPORT_HIDE_EMPTY = False
    try:
        run = {"target": "acme.com", "findings_json": json.dumps([
            {"type": "finding", "check": "dnstwist", "status": "ok",
             "data": {"installed": False, "count": 0, "registered": []}}])}
        page = rf._build_report_html({"id": "e1", "name": "Acme"}, [run], [])
        assert "Lookalike Domains" in page
        assert "dnstwist" in page and "not installed" in page
    finally:
        rf.REPORT_HIDE_EMPTY = original


def test_installed_tool_with_no_data_stays_hidden():
    from src.api.routes.report_full import _build_report_html
    # Installed but no lookalikes → no notice, section omitted (legit empty).
    run = {"target": "acme.com", "findings_json": json.dumps([
        {"type": "finding", "check": "dnstwist", "status": "ok",
         "data": {"installed": True, "count": 0, "registered": []}}])}
    page = _build_report_html({"id": "e1", "name": "Acme"}, [run], [])
    assert "not installed" not in page


def test_report_subdomains_section_only_resolved():
    from src.api.routes.report_full import _build_report_html
    run = {"target": "acme.com", "findings_json": json.dumps([
        {"type": "finding", "check": "subdomains", "data": {"subdomains": [
            {"host": "live.acme.com", "ip": "1.2.3.4"},  # resolves
            "dead.acme.com"]}}])}                          # no IP
    page = _build_report_html({"id": "e1", "name": "Acme"}, [run], [])
    assert "live.acme.com" in page
    assert "dead.acme.com" not in page   # unresolved subdomain excluded from the report


def test_exec_report_has_running_header_footer():
    from src.api.routes.exec_report import _build_exec_report_html
    page = _build_exec_report_html({"id": "e1", "name": "Acme"}, [], [], classification="SECRET")
    # position:fixed running header/footer (work in Chrome, unlike @page margin boxes)
    assert "exec-runhead" in page and "exec-runfoot" in page
    assert "position:fixed" in page
    assert "SECRET" in page  # classification stamped (title page + running footer)


def test_report_bundle_endpoint_404(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from src.api.routes.osint import router

    db.init_db(str(tmp_path / "t.db"))
    app = FastAPI()
    app.include_router(router)
    r = TestClient(app).get("/api/osint/report/bundle/nope")
    assert r.status_code == 404


def test_run_report_is_engagement_scoped(monkeypatch, tmp_path):
    """GET /osint/report/run/{id} must be scoped to the owning engagement — a run_id
    from another engagement returns 404 (not that engagement's report), and the
    engagement_id scope param is required. Mirrors the delete-run IDOR guard."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from src.api.routes.osint import router

    db.init_db(str(tmp_path / "scope.db"))
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path)
    with db.get_conn() as c:
        for eid in ("e1", "e2"):
            c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                      "VALUES (?,?,'{}','active','now','now')", (eid, eid.upper()))
        cur = c.execute(
            "INSERT INTO osint_runs (engagement_id,target,mode,status,findings_json,started_at,finished_at) "
            "VALUES ('e1','ex.com','passive','complete','[]','now','now')")
        run_id = cur.lastrowid

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    # Wrong engagement → 404 (can't open e1's scan by guessing its id under e2).
    assert client.get(f"/api/osint/report/run/{run_id}?engagement_id=e2").status_code == 404
    # Missing the scope param → 422 (now required).
    assert client.get(f"/api/osint/report/run/{run_id}").status_code == 422
    # Correct engagement → 200 HTML.
    ok = client.get(f"/api/osint/report/run/{run_id}?engagement_id=e1")
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/html")

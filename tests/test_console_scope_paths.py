"""Console finish-up items 2-3: the audited scope-add route and read-only path completion.

- POST /api/engagements/{id}/resources  -> add_resource (classify, dedupe, audit)
- GET  /api/commands/paths              -> list_paths (read-only, filtered, capped)
"""
import json
import os

import pytest
from fastapi import HTTPException

import src.database as db
from src.safeguards import audit_trail
from src.api.routes.engagement import (
    add_resource,
    AddResourceRequest,
    _classify_resource,
    _normalize_resource,
)
from src.api.routes.commands import list_paths


@pytest.fixture
def eng(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    audit_trail.configure(str(tmp_path / "audit.log"))   # keep the append-only log out of the repo
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES ('e1','E',?,'active','now','now')",
            ('{"domains": ["example.com"], "ips": [], "cidrs": []}',),
        )
    return "e1"


# --- classification -----------------------------------------------------------------------

def test_classify_resource():
    assert _classify_resource("example.com") == "domains"
    assert _classify_resource("10.0.0.5") == "ips"
    assert _classify_resource("2001:db8::1") == "ips"
    assert _classify_resource("10.0.0.0/24") == "cidrs"
    assert _classify_resource("2001:db8::/32") == "cidrs"
    assert _classify_resource("not a host") == "domains"       # unparseable -> treated as a domain


def test_normalize_resource():
    assert _normalize_resource("example.com") == "example.com"
    assert _normalize_resource("https://example.com/login") == "example.com"
    assert _normalize_resource("http://example.com:8080/x?y=1") == "example.com"
    assert _normalize_resource("example.com/foo") == "example.com"      # host-with-path
    assert _normalize_resource("example.com:8443") == "example.com"     # host:port
    assert _normalize_resource("10.0.0.0/24") == "10.0.0.0/24"          # CIDR left intact
    assert _normalize_resource("2001:db8::1") == "2001:db8::1"          # bare IPv6 preserved
    assert _normalize_resource("[2001:db8::1]:8080") == "2001:db8::1"   # bracketed IPv6 + port
    assert _normalize_resource("http://[::1]:8080/x") == "::1"          # IPv6 URL
    assert _normalize_resource("[2001:db8::]/64") == "2001:db8::/64"    # bracketed IPv6 CIDR keeps prefix
    assert _normalize_resource("https://user:pass@example.com/login") == "example.com"  # URL userinfo
    assert _normalize_resource("user@example.com") == "example.com"     # bare userinfo


# --- add_resource -------------------------------------------------------------------------

def test_add_resource_appends_and_audits(eng):
    resp = add_resource("e1", AddResourceRequest(resource="10.0.0.0/24"))
    assert "10.0.0.0/24" in resp.scope["cidrs"]
    with db.get_conn() as c:
        stored = json.loads(c.execute("SELECT scope_json FROM engagements WHERE id='e1'").fetchone()["scope_json"])
        audits = c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE engagement_id='e1' AND event_type='scope_add'"
        ).fetchone()[0]
    assert "10.0.0.0/24" in stored["cidrs"]
    assert audits == 1


def test_add_resource_normalizes_url_before_storing(eng):
    resp = add_resource("e1", AddResourceRequest(resource="https://shop.example.com/cart"))
    assert "shop.example.com" in resp.scope["domains"]
    assert "https://shop.example.com/cart" not in resp.scope["domains"]


def test_add_resource_bracketed_ipv6_goes_to_ips(eng):
    resp = add_resource("e1", AddResourceRequest(resource="[2001:db8::1]:8080"))
    assert "2001:db8::1" in resp.scope["ips"]
    assert "2001:db8::1" not in resp.scope["domains"]


def test_add_resource_dedupes_without_second_audit(eng):
    add_resource("e1", AddResourceRequest(resource="target.test"))
    add_resource("e1", AddResourceRequest(resource="target.test"))   # no-op
    with db.get_conn() as c:
        domains = json.loads(c.execute("SELECT scope_json FROM engagements WHERE id='e1'").fetchone()["scope_json"])["domains"]
        audits = c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type='scope_add'").fetchone()[0]
    assert domains.count("target.test") == 1
    assert audits == 1


def test_add_resource_audit_db_failure_rolls_back_scope(eng, monkeypatch):
    # The DB audit row is written on the SAME transaction as the scope change; if that write
    # fails, the scope expansion must roll back too — never an unaudited scope change.
    import src.api.routes.engagement as eng_mod
    def _boom(*_a, **_k):
        raise RuntimeError("audit insert failed")
    monkeypatch.setattr(eng_mod, "record_scope_add", _boom)

    with pytest.raises(RuntimeError):
        add_resource("e1", AddResourceRequest(resource="rollback.test"))

    with db.get_conn() as c:
        scope = json.loads(c.execute("SELECT scope_json FROM engagements WHERE id='e1'").fetchone()["scope_json"])
        audits = c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE engagement_id='e1' AND event_type='scope_add'"
        ).fetchone()[0]
    assert "rollback.test" not in scope.get("domains", [])   # scope change rolled back
    assert audits == 0                                        # and no orphan audit row


def test_add_resource_case_insensitive_dedup(eng):
    add_resource("e1", AddResourceRequest(resource="dupe.example.com"))
    add_resource("e1", AddResourceRequest(resource="DUPE.EXAMPLE.COM"))   # case variant -> no-op
    with db.get_conn() as c:
        domains = json.loads(c.execute("SELECT scope_json FROM engagements WHERE id='e1'").fetchone()["scope_json"])["domains"]
        audits = c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE engagement_id='e1' AND event_type='scope_add'"
        ).fetchone()[0]
    assert [d.lower() for d in domains].count("dupe.example.com") == 1
    assert audits == 1   # the case variant added nothing, so no second audit event


def test_add_resource_not_gated_by_phishing_state(eng, monkeypatch):
    # Appending a plain scope resource must not be blocked by unrelated phishing-authorization
    # state: even if the whole-scope phishing validation would fail, the add still succeeds.
    from src.safeguards import phishing_gate
    monkeypatch.setattr(phishing_gate, "validate_phishing", lambda *_a, **_k: ["phishing not authorized"])
    resp = add_resource("e1", AddResourceRequest(resource="newhost.example.com"))
    assert "newhost.example.com" in resp.scope["domains"]


def test_add_resource_empty_is_400(eng):
    with pytest.raises(HTTPException) as e:
        add_resource("e1", AddResourceRequest(resource="   "))
    assert e.value.status_code == 400


def test_add_resource_missing_engagement_is_404(eng):
    with pytest.raises(HTTPException) as e:
        add_resource("nope", AddResourceRequest(resource="example.com"))
    assert e.value.status_code == 404


# --- list_paths ---------------------------------------------------------------------------

def test_list_paths_lists_filters_and_sorts(tmp_path):
    (tmp_path / "alpha").mkdir()
    (tmp_path / "beta.txt").write_text("x")
    (tmp_path / ".hidden").write_text("x")

    # Trailing separator -> list the directory itself. Dotfiles hidden, directories first.
    out = list_paths(prefix=str(tmp_path) + os.sep)["items"]
    names = [i["name"] for i in out]
    assert "alpha" in names and "beta.txt" in names
    assert ".hidden" not in names
    assert out[0] == {"name": "alpha", "dir": True}

    # Basename fragment filters the parent directory's entries.
    frag = list_paths(prefix=str(tmp_path / "be"))["items"]
    assert [i["name"] for i in frag] == ["beta.txt"]

    # A fragment that starts with '.' opts back into dotfiles.
    dot = list_paths(prefix=str(tmp_path) + os.sep + ".")["items"]
    assert ".hidden" in [i["name"] for i in dot]


def test_list_paths_cap(tmp_path):
    for i in range(600):
        (tmp_path / f"f{i:04d}").write_text("x")
    out = list_paths(prefix=str(tmp_path) + os.sep)["items"]
    assert len(out) == 500   # _PATHS_CAP


def test_list_paths_nonexistent_and_bad_input():
    assert list_paths(prefix="/no/such/dir/xyz123/")["items"] == []
    assert list_paths(prefix="a\x00b")["items"] == []        # NUL rejected
    assert list_paths(prefix="x" * 5000)["items"] == []       # over the length bound

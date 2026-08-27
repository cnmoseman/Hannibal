"""Unified parser auto-router: content-sniff each upload into the right bucket."""
from __future__ import annotations

import io
import json
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import parser as parser_route
from src.parsers import classify_upload

BLOODHOUND = json.dumps({"meta": {"type": "users", "count": 0}, "data": []}).encode()
AZUREHOUND = json.dumps({"data": [{"kind": "AZUser", "data": {"objectid": "1"}}]}).encode()
PENTEST = json.dumps({"scan_info": {}, "target_name": "acme.com", "results": []}).encode()
SQLITE = b"SQLite format 3\x00" + b"\x00" * 32


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, b in members.items():
            zf.writestr(n, b)
    return buf.getvalue()


def test_classify_by_content_not_extension():
    assert classify_upload("x.csv", b"host,port\na,1") == "pentest_tools"
    assert classify_upload("x.db", SQLITE) == "parser"
    assert classify_upload("nomatter.bin", SQLITE) == "parser"          # SQLite magic, wrong ext
    assert classify_upload("bh.json", BLOODHOUND) == "parser"
    assert classify_upload("az.json", AZUREHOUND) == "parser"
    assert classify_upload("pt.json", PENTEST) == "pentest_tools"
    assert classify_upload("junk.json", b'{"foo": 1}') == "unknown"
    # Overloaded .zip: images → gowitness; json members → parser.
    assert classify_upload("cap.zip", _zip({"a.png": b"\x89PNG", "db.sqlite3": b"x"})) == "gowitness"
    assert classify_upload("bh.zip", _zip({"x_users.json": BLOODHOUND})) == "parser"
    assert classify_upload("empty.zip", _zip({"readme.txt": b"hi"})) == "unknown"


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    app = FastAPI()
    app.include_router(parser_route.router)
    return TestClient(app)


def test_auto_routes_bloodhound_inline(client):
    r = client.post("/api/parser/auto", files={"files": ("bh.json", BLOODHOUND, "application/json")})
    assert r.status_code == 200
    body = r.json()
    assert body["detected"] == {"parser": 1}
    assert body["parse"] is not None and "BloodHound" in body["parse"]["sources"]


def test_auto_routes_pentest_tools_with_engagement(client):
    r = client.post("/api/parser/auto",
                    files={"files": ("pt.json", PENTEST, "application/json")},
                    data={"engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    assert body["detected"] == {"pentest_tools": 1}
    assert body["pentest_tools"] is not None


def test_auto_detects_gowitness_zip_as_hint(client):
    cap = _zip({"shot.png": b"\x89PNG", "gowitness.sqlite3": b"x"})
    r = client.post("/api/parser/auto",
                    files={"files": ("cap.zip", cap, "application/zip")},
                    data={"engagement_id": "e1"})
    body = r.json()
    assert body["detected"] == {"gowitness": 1}
    assert body["gowitness_files"] == ["cap.zip"]
    assert body["parse"] is None


def test_auto_warns_on_unknown(client):
    r = client.post("/api/parser/auto", files={"files": ("junk.json", b'{"x":1}', "application/json")})
    body = r.json()
    assert body["detected"] == {"unknown": 1}
    assert body["warnings"] and "unrecognized" in body["warnings"][0]


def test_auto_rejects_oversize_without_buffering(client, monkeypatch):
    """An over-cap upload is rejected on the declared size (f.size) BEFORE the
    whole body is read into RAM — a size guard, not a post-buffer check."""
    monkeypatch.setattr(parser_route, "MAX_TOTAL_BYTES", 8)

    import starlette.datastructures as sd
    read_calls = {"n": 0}
    orig_read = sd.UploadFile.read

    async def spy_read(self, *a, **k):
        read_calls["n"] += 1
        return await orig_read(self, *a, **k)

    monkeypatch.setattr(sd.UploadFile, "read", spy_read)

    big = b"x" * 4096                          # far over the 8-byte cap
    r = client.post("/api/parser/auto", files={"files": ("big.json", big, "application/json")})
    assert r.status_code == 413
    assert "too large" in r.json()["detail"]
    assert read_calls["n"] == 0                # oversized body was never buffered


def test_auto_under_cap_still_parses(client):
    """A file within the cap parses normally — the size guard doesn't over-block."""
    r = client.post("/api/parser/auto", files={"files": ("bh.json", BLOODHOUND, "application/json")})
    assert r.status_code == 200
    assert r.json()["parse"] is not None

"""HC-local engagement-templates route (audit U7 option A): the saved-preset store moved off
browser localStorage to a server-side JSON file so it survives a browser-cache clear."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes import templates as tpl


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Point the store at a throwaway path so the test never touches the real data dir.
    monkeypatch.setattr(tpl, "_STORE", tmp_path / "engagement_templates.json")
    app = FastAPI()
    app.include_router(tpl.router)
    return TestClient(app)


def _tpl(**over):
    base = {"id": "1", "name": "web pentest", "engagement_type": "pentest",
            "ips": ["1.2.3.4"], "domains": ["ex.com"], "cidrs": [], "phase": "recon",
            "tools": ["nmap", "httpx"]}
    base.update(over)
    return base


def test_get_is_empty_on_first_run(client):
    assert client.get("/api/templates").json() == []


def test_put_then_get_roundtrips(client):
    assert client.put("/api/templates", json=[_tpl()]).status_code == 200
    got = client.get("/api/templates").json()
    assert len(got) == 1
    assert got[0]["name"] == "web pentest" and got[0]["ips"] == ["1.2.3.4"] and got[0]["tools"] == ["nmap", "httpx"]


def test_put_persists_atomically_to_the_store_file(client):
    client.put("/api/templates", json=[_tpl(id="a", name="n")])
    assert not tpl._STORE.with_suffix(".json.tmp").exists()   # tmp renamed away
    assert json.loads(tpl._STORE.read_text(encoding="utf-8"))[0]["name"] == "n"


def test_put_replaces_the_whole_list(client):
    client.put("/api/templates", json=[_tpl(id="1", name="a")])
    client.put("/api/templates", json=[_tpl(id="2", name="b")])   # full-set replace
    got = client.get("/api/templates").json()
    assert [t["name"] for t in got] == ["b"]


def test_rejects_over_the_count_cap(client):
    many = [_tpl(id=str(i), name=f"t{i}") for i in range(201)]
    assert client.put("/api/templates", json=many).status_code == 413


def test_corrupt_store_reads_as_empty_not_500(client):
    tpl._STORE.parent.mkdir(parents=True, exist_ok=True)
    tpl._STORE.write_text("}{ not json", encoding="utf-8")
    assert client.get("/api/templates").json() == []


def test_get_skips_schema_invalid_rows_instead_of_500(client):
    # A valid-JSON list with a schema-invalid row (e.g. hand-edited file) must degrade to
    # skipping that row, not 500 the whole read.
    tpl._STORE.parent.mkdir(parents=True, exist_ok=True)
    tpl._STORE.write_text(json.dumps([
        _tpl(id="1", name="ok"),
        {"nope": "missing required fields"},
    ]), encoding="utf-8")
    r = client.get("/api/templates")
    assert r.status_code == 200
    assert [t["name"] for t in r.json()] == ["ok"]

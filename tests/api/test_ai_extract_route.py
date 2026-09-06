"""POST /api/parser/ai-extract — SSE extraction with a monkeypatched LLM, then commit the
streamed result through /import-to-engagement. No real model call.
"""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database, findings_store
from src.api.routes import parser as parser_route
from src.parsers import ai_extract


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
            "VALUES ('e1','t',?,'active','now','now')",
            (json.dumps({"in_scope": ["10.0.0.0/8"]}),))
    app = FastAPI()
    app.include_router(parser_route.router)
    return TestClient(app)


def _sse_events(text: str) -> list[dict]:
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]


_GOOD_REPLY = json.dumps({"candidates": [{
    "type": "host", "name": "10.0.0.5", "severity": "high",
    "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "version": "1.18"}],
    "reasons": [{"text": "CVE-2021-23017 nginx CVSS 7.5", "weight": 8, "severity": "high"}],
    "data": {"scheme": "https", "title": "Login", "os": "Linux"},
    "findings": [{"asset": "10.0.0.5", "title": "Outdated nginx", "severity": "high",
                  "cvss": 7.5, "cve_ids": ["CVE-2021-23017"], "category": "vulnerability"}]}],
    "finding_only": []})


def test_ai_extract_streams_then_commits(client, monkeypatch):
    async def _fake(_prompt):
        return _GOOD_REPLY
    monkeypatch.setattr(ai_extract, "_default_invoke", _fake)

    r = client.post("/api/parser/ai-extract",
                    files={"files": ("scan.txt", b"nmap 10.0.0.5 443/open nginx", "text/plain")},
                    data={"engagement_id": "e1"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    events = _sse_events(r.text)
    kinds = [e["type"] for e in events]
    assert kinds[0] == "start" and "file" in kinds and "candidate" in kinds and kinds[-1] == "done"

    done = events[-1]
    result = done["result"]
    assert result["target_count"] == 1
    tgt = result["targets"][0]
    assert tgt["type"] == "host" and tgt["enabled"] is True
    assert "ai-extracted" in tgt["tags"]
    assert tgt["ports"][0]["port"] == 443

    # Commit the streamed result through the existing writer.
    commit = client.post("/api/parser/import-to-engagement",
                         json={"engagement_id": "e1", "result": result})
    assert commit.status_code == 200, commit.text
    body = commit.json()
    assert body["hosts_added"] == 1
    assert body["ports_added"] == 1
    assert body["findings_new"] == 1

    # Funnel node carries the merged data + override, and a finding was created unpromoted.
    from src.osint.active_funnel.store import load_funnel
    node = load_funnel("e1").nodes["10.0.0.5"]
    assert node.data["title"] == "Login"
    assert node.data["overrides"]["title"] == "Login"   # override-vocab persisted
    assert node.data["os"] == "Linux"
    findings = findings_store.list_findings("e1", active_only=True)
    assert len(findings) == 1 and findings[0]["promoted"] is False


def test_ai_extract_fail_open_no_500(client, monkeypatch):
    async def _garbage(_prompt):
        return "I cannot help with that."
    monkeypatch.setattr(ai_extract, "_default_invoke", _garbage)
    r = client.post("/api/parser/ai-extract",
                    files={"files": ("x.txt", b"stuff", "text/plain")},
                    data={"engagement_id": "e1"})
    assert r.status_code == 200
    done = _sse_events(r.text)[-1]
    assert done["type"] == "done"
    assert done["result"]["target_count"] == 0          # no candidates, no crash


def test_ai_extract_unknown_engagement_404(client):
    r = client.post("/api/parser/ai-extract",
                    files={"files": ("x.txt", b"stuff", "text/plain")},
                    data={"engagement_id": "nope"})
    assert r.status_code == 404

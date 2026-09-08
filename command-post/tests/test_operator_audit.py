"""Per-operator audit-log sync: the pure chain (core.operator_audit), the agent
reader (operator_agent.sync.read_audit), and the /v1/audit ingest + read endpoints."""

from __future__ import annotations

import importlib
import sqlite3

import pytest

from core import operator_audit as OA
from operator_agent.sync import read_audit


# ── helpers ───────────────────────────────────────────────────────────────────────
def _e(ts, event_type="executed", agent="recon", command="nmap x", target="h1",
       output="", source_ip="", exit_code=0) -> dict:
    return {"ts": ts, "event_type": event_type, "agent_name": agent,
            "command": command, "target": target, "output": output,
            "source_ip": source_ip, "exit_code": exit_code}


def _ingest(operator_id: str, raw: list[dict]) -> list[dict]:
    """Simulate the /v1/audit handler: chain each row, returning the stored-row dicts
    (semantic fields + seq + prev/entry/payload hashes)."""
    chain: list = []
    out: list[dict] = []
    for e in raw:
        ae = OA.append_entry(chain, operator_id, e)
        out.append({**e, "operator_id": operator_id, "seq": ae.seq,
                    "payload_hash": ae.payload_hash, "prev_hash": ae.prev_hash,
                    "entry_hash": ae.entry_hash})
    return out


# ── pure chain ────────────────────────────────────────────────────────────────────
def test_verify_true_on_clean_chain():
    rows = _ingest("alice", [_e("2026-07-14T10:00:00Z"), _e("2026-07-14T10:01:00Z")])
    assert OA.verify_operator_chain(rows) is True


def test_verify_none_when_empty():
    assert OA.verify_operator_chain([]) is None


def test_verify_false_when_a_field_is_edited_after_ingest():
    rows = _ingest("alice", [_e("2026-07-14T10:00:00Z", command="nmap x"),
                             _e("2026-07-14T10:01:00Z")])
    rows[0]["command"] = "rm -rf /"  # tamper the recorded command
    assert OA.verify_operator_chain(rows) is False


def test_verify_false_when_an_entry_is_dropped():
    rows = _ingest("alice", [_e("2026-07-14T10:00:00Z"),
                             _e("2026-07-14T10:01:00Z"),
                             _e("2026-07-14T10:02:00Z")])
    del rows[1]  # splice out the middle entry -> seq gap / linkage break
    assert OA.verify_operator_chain(rows) is False


def test_verify_false_when_exit_code_is_edited():
    rows = _ingest("alice", [_e("2026-07-14T10:00:00Z", exit_code=0)])
    rows[0]["exit_code"] = 1
    assert OA.verify_operator_chain(rows) is False


def test_fingerprint_distinguishes_event_type():
    # SAME command at the SAME instant, recorded first as proposed then executed,
    # must be TWO distinct entries (two real events), not a dedup collision.
    a = OA.entry_fingerprint("eng-1", _e("2026-07-14T10:00:00Z", event_type="proposed"))
    b = OA.entry_fingerprint("eng-1", _e("2026-07-14T10:00:00Z", event_type="executed"))
    assert a != b


def test_fingerprint_ignores_output_for_idempotency():
    # A retry that carries different output for the same event still dedups.
    a = OA.entry_fingerprint("eng-1", _e("2026-07-14T10:00:00Z", output="123 open"))
    b = OA.entry_fingerprint("eng-1", _e("2026-07-14T10:00:00Z", output="(truncated)"))
    assert a == b


# ── agent reader ──────────────────────────────────────────────────────────────────
_DDL = """
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT, event_type TEXT,
    agent_name TEXT, command TEXT, target TEXT, output TEXT, exit_code INTEGER,
    source_ip TEXT, timestamp TEXT
)
"""


def test_read_audit_projects_full_row(tmp_path):
    db = tmp_path / "hannibal.db"
    con = sqlite3.connect(str(db))
    con.execute(_DDL)
    con.executemany(
        "INSERT INTO audit_log (engagement_id, event_type, agent_name, command, "
        "target, output, exit_code, source_ip, timestamp) VALUES (?,?,?,?,?,?,?,?,?)",
        [("e", "executed", "recon", "nmap h1", "h1", "22 open", 0, "10.0.0.5",
          "2026-07-14T10:00:00Z"),
         ("e", "blocked", "exploit", "rm -rf /", "h1", "policy: destructive", None,
          "10.0.0.5", "2026-07-14T10:05:00Z")],
    )
    con.commit()
    con.close()
    rows = read_audit(str(db), "e")
    assert len(rows) == 2
    assert rows[0]["event_type"] == "executed" and rows[0]["source_ip"] == "10.0.0.5"
    assert rows[1]["event_type"] == "blocked" and rows[1]["exit_code"] is None


def test_read_audit_tolerates_missing_table(tmp_path):
    db = tmp_path / "empty.db"
    sqlite3.connect(str(db)).close()
    assert read_audit(str(db), "e") == []


# ── endpoints ─────────────────────────────────────────────────────────────────────
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "AABB", "x-ssl-client-s-dn": "CN=operator:alice"}
_VIEWER = ("admin", "changeme")
# The engagement roster (unscoped /v1/metrics) is lead-only (S8).
_LEAD = ("cp-lead", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "cp-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_audit_ingest_requires_operator_cert(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/audit", json={"engagement_id": "eng-1", "entries": []})
    assert r.status_code == 403  # no client identity


def test_audit_read_requires_viewer_auth(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/audit", params={"engagement_id": "eng-1"}).status_code == 401


def test_audit_ingest_and_read_flow(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="subfinder -d x"),
        _e("2026-07-14T10:05:00Z", event_type="blocked", command="rm -rf /",
           exit_code=None),
    ]})
    assert r.status_code == 200 and r.json()["accepted"] == 2
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert len(d["operators"]) == 1
    op = d["operators"][0]
    assert op["operator"] == "alice" and op["count"] == 2
    assert op["verified"] is True
    assert op["entries"][1]["event_type"] == "blocked"


def test_audit_ingest_deduped_on_retry(monkeypatch):
    c = _client(monkeypatch)
    batch = {"engagement_id": "eng-1", "entries": [_e("2026-07-14T10:00:00Z")]}
    first = c.post("/v1/audit", headers=_ALICE, json=batch)
    second = c.post("/v1/audit", headers=_ALICE, json=batch)  # exact replay
    assert first.json()["accepted"] == 1 and second.json()["accepted"] == 0
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert d["operators"][0]["count"] == 1  # one row, not two


def test_audit_read_requires_engagement(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/audit", auth=_VIEWER).status_code == 400


def test_audit_only_engagement_appears_in_picker(monkeypatch):
    # An engagement with a synced audit log but NO findings must still be selectable,
    # or the Audit tab is unreachable early in an engagement.
    c = _client(monkeypatch)
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1",
                                              "entries": [_e("2026-07-14T10:00:00Z")]})
    d = c.get("/v1/metrics", auth=_LEAD).json()  # no engagement_id -> the lead-only picker list
    assert any(e["id"] == "eng-1" and e["findings"] == 0 for e in d["engagements"])


def test_audit_read_ships_output_and_egress(monkeypatch):
    # The list view now ships command output (capped) + egress IP so the Audit tab can render them.
    c = _client(monkeypatch)
    e = _e("2026-07-14T10:00:00Z")
    e["output"] = "lots and lots of nmap stdout"
    e["source_ip"] = "203.0.113.9"
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [e]})
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    ent = d["operators"][0]["entries"][0]
    assert ent["command"] == e["command"]
    assert ent["output"] == e["output"]
    assert ent["output_full_len"] == len(e["output"])
    assert ent["source_ip"] == "203.0.113.9"
    assert d["operators"][0]["verified"] is True  # verify still uses the stored output


def test_audit_read_tolerates_non_string_output(monkeypatch):
    # A non-string output (client-supplied, stored verbatim) must not 500 the immutable,
    # append-only audit view — it is str()-coerced at the display layer.
    c = _client(monkeypatch)
    e = _e("2026-07-14T10:00:00Z"); e["output"] = 12345
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [e]})
    r = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER)
    assert r.status_code == 200
    ent = r.json()["operators"][0]["entries"][0]
    assert ent["output"] == "12345" and ent["output_full_len"] == 5


def test_audit_read_caps_large_output(monkeypatch):
    # A huge stdout is truncated in the DISPLAY copy (output_full_len records the true size), so the
    # list response stays bounded while the full output remains in the store + hash chain.
    from command_post.app import _AUDIT_OUTPUT_DISPLAY_CAP
    c = _client(monkeypatch)
    e = _e("2026-07-14T10:00:00Z"); e["output"] = "x" * (_AUDIT_OUTPUT_DISPLAY_CAP + 500)
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [e]})
    ent = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()["operators"][0]["entries"][0]
    assert len(ent["output"]) == _AUDIT_OUTPUT_DISPLAY_CAP
    assert ent["output_full_len"] == _AUDIT_OUTPUT_DISPLAY_CAP + 500


def test_audit_ingest_skips_non_dict_entries(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        "oops", 42, None, _e("2026-07-14T10:00:00Z", command="subfinder -d x"),
    ]})
    assert r.status_code == 200 and r.json()["accepted"] == 1  # only the dict entry
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert d["operators"][0]["count"] == 1


def test_audit_ingest_coerces_exit_code(monkeypatch):
    # A malformed client sends a string/float exit_code. Both stores must agree, and
    # the chain must still verify (coercion stabilizes the hashed payload).
    c = _client(monkeypatch)
    e = _e("2026-07-14T10:00:00Z")
    e["exit_code"] = "0"  # not an int on the wire
    r = c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [e]})
    assert r.status_code == 200 and r.json()["accepted"] == 1
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    op = d["operators"][0]
    assert op["entries"][0]["exit_code"] == 0  # coerced to int
    assert op["verified"] is True


def test_audit_multi_operator_grouping(monkeypatch):
    # Two enrolled operators, each with their own chain -> grouped, sorted, and
    # verified independently.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    _bob = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="alice-1")]})
    c.post("/v1/audit", headers=_bob, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="bob-1"),
        _e("2026-07-14T10:01:00Z", command="bob-2")]})
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    assert [o["operator"] for o in d["operators"]] == ["alice", "bob"]  # sorted
    assert d["operators"][0]["count"] == 1 and d["operators"][1]["count"] == 2
    assert all(o["verified"] is True for o in d["operators"])


def test_audit_tamper_detected_end_to_end(monkeypatch):
    # Edit a stored row THROUGH the real store (what an attacker with store access
    # does) and confirm the read endpoint reports that operator tampered while a
    # second, untouched operator stays verified — proving the per-operator flag is
    # independent and detection runs end-to-end, not just in the pure helper.
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_USER", "admin")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    app = importlib.import_module("command_post.app").create_app()
    c = TestClient(app)
    _bob = {"x-ssl-client-fingerprint": "BBCC", "x-ssl-client-s-dn": "CN=operator:bob"}
    c.post("/v1/audit", headers=_ALICE, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="nmap h1", exit_code=0)]})
    c.post("/v1/audit", headers=_bob, json={"engagement_id": "eng-1", "entries": [
        _e("2026-07-14T10:00:00Z", command="bob-clean")]})
    # Tamper with alice's stored command, in place, after ingest.
    app.state.store.operator_audit[("eng-1", "alice")][0]["command"] = "rm -rf /"
    d = c.get("/v1/audit", params={"engagement_id": "eng-1"}, auth=_VIEWER).json()
    by_op = {o["operator"]: o for o in d["operators"]}
    assert by_op["alice"]["verified"] is False   # tamper detected
    assert by_op["bob"]["verified"] is True       # independent, untouched


# ── operator-agent best-effort wiring ─────────────────────────────────────────────
_FINDINGS_DDL = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY, engagement_id TEXT, fingerprint TEXT, source TEXT,
    severity TEXT, title TEXT, asset TEXT, endpoint TEXT, category TEXT,
    cve_ids TEXT, attack_technique_id TEXT, cvss REAL, exploitable INTEGER,
    created_at TEXT, last_seen TEXT, data_json TEXT,
    active INT, false_positive INT, out_of_scope INT
)
"""


def test_audit_push_is_best_effort(monkeypatch, tmp_path):
    # A raising push_audit must NOT fail the operator run: push_sample still returns 0.
    from operator_agent import sync as SYNC
    from operator_agent.client import PushResult

    db = tmp_path / "hannibal.db"
    con = sqlite3.connect(str(db))
    con.execute(_FINDINGS_DDL)
    con.execute(_DDL)  # audit_log, from above
    con.execute("INSERT INTO findings (engagement_id, fingerprint, source, severity, "
                "title, asset, active, false_positive, out_of_scope) "
                "VALUES ('eng-1','fp1','nuclei','high','t','h',1,0,0)")
    con.execute("INSERT INTO audit_log (engagement_id, event_type, agent_name, command, "
                "target, output, exit_code, source_ip, timestamp) "
                "VALUES ('eng-1','executed','recon','nmap h','h','',0,'','2026-07-14T10:00:00Z')")
    con.commit()
    con.close()

    class _FakeClient:
        def __init__(self, *a, **k): pass
        def wait_ready(self, timeout=90.0): return True
        def push(self, op, eng, findings):
            return PushResult(idempotency_key="k" * 12, count=len(list(findings)),
                              delta={}, replayed=False, status_code=200)
        def push_activity(self, op, eng, commands): return len(commands)
        def push_audit(self, op, eng, entries):
            raise RuntimeError("audit endpoint down")  # the failure under test
        def close(self): pass

    monkeypatch.setattr(SYNC, "PushClient", _FakeClient)
    monkeypatch.setenv("OPERATOR_ID", "alice")
    monkeypatch.setenv("ENGAGEMENT_ID", "eng-1")
    monkeypatch.setenv("LOCAL_DB_PATH", str(db))
    assert SYNC.push_sample(print_fn=lambda *a, **k: None) == 0

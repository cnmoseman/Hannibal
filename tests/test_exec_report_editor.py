"""Tests for the AI Executive-report editor: the override render engine, the override
store, the chat-layer endpoints (with a stubbed LLM), and Tier-2 finding_edits."""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.osint import report_overrides as ro
from src.api.routes import osint as osint_mod
from src.api.routes.osint import (
    _build_exec_report_html, _exec_report_surface, _validate_exec_overrides,
    _apply_table_edits, router,
)

ENG = {"name": "Acme Corp",
       "scope_json": json.dumps({"domains": ["acme.com"], "engagement_type": "passive_osint"})}

VERIFIED_FINDINGS = [{
    "source": "dork_verified", "data_json": json.dumps({"findings": [
        {"link": "https://acme.com/backup.zip", "what_it_is": "Exposed backup archive",
         "category": "document", "severity": "medium", "evidence": "10MB zip", "recommend": "remove"},
        {"link": "https://acme.com/admin", "what_it_is": "Admin login portal",
         "category": "login_portal", "severity": "low"},
    ]})
}]


# ── Stage 1: override render engine ──────────────────────────────────────────────

def test_baseline_report_renders():
    html = _build_exec_report_html(ENG, [], [])
    assert "Passive OSINT Report" in html
    assert "<h2>1. Executive Summary</h2>" in html
    assert "<th>Field</th>" in html


def test_title_and_summary_overrides():
    ov = {"title": "Acme Briefing",
          "summary_replace": "Exposure is moderate.\n\nNo single-factor portals.",
          "summary_extra": "Re-run quarterly."}
    out = _build_exec_report_html(ENG, [], [], overrides=ov)
    assert "Acme Briefing" in out
    assert "Exposure is moderate." in out
    assert "Re-run quarterly." in out
    assert "This report maps the externally observable" not in out  # auto prose replaced


def test_section_note_and_column_rename():
    ov = {"section_notes": {"Scope, Tools and Methodology": "Window: Jan 2026."},
          "column_labels": {"Scope": {"Field": "Attribute"}}}
    out = _build_exec_report_html(ENG, [], [], overrides=ov)
    assert "Window: Jan 2026." in out
    assert "<th>Attribute</th>" in out and "<th>Field</th>" not in out


def test_hidden_section_and_added_finding():
    hidden = _build_exec_report_html(ENG, [], [], overrides={"hidden_sections": ["Executive Summary"]})
    assert "<h2>1. Executive Summary</h2>" not in hidden

    added = _build_exec_report_html(ENG, [], [], overrides={"added_findings": [{
        "severity": "high", "category": "document", "what_it_is": "Exposed .env",
        "link": "https://acme.com/.env", "evidence": "creds", "recommend": "rotate"}]})
    # Added findings render as a normal, cohesive section — no "analyst-added" labelling.
    assert "Additional Findings" in added and "Exposed .env" in added
    assert "analyst" not in added.lower()


# ── Override store ───────────────────────────────────────────────────────────────

@pytest.fixture
def store_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E','{}','active','now','now')")
    return "e1"


def test_store_roundtrip_clean_upsert_reset(store_db):
    assert ro.load_overrides("e1") == {}
    stored = ro.save_overrides("e1", {"title": "X", "bogus": 1, "summary_extra": ""},
                               history=[{"role": "user", "content": "hi"}])
    assert stored == {"title": "X"}                       # bogus + empty dropped
    assert ro.load_history("e1") == [{"role": "user", "content": "hi"}]
    ro.save_overrides("e1", {"title": "Y"})               # upsert
    with db.get_conn() as c:
        n = c.execute("SELECT COUNT(*) FROM report_overrides WHERE engagement_id='e1'").fetchone()[0]
    assert n == 1
    ro.reset_overrides("e1")
    assert ro.load_overrides("e1") == {}


# ── Tier-2: finding_edits ────────────────────────────────────────────────────────

def test_finding_edits_hide_reseverity_reword():
    surf = _exec_report_surface(ENG, [], VERIFIED_FINDINGS, {})
    assert {f["link"] for f in surf["findings"]} == {
        "https://acme.com/backup.zip", "https://acme.com/admin"}

    base = _build_exec_report_html(ENG, [], VERIFIED_FINDINGS)
    assert "Exposed backup archive" in base and "MEDIUM (1)" in base

    ov = {"finding_edits": {
        "https://acme.com/backup.zip": {"severity": "critical", "text": "Full DB backup leaked"},
        "https://acme.com/admin": {"hidden": True}}}
    out = _build_exec_report_html(ENG, [], VERIFIED_FINDINGS, overrides=ov)
    assert "Full DB backup leaked" in out and "Exposed backup archive" not in out
    assert "CRITICAL (1)" in out and "MEDIUM (1)" not in out
    assert "Admin login portal" not in out


def test_validate_finding_edits_drops_unknown_and_clamps():
    surf = _exec_report_surface(ENG, [], VERIFIED_FINDINGS, {})
    v = _validate_exec_overrides({"finding_edits": {
        "https://acme.com/backup.zip": {"severity": "BOGUS"},
        "https://unknown.com/x": {"hidden": True}}}, surf)
    fe = v.get("finding_edits", {})
    assert "https://unknown.com/x" not in fe
    assert fe["https://acme.com/backup.zip"]["severity"] in (
        "critical", "high", "medium", "low", "info")


def test_validate_drops_unknown_sections_and_keys():
    surf = _exec_report_surface(ENG, [], [], {})
    v = _validate_exec_overrides(
        {"title": "T", "bogus": 1, "hidden_sections": ["Nope"],
         "section_notes": {"Nope": "x"}, "column_labels": {"NoTable": {"a": "b"}}}, surf)
    assert v == {"title": "T"}


def test_validate_survives_wrong_typed_values():
    """An LLM emitting wrong-typed values (bare string for a list/dict, int, etc.) must
    not crash validation — clean_overrides drops them by type."""
    surf = _exec_report_surface(ENG, [], [], {})
    v = _validate_exec_overrides({
        "hidden_sections": "Executive Summary",   # str, expected list
        "section_notes": "oops",                    # str, expected dict
        "column_labels": [1, 2],                    # list, expected dict
        "finding_edits": "x",                       # str, expected dict
        "added_findings": {"not": "a list"},        # dict, expected list
        "title": "Kept",
    }, surf)
    assert v == {"title": "Kept"}


def test_finding_edits_validation_normalizes_link():
    """A non-canonical link form (trailing slash / case) still validates."""
    surf = _exec_report_surface(ENG, [], VERIFIED_FINDINGS, {})
    v = _validate_exec_overrides(
        {"finding_edits": {"https://acme.com/admin/": {"hidden": True}}}, surf)  # trailing slash
    assert "https://acme.com/admin/" in v.get("finding_edits", {})


# ── table_edits: add/remove columns & rows ───────────────────────────────────────

ROWS3 = ("<tr><td>a1</td><td>b1</td><td>c1</td></tr>"
         "<tr><td>a2</td><td>b2</td><td>c2</td></tr>")


def test_apply_table_edits_remove_and_add_column():
    h, b = _apply_table_edits(["A", "B", "C"], ROWS3, {"remove_columns": ["B"]})
    assert h == ["A", "C"] and "b1" not in b and "a1" in b and "c1" in b

    h, b = _apply_table_edits(["A", "B", "C"], ROWS3, {"add_columns": [{"header": "D", "value": "x"}]})
    assert h == ["A", "B", "C", "D"] and b.count("<td>x</td>") == 2


def test_apply_table_edits_remove_and_add_row():
    h, b = _apply_table_edits(["A", "B", "C"], ROWS3, {"remove_rows": [1]})
    assert "a1" not in b and "a2" in b and b.count("<tr>") == 1

    h, b = _apply_table_edits(["A", "B", "C"], ROWS3, {"add_rows": [["a3", "b3", "c3"]]})
    assert "a3" in b and b.count("<tr>") == 3


def test_apply_table_edits_escapes_added_cells():
    _, b = _apply_table_edits(["A", "B", "C"], ROWS3, {"add_rows": [["<script>x</script>", "y", "z"]]})
    assert "&lt;script&gt;" in b and "<script>" not in b


def test_table_edits_in_report_and_surface():
    surf = _exec_report_surface(ENG, [], [], {})
    assert "Scope" in surf["table_headers"] and surf["table_headers"]["Scope"] == ["Field", "Detail"]

    out = _build_exec_report_html(ENG, [], [], overrides={
        "table_edits": {"Scope": {"add_columns": [{"header": "Owner", "value": "—"}],
                                  "add_rows": [["Custom field", "Custom value", "ACME-OWNER"]]}}})
    assert "<th>Owner</th>" in out and "ACME-OWNER" in out


def test_validate_table_edits_drops_unknown_caption_and_coerces():
    surf = _exec_report_surface(ENG, [], [], {})
    v = _validate_exec_overrides({"table_edits": {
        "Scope": {"remove_columns": ["Detail"], "remove_rows": ["2", "x"], "bogus": 1},
        "No Such Table": {"remove_columns": ["X"]}}}, surf)
    te = v.get("table_edits", {})
    assert "No Such Table" not in te
    assert te["Scope"]["remove_columns"] == ["Detail"] and te["Scope"]["remove_rows"] == [2]
    assert "bogus" not in te["Scope"]


# ── Stage 2: chat-layer endpoints (stubbed LLM, isolated instruction file) ───────

class _StubModel:
    reply = '{"overrides": {}, "reply": "ok", "need": false}'

    def invoke(self, _msgs):
        return type("R", (), {"content": _StubModel.reply})()


@pytest.fixture
def client(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme',?, 'active','now','now')", (ENG["scope_json"],))
    # Stub the LLM and isolate the (global) instruction file so PUT can't clobber the repo's.
    import src.llm.provider as prov
    monkeypatch.setattr(prov, "get_chat_model", lambda *a, **k: _StubModel())
    monkeypatch.setattr(osint_mod.exec_editor, "_EXEC_INSTRUCTIONS_PATH", tmp_path / "instr.md")
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _chat(client, message):
    """POST a scribe turn and return its final 'done' SSE event (reply/need/changed/overrides)."""
    r = client.post("/api/osint/exec-report/chat",
                    json={"engagement_id": "e1", "message": message, "history": []})
    done = {}
    for line in r.text.splitlines():
        if line.startswith("data: "):
            ev = json.loads(line[6:])
            if ev.get("type") == "done":
                done = ev
    return done


def test_endpoints_overrides_chat_persist_render(client):
    assert client.get("/api/osint/exec-report/overrides/e1").json() == {"overrides": {}, "history": []}

    _StubModel.reply = json.dumps({
        "overrides": {"title": "Acme Briefing", "hidden_sections": ["Executive Summary"],
                      "column_labels": {"Scope": {"Field": "Attribute"}},
                      "bogus": 1, "section_notes": {"Nonexistent": "x"}},
        "reply": "Done.", "need": False})
    j = _chat(client, "edit")
    ov = j["overrides"]
    assert ov["title"] == "Acme Briefing" and ov["hidden_sections"] == ["Executive Summary"]
    assert "bogus" not in ov and "section_notes" not in ov

    persisted = client.get("/api/osint/exec-report/overrides/e1").json()
    assert persisted["overrides"]["title"] == "Acme Briefing" and len(persisted["history"]) == 2

    body = client.get("/api/osint/report/e1?style=exec").text
    assert "Acme Briefing" in body and "<h2>1. Executive Summary</h2>" not in body
    assert "<th>Attribute</th>" in body


def test_streamed_reply_and_patch_merge_preserves_siblings(client):
    # New format: plain reply, then ===PATCH=== + a FLAT patch. Streams reply deltas.
    _StubModel.reply = 'Set the title.\n===PATCH===\n{"title": "First"}'
    ev = _chat(client, "title")
    assert ev["reply"] == "Set the title." and ev["overrides"]["title"] == "First"

    # A second patch touching a different key must not drop the first.
    _StubModel.reply = 'Added a note.\n===PATCH===\n{"section_notes": {"Scope": "hi"}}'
    ev = _chat(client, "note")
    assert ev["overrides"]["title"] == "First"           # sibling preserved by the merge


def test_endpoints_need_and_nonjson_and_reset(client):
    _StubModel.reply = json.dumps({"overrides": {"title": "Keep"}, "reply": "ok", "need": False})
    _chat(client, "set")

    _StubModel.reply = json.dumps({"overrides": {"title": "NOPE"}, "reply": "severity?", "need": True})
    j = _chat(client, "add")
    assert j["need"] is True and j["overrides"]["title"] == "Keep"

    _StubModel.reply = "I cannot do that."
    j = _chat(client, "?")
    assert j["need"] is True and j["overrides"]["title"] == "Keep"

    client.post("/api/osint/exec-report/reset/e1")
    assert client.get("/api/osint/exec-report/overrides/e1").json()["overrides"] == {}


def test_endpoints_instructions_roundtrip(client):
    assert "JSON" in client.get("/api/osint/exec-report/instructions").json()["content"]
    client.put("/api/osint/exec-report/instructions", json={"content": "# Custom\nBe terse."})
    assert "Be terse." in client.get("/api/osint/exec-report/instructions").json()["content"]

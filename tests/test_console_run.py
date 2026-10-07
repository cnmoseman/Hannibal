"""Command console exec path — U+001E marker framing, scope-block, elevation, and
anti-spoof output sanitization: the pure _translate_chunk core plus the /console-run
stream. The executor is stubbed at the _provider_stream seam, so these exercise the
route's framing/interruption logic without running a real command."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.api.routes import commands as C
from src.api.routes.commands import _RS, _sanitize_output, _translate_chunk
from src.safeguards.executor import SUDO_REQUIRED_MARKER

# The executor's REAL sudo-required chunk (marker + trailing prose), not the bare marker —
# so the route's `startswith(SUDO_REQUIRED_MARKER)` is exercised faithfully and a
# startswith→exact-equality regression would be caught.
_SUDO_CHUNK = f"{SUDO_REQUIRED_MARKER} This command needs your sudo password.\n"


# ── pure unit: _translate_chunk (the anti-spoof core) ─────────────────────────

def test_translate_elevation_marker_when_control_allowed():
    text, code = _translate_chunk(_SUDO_CHUNK, allow_control=True)
    assert text == f"{_RS}[ELEVATION_REQUIRED]\n" and code is None


def test_translate_blocked_marker_carries_reason():
    text, code = _translate_chunk("[BLOCKED] target out of scope", allow_control=True)
    assert text.startswith(f"{_RS}[BLOCKED_BY_POLICY]")
    assert "out of scope" in text and code is None


def test_translate_blocked_shaped_tool_output_is_not_a_control_frame():
    # allow_control=False: a line that merely LOOKS like a sentinel is tool output, not a block.
    text, code = _translate_chunk("[BLOCKED] not really", allow_control=False)
    assert "[BLOCKED_BY_POLICY]" not in text and text == "[BLOCKED] not really"


def test_translate_strips_injected_frame_char():
    # A child process cannot forge a marker: the U+001E frame char is stripped, and the
    # surrounding real output is preserved intact (not dropped along with the frame char).
    text, _ = _translate_chunk(f"ok{_RS}[EXIT] spoof", allow_control=False)
    assert _RS not in text and text == "ok[EXIT] spoof"


def test_translate_extracts_exit_code():
    _, code = _translate_chunk("done [exit code: 7]\n", allow_control=False)
    assert code == 7


def test_sanitize_strips_rs():
    assert _sanitize_output(f"a{_RS}b{_RS}c") == "abc"


# ── integration: /console-run stream ──────────────────────────────────────────

def _client(tmp_path, monkeypatch, chunks):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")

    async def fake_stream():
        for ch in chunks:
            yield ch

    monkeypatch.setattr(C, "_provider_stream", lambda **kw: fake_stream())
    app = FastAPI()
    app.include_router(C.router)
    return TestClient(app)


def _run(client, command="echo hi"):
    return client.post("/api/commands/console-run",
                       json={"projectId": "e1", "command": command}).text


def test_console_run_normal_emits_output_and_exit(tmp_path, monkeypatch):
    # Exit trailer arrives as its OWN final chunk, as the real executor emits it.
    client = _client(tmp_path, monkeypatch, ["hello\n", "world\n", "\n[exit code: 0]\n"])
    body = _run(client)
    assert "hello" in body and "world" in body
    assert f"{_RS}[EXIT]" in body and '"code": 0' in body
    assert "[BLOCKED_BY_POLICY]" not in body


def test_console_run_scope_block_has_no_exit(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, ["[BLOCKED] out of scope"])
    body = _run(client, "nmap evil.example")
    assert f"{_RS}[BLOCKED_BY_POLICY]" in body and "out of scope" in body
    assert f"{_RS}[EXIT]" not in body        # interrupted → no completion marker


def test_console_run_elevation_required(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, [_SUDO_CHUNK])
    body = _run(client, "sudo nmap x")
    assert f"{_RS}[ELEVATION_REQUIRED]" in body and f"{_RS}[EXIT]" not in body


def test_console_run_blocked_shaped_output_midstream_is_not_a_block(tmp_path, monkeypatch):
    # Real output starts, THEN a [BLOCKED]-shaped line arrives — that is tool output, not a
    # policy block, so it must not be reframed, it must still be FORWARDED as output, and the
    # run must complete with EXIT.
    client = _client(tmp_path, monkeypatch,
                     ["starting\n", "[BLOCKED] fake\n", "\n[exit code: 0]\n"])
    body = _run(client)
    assert "[BLOCKED_BY_POLICY]" not in body    # not misframed as a policy block
    assert "[BLOCKED] fake" in body             # the sentinel-shaped line is preserved as output
    assert f"{_RS}[EXIT]" in body               # run completes normally

"""Recon Engine P2.3b — the /ws/recon handler (src.api.websocket.recon_websocket).

Exercises the handler with a fake WebSocket transport and a fake recon manager, proving the
per-connection drive-task lifecycle:
  (a) "start" spawns manager.drive(run, emit=...);
  (b) "advance" spawns manager.advance(run, emit=...);
  (c) an unknown run_id yields a run_id-tagged {"type":"error","content":"unknown run_id"} frame;
  (d) a disconnect cancels every outstanding drive task.

manager + drive/advance are imported INSIDE recon_websocket(), so we monkeypatch the source
module (src.recon.manager.*). Mirrors tests/test_websocket.py.
"""
from __future__ import annotations

import asyncio
import json
from collections import deque

import pytest
from fastapi import WebSocketDisconnect

from src.api import websocket as ws_mod
from src.recon import manager as recon_manager


class FakeWS:
    def __init__(self, scripted):
        self._queue = deque(scripted)
        self.sent: list[dict] = []
        self.client = "test-client"

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        for _ in range(3):
            await asyncio.sleep(0)   # let spawned tasks reach their first await
        if not self._queue:
            raise WebSocketDisconnect()
        return self._queue.popleft()

    async def send_json(self, payload: dict) -> None:
        self.sent.append(payload)


def _msg(msg_type: str, run_id: str = "r1") -> str:
    return json.dumps({"type": msg_type, "run_id": run_id})


@pytest.fixture
def a_run():
    return object()


@pytest.fixture(autouse=True)
def _known_run(monkeypatch, a_run):
    monkeypatch.setattr(recon_manager.manager, "get", lambda run_id: a_run)


async def _drain(coro):
    await coro
    for _ in range(5):
        await asyncio.sleep(0)


async def test_start_spawns_drive(monkeypatch, a_run):
    calls = []
    async def fake_drive(run, *, emit, **kw):
        calls.append(("drive", run))
    monkeypatch.setattr(recon_manager, "drive", fake_drive)

    ws = FakeWS([_msg("start")])
    await _drain(ws_mod.recon_websocket(ws))
    assert calls == [("drive", a_run)]


async def test_advance_spawns_advance(monkeypatch, a_run):
    calls = []
    async def fake_advance(run, *, emit, **kw):
        calls.append(("advance", run))
    monkeypatch.setattr(recon_manager, "advance", fake_advance)

    ws = FakeWS([_msg("advance")])
    await _drain(ws_mod.recon_websocket(ws))
    assert calls == [("advance", a_run)]


async def test_duplicate_start_while_driving_is_acknowledged(monkeypatch, a_run):
    # A second start/advance for a run whose drive task is still in flight (double-click, or an
    # approval sent mid-stage) must NOT spawn a second task, and must tell the operator it was
    # ignored rather than dropping it silently.
    calls = []
    gate = asyncio.Event()
    async def fake_drive(run, *, emit, **kw):
        calls.append(run)
        await gate.wait()            # stay in-flight so the 2nd start hits the duplicate guard
    monkeypatch.setattr(recon_manager, "drive", fake_drive)

    ws = FakeWS([_msg("start"), _msg("start")])
    try:
        await _drain(ws_mod.recon_websocket(ws))
    finally:
        gate.set()                   # belt-and-suspenders: release in case cleanup didn't cancel it
    assert len(calls) == 1           # the duplicate did NOT spawn a second drive
    assert {"type": "recon_busy", "run_id": "r1",
            "content": "a stage is already running for this run; duplicate request ignored"} in ws.sent


async def test_unknown_run_id_yields_error_frame(monkeypatch):
    monkeypatch.setattr(recon_manager.manager, "get", lambda run_id: None)
    ws = FakeWS([_msg("start", "nope")])
    await _drain(ws_mod.recon_websocket(ws))
    # tagged with the run_id the client sent, so a multi-run socket can attribute the error
    assert {"type": "error", "content": "unknown run_id", "run_id": "nope"} in ws.sent


async def test_halt_on_gone_run_acks_without_fabricating_terminal(monkeypatch):
    # A halt for a run that already finished + pruned must acknowledge, not emit "unknown run_id":
    # the operator's intent (stop it) is already satisfied. But it must NOT emit a second terminal
    # recon_done — the run already sent its real terminal status (done/failed/halted) before pruning,
    # and the handler can't know which, so fabricating 'halted' here would misreport a 'done' run.
    monkeypatch.setattr(recon_manager.manager, "get", lambda run_id: None)
    ws = FakeWS([_msg("halt", "gone")])
    await _drain(ws_mod.recon_websocket(ws))
    assert {"type": "recon_halt_ack", "run_id": "gone"} in ws.sent        # non-terminal ack
    assert not any(f.get("type") == "recon_done" for f in ws.sent)        # no fabricated terminal
    assert not any(f.get("type") == "error" for f in ws.sent)             # no error frame for halt


async def test_disconnect_cancels_in_flight_drive(monkeypatch):
    cancelled = []
    async def fake_drive(run, *, emit, **kw):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append("drive")
            raise
    monkeypatch.setattr(recon_manager, "drive", fake_drive)

    # start, then the queue drains → WebSocketDisconnect → finally cancels the task.
    ws = FakeWS([_msg("start")])
    await _drain(ws_mod.recon_websocket(ws))
    assert cancelled == ["drive"]


async def test_halt_cancels_task_then_finalizes_via_manager(monkeypatch, a_run):
    # halt must (1) cancel the in-flight drive task AND (2) call manager.halt to finalize — else the
    # cancelled run dangles 'running' and wedges the engagement at a permanent 409.
    order = []
    async def fake_drive(run, *, emit, **kw):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            order.append("cancel")
            raise
    async def fake_halt(run, *, emit, **kw):
        order.append("halt")
        return "halted"
    monkeypatch.setattr(recon_manager, "drive", fake_drive)
    monkeypatch.setattr(recon_manager, "halt", fake_halt)

    ws = FakeWS([_msg("start"), _msg("halt")])
    await _drain(ws_mod.recon_websocket(ws))
    assert order == ["cancel", "halt"]   # cancellation reaches the task BEFORE finalize


async def test_emit_forwards_to_socket(monkeypatch, a_run):
    # The emit the handler hands the manager must send frames down the socket.
    async def fake_drive(run, *, emit, **kw):
        await emit({"type": "recon_stage", "event": "start", "stage": "resolve"})
    monkeypatch.setattr(recon_manager, "drive", fake_drive)

    ws = FakeWS([_msg("start")])   # _msg default run_id is "r1"
    await _drain(ws_mod.recon_websocket(ws))
    # Run-scoped frames are tagged with the run_id so a multi-run socket can attribute them.
    assert {"type": "recon_stage", "event": "start", "stage": "resolve", "run_id": "r1"} in ws.sent

"""GAP1 — autopilot WebSocket halt/cancel behaviour (no source change).

Exercises src.api.websocket.autopilot_websocket() with a fake WebSocket transport
and fake driver/manager, proving the per-connection drive-task lifecycle:
  (a) halt cancels the in-flight drive task, THEN calls driver.halt (order matters);
  (b) a duplicate "start" while a run is already driving is dropped (coro.close());
  (c) a background drive-task exception is LOGGED via the done-callback and NOT
      surfaced to the client as an error frame;
  (d) socket disconnect cancels every outstanding drive task;
  (e) an unknown run_id yields the {"type":"error","content":"unknown run_id"} frame.

driver + manager are imported INSIDE autopilot_websocket(), so we monkeypatch the
source modules (src.autopilot.driver.*, src.autopilot.manager.manager.get). The
_emitter()/fake-callable style mirrors tests/test_autopilot_driver.py.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import deque

import pytest
from fastapi import WebSocketDisconnect

from src.api import websocket as ws_mod
from src.autopilot import driver
from src.autopilot.manager import manager


class FakeWS:
    """Minimal WebSocket stand-in.

    receive_text() pops a scripted deque of raw strings and raises
    WebSocketDisconnect when drained; a few sleep(0) turns per receive let any
    freshly-spawned background drive task reach its first await before the next
    message is delivered. send_json() captures every emitted frame.
    """

    def __init__(self, scripted):
        self._queue = deque(scripted)
        self.sent: list[dict] = []
        self.client = "test-client"

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        # Flush the event loop so spawned tasks start (and block) deterministically.
        for _ in range(3):
            await asyncio.sleep(0)
        if not self._queue:
            raise WebSocketDisconnect()
        return self._queue.popleft()

    async def send_json(self, payload: dict) -> None:
        self.sent.append(payload)


def _msg(msg_type: str, run_id: str = "r1") -> str:
    return json.dumps({"type": msg_type, "run_id": run_id})


@pytest.fixture
def a_run():
    """A sentinel run object; truthy so manager.get(run_id) is treated as known."""
    return object()


@pytest.fixture(autouse=True)
def _known_run(monkeypatch, a_run):
    """Default: every run_id is known. Individual tests override for the unknown case."""
    monkeypatch.setattr(manager, "get", lambda run_id: a_run)


async def _drain(coro):
    """Run the handler coroutine, then flush pending background-task callbacks."""
    await coro
    for _ in range(5):
        await asyncio.sleep(0)


async def test_halt_cancels_in_flight_drive_then_calls_halt(monkeypatch):
    """(a) halt awaits _cancel (cancellation reaches the drive task) THEN driver.halt."""
    calls: list[str] = []

    async def fake_drive(run_id, run, *, emit, **kw):
        try:
            await asyncio.sleep(3600)  # hang like a long nmap step
        except asyncio.CancelledError:
            calls.append("cancel")  # cancellation reached the drive task
            raise

    async def fake_halt(run_id, run, *, emit, **kw):
        calls.append("halt")
        return "halted"

    monkeypatch.setattr(driver, "drive", fake_drive)
    monkeypatch.setattr(driver, "halt", fake_halt)

    ws = FakeWS([_msg("start"), _msg("halt")])
    await _drain(ws_mod.autopilot_websocket(ws))

    # _cancel ran (drive task saw CancelledError) BEFORE driver.halt.
    assert calls == ["cancel", "halt"]


async def test_duplicate_start_is_dropped_while_driving(monkeypatch):
    """(b) a second 'start' for a run already driving is suppressed via coro.close()."""
    body_entered = 0

    async def fake_drive(run_id, run, *, emit, **kw):
        nonlocal body_entered
        body_entered += 1  # only the surviving coroutine's body runs
        await asyncio.sleep(3600)

    monkeypatch.setattr(driver, "drive", fake_drive)

    ws = FakeWS([_msg("start"), _msg("start")])
    await _drain(ws_mod.autopilot_websocket(ws))

    # First task is still running when the second start arrives, so the second
    # coroutine is closed before it ever executes: exactly one invocation survives.
    assert body_entered == 1


async def test_background_drive_exception_logged_not_sent(monkeypatch, caplog):
    """(c) a drive-task exception is LOGGED via _finished, never sent as an error frame."""

    async def boom(run_id, run, *, emit, **kw):
        raise RuntimeError("drive blew up")

    monkeypatch.setattr(driver, "drive", boom)

    ws = FakeWS([_msg("start")])
    with caplog.at_level(logging.ERROR, logger="src.api.websocket"):
        await _drain(ws_mod.autopilot_websocket(ws))

    # Logged by the done-callback...
    assert any("Autopilot drive task" in r.getMessage() and "failed" in r.getMessage()
               for r in caplog.records)
    # ...and NOT surfaced to the client.
    assert not any(f.get("type") == "error" for f in ws.sent)


async def test_disconnect_cancels_all_drive_tasks(monkeypatch):
    """(d) socket disconnect cancels every outstanding drive task in the finally block."""
    cancelled: list[str] = []

    async def fake_drive(run_id, run, *, emit, **kw):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append(run_id)
            raise

    monkeypatch.setattr(driver, "drive", fake_drive)

    # start, then the queue drains → WebSocketDisconnect → finally cancels the task.
    ws = FakeWS([_msg("start", "rX")])
    await _drain(ws_mod.autopilot_websocket(ws))

    assert cancelled == ["rX"]


async def test_unknown_run_id_yields_error_frame(monkeypatch):
    """(e) manager.get() returning None yields the 'unknown run_id' error frame."""
    monkeypatch.setattr(manager, "get", lambda run_id: None)

    ws = FakeWS([_msg("start", "nope")])
    await _drain(ws_mod.autopilot_websocket(ws))

    assert {"type": "error", "content": "unknown run_id"} in ws.sent

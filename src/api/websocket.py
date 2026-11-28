"""WebSocket endpoint for streaming agent chat responses."""
from __future__ import annotations

import json
import logging

from fastapi import WebSocket, WebSocketDisconnect

from src.agents.graph import run_graph
from src.database import get_conn

log = logging.getLogger(__name__)

# In-memory conversation history per engagement (keyed by engagement_id)
_conversations: dict[str, list] = {}


def clear_conversation(engagement_id: str) -> None:
    """Drop an engagement's in-memory chat history (used on engagement delete)."""
    _conversations.pop(engagement_id, None)


async def autopilot_websocket(websocket: WebSocket) -> None:
    """Drive an L3 autopilot run and stream its step/finding/pause/done events.

    The run is created first via POST /api/auto/run/start (which returns run_id); the client
    then connects here and sends {type, run_id}:
      - "start"   → drive until pause or terminal
      - "confirm" → run the paused Tier-2 step, then resume driving
      - "halt"    → stop the run

    The driving loop runs as a background task so the receive loop stays responsive: a
    "halt" (or "confirm") arriving while a long step is in flight is processed immediately
    instead of waiting for the current command to finish. Halt cancels the in-flight task,
    which propagates cancellation into the executor and kills the running tool.
    """
    import asyncio

    from src.autopilot import driver
    from src.autopilot.manager import manager

    await websocket.accept()
    log.info("Autopilot WebSocket connected: %s", websocket.client)

    drive_tasks: dict[str, asyncio.Task] = {}

    async def emit(payload: dict) -> None:
        await websocket.send_json(payload)

    def _spawn(run_id: str, coro) -> None:
        existing = drive_tasks.get(run_id)
        if existing and not existing.done():
            coro.close()  # already driving this run — ignore the duplicate start
            return
        task = asyncio.create_task(coro)
        drive_tasks[run_id] = task

        def _finished(t: asyncio.Task) -> None:
            if drive_tasks.get(run_id) is t:
                drive_tasks.pop(run_id, None)
            if not t.cancelled() and t.exception() is not None:
                log.error("Autopilot drive task for %s failed: %s", run_id, t.exception())

        task.add_done_callback(_finished)

    async def _cancel(run_id: str) -> None:
        task = drive_tasks.pop(run_id, None)
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "content": "Invalid JSON"})
                continue

            msg_type = data.get("type", "")
            run_id = data.get("run_id", "")
            run = manager.get(run_id)
            if run is None:
                await websocket.send_json({"type": "error", "content": "unknown run_id"})
                continue

            if msg_type in ("start", "drive"):
                _spawn(run_id, driver.drive(run_id, run, emit=emit))
            elif msg_type == "confirm":
                _spawn(run_id, driver.confirm_and_continue(run_id, run, emit=emit))
            elif msg_type == "halt":
                await _cancel(run_id)  # stop the in-flight step (kills the running tool)
                await driver.halt(run_id, run, emit=emit)
            else:
                await websocket.send_json(
                    {"type": "error", "content": f"unknown message type: {msg_type}"})
    except WebSocketDisconnect:
        log.info("Autopilot WebSocket disconnected: %s", websocket.client)
    finally:
        # Don't leave a driving loop (and its child process) running after the socket drops.
        for task in list(drive_tasks.values()):
            task.cancel()


async def recon_websocket(websocket: WebSocket) -> None:
    """Drive a recon run and stream its stage/node/pause/done/error events.

    The run is created first via POST /api/recon/run/start (which returns run_id); the client then
    connects here and sends {type, run_id}:
      - "start"   → drive until the next pause or terminal (auto-within-scope runs straight to
                    done; an approve-level run pauses before its first stage)
      - "advance" → operator approved the current pause: run the one gated stage, then continue to
                    the next pause/terminal (approve-level stepping). Under approve-each the pause
                    is per host (`pause_kind: "probe"`); the client echoes that frame's `node` and
                    only that host is probed
      - "halt"    → cancel the in-flight driving task; the funnel is persisted per completed stage,
                    so progress isn't lost and the operator can reconnect and resume

    Driving runs as a background task so the receive loop stays responsive: a "halt" arriving while
    a stage is in flight is processed immediately. A disconnect cancels every outstanding task. The
    recon manager owns the run lifecycle (record finish + registry pruning); this handler only wires
    the socket's send to the manager's emit and manages the per-connection drive tasks.
    """
    import asyncio

    from src.recon import manager as recon_manager

    await websocket.accept()
    log.info("Recon WebSocket connected: %s", websocket.client)

    drive_tasks: dict[str, asyncio.Task] = {}
    send_lock = asyncio.Lock()

    async def emit(payload: dict) -> None:
        # Serialize sends: a client may drive more than one run_id on one socket, whose drive tasks
        # run in parallel; Starlette does not serialize concurrent send_json on a single WebSocket,
        # so without this an interleaved send raises and a run's events would be silently dropped.
        async with send_lock:
            await websocket.send_json(payload)

    def _tagged_emit(run_id: str):
        """Wrap `emit` so every run-scoped frame carries its run_id. The driver/manager emit flat
        dicts with no run_id, so when several runs share one socket the client can attribute each
        frame to its run (and single-run clients simply ignore it)."""
        async def _e(payload: dict) -> None:
            await emit({**payload, "run_id": run_id})
        return _e

    async def _spawn(run_id: str, coro) -> None:
        existing = drive_tasks.get(run_id)
        if existing and not existing.done():
            coro.close()  # already driving this run — ignore the duplicate
            # Acknowledge the ignored request rather than dropping it silently: a double-click, or an
            # approval issued while the prior stage is still running, should get feedback, not nothing.
            await emit({"type": "recon_busy", "run_id": run_id,
                        "content": "a stage is already running for this run; duplicate request ignored"})
            return
        task = asyncio.create_task(coro)
        drive_tasks[run_id] = task

        def _finished(t: asyncio.Task) -> None:
            if drive_tasks.get(run_id) is t:
                drive_tasks.pop(run_id, None)
            if not t.cancelled() and t.exception() is not None:
                log.error("Recon drive task for %s failed: %s", run_id, t.exception())

        task.add_done_callback(_finished)

    async def _cancel(run_id: str) -> None:
        task = drive_tasks.pop(run_id, None)
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                # Error frames go through the locked emit too, so they can't interleave with a
                # concurrent drive task's send on this socket.
                await emit({"type": "error", "content": "Invalid JSON"})
                continue

            msg_type = data.get("type", "")
            run_id = data.get("run_id", "")
            run = recon_manager.manager.get(run_id)
            # A gone run_id is an error for start/advance (can't drive it) but NOT for halt: the run
            # may have finished + pruned itself just before the halt arrived, so acknowledge rather
            # than error — the operator's intent (stop it) is already satisfied.
            if run is None and msg_type != "halt":
                # Tag the error with the run_id the client sent (one socket can drive several runs),
                # so the client can attribute it — matching the run-scoped _tagged_emit frames.
                await emit({"type": "error", "content": "unknown run_id", "run_id": run_id})
                continue

            if msg_type in ("start", "drive"):
                await _spawn(run_id, recon_manager.drive(run, emit=_tagged_emit(run_id)))
            elif msg_type == "advance":
                # approve-each echoes back the host it approved (the `node` of the probe pause), so
                # the manager probes exactly that host and nothing else.
                node = data.get("node")
                extra = {"node": node} if isinstance(node, str) and node else {}
                await _spawn(run_id, recon_manager.advance(run, emit=_tagged_emit(run_id), **extra))
            elif msg_type == "halt":
                await _cancel(run_id)             # stop the in-flight stage (progress persisted per stage)
                if run is not None:
                    await recon_manager.halt(run, emit=_tagged_emit(run_id))  # finalize: mark halted, finish, prune
                else:
                    # Already finished + pruned before the halt arrived. The drive/advance task that
                    # pruned it ALREADY emitted the run's real terminal event (recon_done{done|failed},
                    # or halted if a prior halt finalized it) over this same locked socket, so the
                    # client's state is already cleared. We cannot know that status here (the run is
                    # gone), so acknowledge the halt WITHOUT a second, possibly-contradictory terminal
                    # frame — fabricating 'halted' would misreport a run that actually finished 'done'.
                    await emit({"type": "recon_halt_ack", "run_id": run_id})
            else:
                await emit({"type": "error", "content": f"unknown message type: {msg_type}",
                            "run_id": run_id})
    except WebSocketDisconnect:
        log.info("Recon WebSocket disconnected: %s", websocket.client)
    finally:
        # Cancel in-flight stages but DON'T finalize the run: a disconnect is transient, and a recon
        # run outlives one socket — the funnel is persisted per stage, so the operator reconnects and
        # resumes from the reached stage (or, to start a different run, recovers via the run_id named
        # in the start route's 409). Only an explicit "halt" finalizes. (A TTL reaper for a run that
        # is never reconnected is a follow-up; for now the 409 gives the recovery handle.)
        for task in list(drive_tasks.values()):
            task.cancel()


async def chat_websocket(websocket: WebSocket) -> None:
    await websocket.accept()
    log.info("WebSocket connected: %s", websocket.client)

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "content": "Invalid JSON"})
                continue

            msg_type = data.get("type", "chat")

            if msg_type == "chat":
                engagement_id = data.get("engagement_id", "")
                user_message = data.get("message", "")

                if not engagement_id or not user_message:
                    await websocket.send_json({"type": "error", "content": "Missing engagement_id or message"})
                    continue

                # Load engagement scope from DB
                with get_conn() as conn:
                    row = conn.execute(
                        "SELECT * FROM engagements WHERE id=?", (engagement_id,)
                    ).fetchone()

                if not row:
                    await websocket.send_json({"type": "error", "content": "Engagement not found"})
                    continue

                row_dict = dict(row)
                scope = json.loads(row_dict["scope_json"])
                targets = scope.get("ips", []) + scope.get("domains", [])
                for cidr in scope.get("cidrs", []):
                    targets.append(cidr)
                phase = scope.get("current_phase", "osint")

                # Operator's per-turn target selection from the chat picker. Keep only
                # values that are actually in scope (preserving scope order); when the
                # operator has narrowed the set, the agent acts on ONLY those targets.
                # Empty/missing selection = no restriction (use the full scope).
                requested = data.get("targets") or []
                if isinstance(requested, list) and requested:
                    req_set = {str(t) for t in requested}
                    selected = [t for t in targets if t in req_set]
                    if selected:
                        targets = selected

                # Per-thread grounding: the client sends the ACTIVE thread's recent turns so
                # separate named threads on one engagement don't interleave into a single
                # shared history. Fall back to the server-side per-engagement buffer only when
                # the client sends nothing (older clients).
                from langchain_core.messages import HumanMessage, AIMessage
                client_history = data.get("history")
                use_client_history = isinstance(client_history, list) and bool(client_history)
                if use_client_history:
                    history = []
                    for m in client_history[-20:]:
                        if not isinstance(m, dict):
                            continue
                        content = str(m.get("content") or "").strip()
                        if not content:
                            continue
                        history.append(AIMessage(content=content) if m.get("role") == "assistant"
                                       else HumanMessage(content=content))
                else:
                    history = _conversations.get(engagement_id, [])

                # Chat interaction mode: "command" (default) or "advise" (Operator Advisor).
                mode = data.get("mode", "command")

                await websocket.send_json({"type": "start", "engagement_id": engagement_id})

                try:
                    response = await run_graph(
                        user_message=user_message,
                        engagement_id=engagement_id,
                        scope=scope,
                        target_list=targets,
                        current_phase=phase,
                        conversation_history=history,
                        mode=mode,
                    )
                except Exception as exc:
                    log.exception("Agent graph error: %s", exc)
                    await websocket.send_json({
                        "type": "error",
                        "content": f"Agent error: {str(exc)[:200]}",
                    })
                    continue

                # Ground any CVE IDs the agent cited with real NVD data (offline mirror +
                # lazy GitHub fetch). Additive and fail-open — never blocks the reply.
                from src.osint import cve_grounding
                response = await cve_grounding.ground(response)

                # Post-generation command corrections: rewrite known-wrong flags inside
                # :::cmd blocks so the operator's run-button gets the right invocation.
                # Fail-open — the module returns text unchanged on any internal error.
                from src.safeguards import command_corrections
                response, corrections_applied = command_corrections.apply_with_log(response)
                for note in corrections_applied:
                    log.info("[cmd-correction] %s", note)

                # Keep the monochrome house style: strip color/pictographic emoji the model
                # (especially a small local one) sprinkled in. Monochrome symbols are kept.
                from src.safeguards.emoji_filter import strip_emoji
                response = strip_emoji(response)

                # Stream response word by word for live feel
                words = response.split(" ")
                for i, word in enumerate(words):
                    chunk = word + (" " if i < len(words) - 1 else "")
                    await websocket.send_json({"type": "chunk", "content": chunk})

                await websocket.send_json({"type": "done", "content": response})

                # Update conversation history
                from langchain_core.messages import HumanMessage, AIMessage
                history.append(HumanMessage(content=user_message))
                history.append(AIMessage(content=response))
                # Keep last 20 message pairs to bound memory
                _conversations[engagement_id] = history[-40:]

            elif msg_type == "clear_history":
                engagement_id = data.get("engagement_id", "")
                _conversations.pop(engagement_id, None)
                await websocket.send_json({"type": "history_cleared"})

            else:
                await websocket.send_json({"type": "error", "content": f"Unknown message type: {msg_type}"})

    except WebSocketDisconnect:
        log.info("WebSocket disconnected: %s", websocket.client)
    except Exception as exc:
        log.exception("WebSocket error: %s", exc)
        try:
            await websocket.send_json({"type": "error", "content": str(exc)[:200]})
        except Exception:
            pass

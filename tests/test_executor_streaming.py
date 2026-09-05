"""Executor streaming robustness — carriage-return progress output must not sink a run.

ffuf/gobuster/wget redraw progress in place with carriage returns and no newline. The
old reader used StreamReader.readline(), which grows asyncio's 64 KB line buffer until
it raises "Separator is not found, and chunk exceed the limit" — surfaced as an [ERROR]
and a failed (exit -1) run. These tests lock in the chunk-read + CR/LF-split behavior.
"""
import asyncio

import src.database as db
from src.safeguards import executor


# ── _drain_lines (pure) ───────────────────────────────────────────────────────
def test_drain_lines_splits_on_cr_and_lf():
    buf = bytearray(b"a\nb\rc\r\nd")
    lines = executor._drain_lines(buf)
    assert lines == [b"a\n", b"b\r", b"c\r\n"]
    assert bytes(buf) == b"d"                     # unterminated remainder kept


def test_drain_lines_holds_lone_trailing_cr():
    # A trailing CR may be the first half of a CRLF split across two reads — hold it.
    buf = bytearray(b"x\r")
    assert executor._drain_lines(buf) == []
    assert bytes(buf) == b"x\r"


def test_drain_lines_keeps_partial_line():
    buf = bytearray(b"done\npartial-no-terminator")
    assert executor._drain_lines(buf) == [b"done\n"]
    assert bytes(buf) == b"partial-no-terminator"


# ── _exec_stream integration: real subprocess, CR progress > 64 KB ────────────
def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")


async def _collect(command, timeout=30):
    out = []
    async for chunk in executor._exec_stream(command, "e1", "tester", {}, timeout):
        out.append(chunk)
    return "".join(out)


def test_positive_timeout_still_kills_a_slow_command(tmp_path):
    _seed(tmp_path)
    out = asyncio.run(_collect("sh -c 'sleep 3; echo LATE'", timeout=1))
    assert "[TIMEOUT]" in out and "LATE" not in out          # capped runs are still killed


def test_zero_timeout_runs_to_completion_without_auto_kill(tmp_path):
    _seed(tmp_path)
    # timeout=0 = NO limit: a command that would outlive a cap finishes uninterrupted. This is
    # what the chat / Commands / Active-scan routes pass so operator scans (nuclei, etc.) can't
    # be auto-killed mid-run.
    out = asyncio.run(_collect("sh -c 'sleep 1.5; echo DONE_NOLIMIT'", timeout=0))
    assert "[TIMEOUT]" not in out
    assert "DONE_NOLIMIT" in out and "[exit code: 0]" in out


def test_halted_command_still_records_audit(tmp_path):
    # A command the operator HALTS mid-run (or a dropped client connection) tears the streaming
    # generator down with GeneratorExit / CancelledError. It still touched the target, so it MUST
    # land in the audit trail — the trail is the operator's record and cannot miss a command that
    # actually ran. Regression for record_executed having sat AFTER the try/finally (teardown
    # skipped it); it now fires from within the finally.
    _seed(tmp_path)

    async def run_and_halt():
        agen = executor._exec_stream(
            "sh -c 'echo STARTED; sleep 5; echo NEVER'", "e1", "tester", {}, 30)
        async for chunk in agen:
            if "STARTED" in chunk:
                break                       # stop consuming while the child is still sleeping
        await agen.aclose()                 # simulate the Halt/disconnect teardown

    asyncio.run(run_and_halt())

    with db.get_conn() as c:
        rows = c.execute(
            "SELECT command, exit_code FROM audit_log "
            "WHERE engagement_id='e1' AND event_type='executed'").fetchall()
    assert len(rows) == 1                                   # recorded exactly once
    assert "sleep 5" in rows[0]["command"]                  # the real command, verbatim
    assert rows[0]["exit_code"] == -1                       # marked not-completed-normally


# ── run_command (non-streaming) returns the REAL exit code, not a hardcoded 0 (L4) ──
def test_run_command_returns_real_exit_code(tmp_path):
    _seed(tmp_path)
    # exit 3 → run_command must report 3, not the old hardcoded 0.
    res = asyncio.run(executor.run_command("sh -c 'echo hi; exit 3'", "e1", "tester", {}))
    assert res.exit_code == 3
    assert "hi" in res.stdout
    assert res.blocked is False
    assert res.stderr == ""                      # no executor diagnostic on a clean-but-nonzero run


def test_run_command_success_reports_zero(tmp_path):
    _seed(tmp_path)
    res = asyncio.run(executor.run_command("sh -c 'echo ok'", "e1", "tester", {}))
    assert res.exit_code == 0
    assert "ok" in res.stdout


def test_run_command_missing_binary_reports_127(tmp_path):
    _seed(tmp_path)
    res = asyncio.run(executor.run_command("sh -c 'this_binary_does_not_exist_xyz'", "e1", "tester", {}))
    assert res.exit_code == 127                   # real shell exit code surfaced, not 0


def test_exec_stream_survives_carriage_return_progress_over_64k(tmp_path):
    _seed(tmp_path)
    # ~150 KB of CR-redrawn frames (no newline) then a final newline + DONE — this is the
    # exact shape (ffuf progress) that raised LimitOverrunError under the old readline().
    cmd = ("python3 -c \"import sys; "
           "[sys.stdout.write(chr(13)+'x'*500) for _ in range(300)]; "
           "sys.stdout.write(chr(10)+'DONE'+chr(10))\"")
    out = asyncio.run(_collect(cmd))
    assert "Separator is not found" not in out    # the old failure mode
    assert "DONE" in out                          # streamed past the progress churn
    assert "[exit code: 0]" in out                # clean exit, not exit -1

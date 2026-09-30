"""Unit tests for the cooked command console's marker framing (src/api/routes/commands.py).

These cover the pure translation layer that reframes the executor's plain-text terminal
sentinels into the U+001E-framed control markers the console frontend parses. No process
is spawned; the executor generator itself is exercised by the integration suite.
"""
import json

from src.api.routes.commands import (
    _RS,
    _frame_blocked,
    _frame_elevation,
    _frame_exit,
    _sanitize_output,
    _translate_chunk,
)
from src.safeguards.executor import SUDO_REQUIRED_MARKER


def test_sanitize_strips_frame_char():
    assert _sanitize_output(f"ab{_RS}cd") == "abcd"
    assert _sanitize_output("plain") == "plain"


def test_frame_exit_encodes_code_and_signal():
    out = _frame_exit(0)
    assert out.startswith(f"{_RS}[EXIT] ") and out.endswith("\n")
    assert json.loads(out[len(f"{_RS}[EXIT] "):]) == {"code": 0, "signal": None}
    assert json.loads(_frame_exit(None)[len(f"{_RS}[EXIT] "):]) == {"code": None, "signal": None}


def test_frame_blocked_flattens_newlines():
    assert _frame_blocked("bad\ntarget") == f"{_RS}[BLOCKED_BY_POLICY] bad target\n"


def test_translate_sudo_sentinel_to_elevation():
    text, code = _translate_chunk(f"{SUDO_REQUIRED_MARKER} needs your password\n", allow_control=True)
    assert text == _frame_elevation()
    assert code is None


def test_translate_blocked_sentinel_keeps_reason():
    text, code = _translate_chunk("[BLOCKED] target 9.9.9.9 out of scope\n", allow_control=True)
    assert text == f"{_RS}[BLOCKED_BY_POLICY] target 9.9.9.9 out of scope\n"
    assert code is None


def test_translate_sentinel_after_output_is_not_control():
    # Once real output has begun (allow_control=False), a tool that prints a line starting with a
    # sentinel is treated as ordinary output — it cannot spoof an interruption or a sudo prompt.
    text, code = _translate_chunk("[BLOCKED] i am just tool output\n", allow_control=False)
    assert text == "[BLOCKED] i am just tool output\n"
    assert not text.startswith(f"{_RS}[BLOCKED_BY_POLICY]")
    assert code is None
    text2, _ = _translate_chunk(f"{SUDO_REQUIRED_MARKER} not really\n", allow_control=False)
    assert text2 == f"{SUDO_REQUIRED_MARKER} not really\n"


def test_translate_normal_chunk_captures_exit_code():
    # allow_control=False (mid-stream): exit-code capture still works.
    text, code = _translate_chunk("done\n[exit code: 3]\n", allow_control=False)
    assert code == 3
    assert "[exit code: 3]" in text  # human-visible text preserved


def test_translate_normal_chunk_sanitizes_spoofed_frame():
    # A program printing the frame char cannot forge a marker: it is stripped from output.
    text, code = _translate_chunk(f"{_RS}[EXIT] hi\n", allow_control=True)
    assert _RS not in text
    assert code is None

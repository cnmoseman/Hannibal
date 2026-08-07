"""ChatClaudeCode provider — the user prompt is sent via stdin, not as an argv
element, so a large prompt can't overflow the OS command-line limit (the cause of
the Windows `claude.exe: Invalid argument` failures when the WSL backend shells out
to the Windows Claude binary)."""
import json
import types

import pytest

from src.llm.claude_code import ChatClaudeCode, ClaudeCodeError


def _fake_run_capture(captured):
    def _run(cmd, *args, **kwargs):
        captured["cmd"] = cmd
        captured["input"] = kwargs.get("input")
        return types.SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"result": "ok", "is_error": False}),
            stderr="",
        )
    return _run


def test_prompt_is_passed_via_stdin_not_argv(monkeypatch):
    captured: dict = {}
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _fake_run_capture(captured))

    llm = ChatClaudeCode()
    huge = "A" * 60000
    result = llm._run("system text", huge)

    assert result == "ok"
    # The prompt travels on stdin …
    assert captured["input"] == huge
    # … and never appears as a command-line argument.
    assert huge not in captured["cmd"]
    # `-p` is present (print mode), but with no large positional prompt.
    assert "-p" in captured["cmd"]


def test_system_prompt_still_appended(monkeypatch):
    captured: dict = {}
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _fake_run_capture(captured))

    ChatClaudeCode()._run("my system", "hi")
    assert "--append-system-prompt" in captured["cmd"]
    assert "my system" in captured["cmd"]


def test_large_system_prompt_folded_into_stdin(monkeypatch):
    # Audit M3: a system prompt too large for a CLI arg (big parser-context import)
    # must NOT be passed via --append-system-prompt (would overflow the OS arg cap) —
    # it folds into the stdin prompt instead so the turn doesn't crash.
    captured: dict = {}
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _fake_run_capture(captured))

    big_system = "S" * 20000        # over the 16000-char arg cap
    ChatClaudeCode()._run(big_system, "the question")

    assert "--append-system-prompt" not in captured["cmd"]
    assert big_system not in captured["cmd"]
    assert big_system in captured["input"]      # folded into stdin
    assert "the question" in captured["input"]


def test_nonzero_exit_surfaces_the_stdout_reason(monkeypatch):
    # The CLI reports the real failure (usage limit, expired login) as JSON on stdout with a
    # non-zero exit; the error must carry that reason, not just "exited 1".
    def _run(cmd, *a, **k):
        return types.SimpleNamespace(
            returncode=1,
            stdout=json.dumps({"is_error": True, "result": "Usage limit reached — resets 5pm"}),
            stderr="",
        )
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _run)
    with pytest.raises(ClaudeCodeError) as exc:
        ChatClaudeCode(retries=0)._run("", "hi")       # retries=0 → fail fast, no sleep
    assert "Usage limit reached" in str(exc.value)


def test_transient_failure_is_retried_then_succeeds(monkeypatch):
    # A "worked, then randomly stopped" blip (one exit-1) auto-recovers on retry.
    calls = {"n": 0}

    def _run(cmd, *a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="overloaded")
        return types.SimpleNamespace(
            returncode=0, stdout=json.dumps({"result": "recovered", "is_error": False}), stderr="")
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _run)

    llm = ChatClaudeCode(retries=2, retry_backoff=0)   # no real sleep in the test
    assert llm._run("", "hi") == "recovered"
    assert calls["n"] == 2                              # failed once, retried, succeeded


def test_model_safeguard_error_fails_fast_without_retry(monkeypatch):
    # A content-safeguard flag is deterministic — don't burn retries on it.
    calls = {"n": 0}

    def _run(cmd, *a, **k):
        calls["n"] += 1
        return types.SimpleNamespace(returncode=1, stdout=json.dumps({"is_error": True,
            "result": "API Error: Sonnet 5's safeguards flagged this message for a cybersecurity "
                      "topic. If your work requires this access, you can apply for an exemption."}),
            stderr="")
    monkeypatch.setattr("src.llm.claude_code.subprocess.run", _run)

    with pytest.raises(ClaudeCodeError) as exc:
        ChatClaudeCode(retries=2, retry_backoff=0)._run("", "hi")
    assert "safeguard" in str(exc.value).lower()
    assert calls["n"] == 1                              # deterministic → no retry

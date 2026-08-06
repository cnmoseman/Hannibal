"""Regression tests for the isolated embedder self-test safeguard.

Reproduces the real bug: a native fastembed/onnxruntime crash (SIGILL on a no-AVX VM, or an
OOM-kill) that killed the whole API server mid-chat, because it happens in a native library
and cannot be caught by the try/except around retrieval. The fix proves the embedder in a
child process first; a child killed by signal (negative return code) or a non-zero exit must
disable intel RAG rather than take the server down.
"""
from __future__ import annotations

import subprocess

import pytest

from src.rag import embedder, store


@pytest.fixture(autouse=True)
def _reset_health():
    """Keep the module-level health flag from leaking across tests (and files)."""
    store._embedder_health = None
    yield
    store._embedder_health = None


# ---- the gate ----------------------------------------------------------------

def test_gate_enabled_by_default(monkeypatch):
    monkeypatch.delenv("HANNIBAL_DISABLE_INTEL_RAG", raising=False)
    store._embedder_health = None            # untested → treated as healthy (unit-test path)
    assert store.intel_rag_disabled() is False


def test_gate_env_kill_switch(monkeypatch):
    monkeypatch.setenv("HANNIBAL_DISABLE_INTEL_RAG", "1")
    assert store.intel_rag_disabled() is True


def test_gate_disabled_when_selftest_failed(monkeypatch):
    monkeypatch.delenv("HANNIBAL_DISABLE_INTEL_RAG", raising=False)
    store.set_embedder_health(False)
    assert store.intel_rag_disabled() is True


def test_gate_enabled_when_selftest_passed(monkeypatch):
    monkeypatch.delenv("HANNIBAL_DISABLE_INTEL_RAG", raising=False)
    store.set_embedder_health(True)
    assert store.intel_rag_disabled() is False


# ---- the isolated probe runner -----------------------------------------------

class _Proc:
    def __init__(self, returncode: int, stderr: bytes = b""):
        self.returncode = returncode
        self.stderr = stderr


def test_selftest_passes_on_clean_exit(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc(0, b"OK\n"))
    assert embedder.run_embedder_selftest() is True


def test_selftest_fails_on_sigill(monkeypatch):
    # onnxruntime on a CPU/VM without AVX → child killed by SIGILL(4) → returncode -4
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc(-4, b"Illegal instruction"))
    assert embedder.run_embedder_selftest() is False


def test_selftest_fails_on_oom_kill(monkeypatch):
    # OOM-killer sends SIGKILL(9) → returncode -9
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc(-9))
    assert embedder.run_embedder_selftest() is False


def test_selftest_fails_on_nonzero_exit(monkeypatch):
    # e.g. fastembed not installed / import error in the probe → exit 2
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Proc(2, b"selftest import error"))
    assert embedder.run_embedder_selftest() is False


def test_selftest_fails_on_timeout(monkeypatch):
    def _timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="probe", timeout=1)
    monkeypatch.setattr(subprocess, "run", _timeout)
    assert embedder.run_embedder_selftest() is False


def test_selftest_fails_when_launch_errors(monkeypatch):
    def _boom(*a, **k):
        raise OSError("cannot spawn")
    monkeypatch.setattr(subprocess, "run", _boom)
    assert embedder.run_embedder_selftest() is False

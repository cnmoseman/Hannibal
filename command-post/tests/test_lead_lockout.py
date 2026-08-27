"""Lead-auth failed-attempt lockout (CP S3).

An unauthenticated attacker must NOT be able to brute-force the named-lead
credential freely, nor exhaust CPU by forcing a full PBKDF2 verify on every wrong
guess. The app keys a small in-process limiter on (username, client-IP): after a
threshold of failures inside the window it short-circuits BEFORE the expensive
PBKDF2 verify and returns the same generic 401. A correct login resets it.

verify_password here is replaced with a cheap counting fake so the test can assert
exactly when the (real, 600k-iteration) hash path would have run.
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_GOOD = ("alice-lead", "lead-pw")
_BAD = ("alice-lead", "wrong")


def _client(monkeypatch, verify_calls: dict) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "alice-lead")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")

    # Count every PBKDF2 verify the app performs; return True only for the real pw.
    def _counting_verify(password: str, stored: str) -> bool:
        verify_calls["n"] += 1
        return password == "lead-pw"

    monkeypatch.setattr("core.leads.verify_password", _counting_verify)
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_bad_logins_trigger_lockout_that_skips_pbkdf2(monkeypatch):
    calls = {"n": 0}
    c = _client(monkeypatch, calls)

    # Threshold is 5. Five wrong guesses each run one verify and each 401.
    for _ in range(5):
        assert c.get("/admin/operators", auth=_BAD).status_code == 401
    assert calls["n"] == 5

    # Now LOCKED: further wrong guesses are rejected WITHOUT running PBKDF2.
    assert c.get("/admin/operators", auth=_BAD).status_code == 401
    assert calls["n"] == 5, "verify must NOT be called while locked out"

    # Even the CORRECT password is short-circuited while locked (same generic 401,
    # still no PBKDF2) — the limiter gates the whole verify path.
    assert c.get("/admin/operators", auth=_GOOD).status_code == 401
    assert calls["n"] == 5, "verify must NOT be called while locked out"


def test_rotating_leftmost_xff_does_not_bypass_lockout(monkeypatch):
    # Review finding #2: keying the limiter on the client-controlled LEFTMOST X-Forwarded-For
    # let an attacker mint a fresh key per guess and defeat both brakes. nginx appends the real
    # peer as the RIGHTMOST hop, so the app must key on that — a rotating leftmost must NOT
    # change the lockout key.
    calls = {"n": 0}
    c = _client(monkeypatch, calls)
    real = "203.0.113.7"  # the hop nginx appends; constant for one attacker
    for i in range(5):
        spoof = f"9.9.9.{i}, {real}"  # attacker rotates the leftmost each guess
        assert c.get("/admin/operators", auth=_BAD,
                     headers={"X-Forwarded-For": spoof}).status_code == 401
    assert calls["n"] == 5
    # A 6th guess with yet another spoofed leftmost is still LOCKED (same rightmost key) and
    # PBKDF2 is NOT run — the rotation did not defeat the brake.
    assert c.get("/admin/operators", auth=_BAD,
                 headers={"X-Forwarded-For": f"1.2.3.4, {real}"}).status_code == 401
    assert calls["n"] == 5, "rotating the leftmost XFF must not bypass the lockout"


def test_correct_login_before_threshold_resets_counter(monkeypatch):
    calls = {"n": 0}
    c = _client(monkeypatch, calls)

    # Four failures — one below the threshold, so NOT locked yet.
    for _ in range(4):
        assert c.get("/admin/operators", auth=_BAD).status_code == 401
    # A correct login succeeds and clears the failure counter.
    assert c.get("/admin/operators", auth=_GOOD).status_code == 200
    # Four more failures do NOT lock, proving the counter was reset (not 4+4>=5).
    for _ in range(4):
        assert c.get("/admin/operators", auth=_BAD).status_code == 401
    assert c.get("/admin/operators", auth=_GOOD).status_code == 200


def test_lockout_clears_after_window(monkeypatch):
    calls = {"n": 0}
    clock = {"t": 1_000.0}
    # Controllable monotonic clock so we can fast-forward past the window. Patch the
    # time module object the app closure reads (`time.monotonic`).
    appmod = importlib.import_module("command_post.app")
    monkeypatch.setattr(appmod.time, "monotonic", lambda: clock["t"])
    c = _client(monkeypatch, calls)

    for _ in range(5):
        assert c.get("/admin/operators", auth=_BAD).status_code == 401
    # Locked: correct creds still rejected, no verify.
    assert c.get("/admin/operators", auth=_GOOD).status_code == 401
    assert calls["n"] == 5

    # Advance past the 300s window: the aged-out failures prune, lock clears.
    clock["t"] += 301.0
    assert c.get("/admin/operators", auth=_GOOD).status_code == 200
    assert calls["n"] == 6, "verify runs again once the window has elapsed"

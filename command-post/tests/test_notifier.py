"""GAP2 — Notifier SSRF + never-raises contract (ITEM 9c).

The notifier is a best-effort fan-out that must NEVER raise into the request path or wedge the
drain loop, and must not let a compromised collector bounce it onto an internal/metadata target.
These tests pin that layered contract with no network and no Postgres:

  * `_NoRedirect` refuses every 3xx (redirect_request -> None).
  * `_post_json` rejects non-http(s) schemes (file://, ftp://) before opening a connection, and
    swallows a redirect surfaced as an HTTPError.
  * `emit` no-ops when disabled/event-not-configured/pre-startup and never raises.
  * `run` drains past a delivery that raises.
  * `_send_email` drives starttls/login/send_message and swallows SMTP failures.
"""
from __future__ import annotations

import asyncio
import urllib.error

import pytest

from command_post import notifier as notifier_mod
from command_post.notifier import Notifier, _NoRedirect
from command_post.config import NotifierConfig


def _cfg(**over) -> NotifierConfig:
    base = dict(
        webhook_url="http://collector.local/hook",
        slack_url="",
        smtp_host="",
        smtp_port=587,
        smtp_user="",
        smtp_password="",
        smtp_from="",
        smtp_to="",
        events=frozenset({"finding.created"}),
    )
    base.update(over)
    return NotifierConfig(**base)


# -- stubs -------------------------------------------------------------------
class _Resp:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b"ok"


class StubOpener:
    """Records open() calls; optionally raises to simulate a redirect/HTTPError."""

    def __init__(self, exc=None):
        self.opened: list = []
        self.exc = exc

    def open(self, req, timeout=None):
        self.opened.append((req.full_url, timeout))
        if self.exc is not None:
            raise self.exc
        return _Resp()


# -- (1) _NoRedirect refuses redirects ---------------------------------------
def test_noredirect_returns_none():
    h = _NoRedirect()
    out = h.redirect_request(
        req=None, fp=None, code=302, msg="Found",
        headers={}, newurl="http://169.254.169.254/latest/meta-data/",
    )
    assert out is None


# -- (2) scheme allowlist ----------------------------------------------------
def test_post_json_rejects_non_http_schemes(monkeypatch):
    opener = StubOpener()
    monkeypatch.setattr(notifier_mod.urllib.request, "build_opener", lambda *a: opener)

    Notifier._post_json("file:///etc/passwd", {"x": 1})
    Notifier._post_json("ftp://internal/host", {"x": 1})
    Notifier._post_json("gopher://x/", {"x": 1})
    assert opener.opened == [], "no connection may be opened for a rejected scheme"

    Notifier._post_json("http://collector.local/hook", {"x": 1})
    assert len(opener.opened) == 1

    Notifier._post_json("https://collector.local/hook", {"x": 1})
    assert len(opener.opened) == 2


# -- (3) a redirect surfaced as HTTPError is swallowed -----------------------
def test_post_json_swallows_redirect_httperror(monkeypatch):
    err = urllib.error.HTTPError(
        "http://collector.local/hook", 302, "Found", {}, None)
    opener = StubOpener(exc=err)
    monkeypatch.setattr(notifier_mod.urllib.request, "build_opener", lambda *a: opener)
    # must not propagate the 302
    Notifier._post_json("http://collector.local/hook", {"x": 1})
    assert len(opener.opened) == 1


def test_run_survives_redirect_httperror(monkeypatch):
    err = urllib.error.HTTPError(
        "http://collector.local/hook", 302, "Found", {}, None)
    opener = StubOpener(exc=err)
    monkeypatch.setattr(notifier_mod.urllib.request, "build_opener", lambda *a: opener)

    async def go():
        n = Notifier(_cfg())
        task = asyncio.create_task(n.run())
        while n._q is None:            # wait for the drain loop to arm the queue
            await asyncio.sleep(0)
        n.emit("finding.created", {"host": "x"})
        for _ in range(50):
            if opener.opened:
                break
            await asyncio.sleep(0.005)
        task.cancel()
        await task
        assert opener.opened, "delivery ran despite the redirect"

    asyncio.run(go())


# -- (4) emit no-ops ---------------------------------------------------------
def test_emit_noop_event_not_configured():
    n = Notifier(_cfg(events=frozenset({"finding.created"})))
    n._q = asyncio.Queue()             # drain loop "started"
    n.emit("engagement.archived", {})  # not in the configured set
    assert n._q.empty()


def test_emit_noop_before_startup():
    n = Notifier(_cfg())
    assert n._q is None                # drain task not started yet
    n.emit("finding.created", {"a": 1})  # must not raise, must not create a queue
    assert n._q is None


def test_emit_noop_when_disabled():
    # no webhook/slack/smtp -> NotifierConfig.enabled is False
    n = Notifier(_cfg(webhook_url="", slack_url="", smtp_host="", smtp_to=""))
    assert n.enabled is False
    n._q = asyncio.Queue()
    n.emit("finding.created", {})
    assert n._q.empty()


def test_emit_enqueues_configured_event():
    n = Notifier(_cfg())
    n._q = asyncio.Queue()
    n.emit("finding.created", {"host": "x"})
    assert n._q.qsize() == 1
    item = n._q.get_nowait()
    assert item == {"event": "finding.created", "payload": {"host": "x"}}


# -- (5) run() drains past a delivery that raises ----------------------------
def test_run_never_propagates_delivery_error():
    calls = {"n": 0}

    def boom(event, payload):
        calls["n"] += 1
        raise RuntimeError("backend on fire")

    async def go():
        n = Notifier(_cfg())
        n._deliver = boom             # every delivery raises
        task = asyncio.create_task(n.run())
        while n._q is None:
            await asyncio.sleep(0)
        n.emit("finding.created", {"i": 1})
        n.emit("finding.created", {"i": 2})
        for _ in range(50):
            if calls["n"] >= 2:
                break
            await asyncio.sleep(0.005)
        # loop is still alive and consuming after the failures
        assert not task.done()
        task.cancel()
        await task                    # CancelledError swallowed inside run()

    asyncio.run(go())
    assert calls["n"] >= 2, "run() kept draining after the first failure"


# -- (6) _send_email drives SMTP and swallows failures -----------------------
class FakeSMTP:
    last = None

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.calls: list = []
        self.fail_send = False
        FakeSMTP.last = self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.calls.append("starttls")

    def login(self, user, pw):
        self.calls.append(("login", user, pw))

    def send_message(self, msg):
        self.calls.append(("send", msg["Subject"], msg["To"]))
        if self.fail_send:
            raise RuntimeError("relay refused")


def test_send_email_drives_smtp(monkeypatch):
    monkeypatch.setattr(notifier_mod.smtplib, "SMTP", FakeSMTP)
    n = Notifier(_cfg(
        webhook_url="", smtp_host="smtp.local", smtp_port=587,
        smtp_user="cp", smtp_password="pw", smtp_to="ops@local"))
    n._send_email("[Command Post] finding.created", "body text")
    s = FakeSMTP.last
    assert s.host == "smtp.local" and s.port == 587
    assert "starttls" in s.calls
    assert ("login", "cp", "pw") in s.calls
    assert any(c[0] == "send" and c[2] == "ops@local" for c in s.calls)


def test_send_email_skips_login_without_user(monkeypatch):
    monkeypatch.setattr(notifier_mod.smtplib, "SMTP", FakeSMTP)
    n = Notifier(_cfg(
        webhook_url="", smtp_host="smtp.local", smtp_to="ops@local", smtp_user=""))
    n._send_email("s", "b")
    s = FakeSMTP.last
    assert not any(isinstance(c, tuple) and c[0] == "login" for c in s.calls)
    assert any(c[0] == "send" for c in s.calls)


def test_send_email_swallows_failure(monkeypatch):
    class FailingSMTP(FakeSMTP):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.fail_send = True

    monkeypatch.setattr(notifier_mod.smtplib, "SMTP", FailingSMTP)
    n = Notifier(_cfg(
        webhook_url="", smtp_host="smtp.local", smtp_to="ops@local", smtp_user="cp",
        smtp_password="pw"))
    # send_message raises inside -> _send_email must swallow
    n._send_email("s", "b")


def test_send_email_swallows_connect_failure(monkeypatch):
    def explode(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr(notifier_mod.smtplib, "SMTP", explode)
    n = Notifier(_cfg(
        webhook_url="", smtp_host="smtp.local", smtp_to="ops@local"))
    n._send_email("s", "b")  # must not raise

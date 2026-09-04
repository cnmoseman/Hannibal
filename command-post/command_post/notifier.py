"""OPTIONAL, GATED server-push notifications (ITEM 9c). Default OFF.

A best-effort `Notifier` (never raises, like the audit mirror) with three backends — a generic
webhook (POST JSON), Slack (incoming-webhook payload), and email (SMTP). Request handlers call
`emit(event, payload)`, which enqueues onto an asyncio.Queue drained by a lifespan background
task; the request path never blocks and a delivery failure never 500s a push.

Unless a COMMAND_POST_NOTIFY_* URL/SMTP is configured (config.NotifierConfig.enabled), `emit`
is a cheap no-op and no drain task runs — so an unconfigured deploy and the whole test suite are
unaffected. Only events in the configured `events` set are delivered.
"""

from __future__ import annotations

import asyncio
import json
import logging
import smtplib
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any

from .config import NotifierConfig

_log = logging.getLogger(__name__)

_HTTP_TIMEOUT = 5  # seconds; a slow endpoint must never wedge the drain


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: an operator-configured collector that is later compromised must not
    be able to 3xx the notifier onto an internal/metadata target. Returning None makes urllib
    raise the 3xx as an HTTPError, which _post_json catches."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Notifier:
    """Best-effort event fan-out. Construct with a NotifierConfig; call `emit` from any (async)
    handler and `run` once from the app lifespan. Everything is guarded so a backend problem is
    logged, never propagated."""

    def __init__(self, cfg: NotifierConfig) -> None:
        self._cfg = cfg
        self._q: asyncio.Queue | None = None

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    def emit(self, event: str, payload: dict) -> None:
        """Enqueue one event for delivery. No-op when the notifier is disabled, the event is not
        in the configured set, or the drain task has not started yet (startup window). Never
        raises."""
        if not self._cfg.enabled or event not in self._cfg.events:
            return
        q = self._q
        if q is None:
            return
        try:
            q.put_nowait({"event": event, "payload": payload})
        except Exception:  # pragma: no cover - unbounded queue, put_nowait effectively never fails
            _log.debug("notifier enqueue dropped an event", exc_info=True)

    async def run(self) -> None:
        """Drain the queue until cancelled, delivering each event off the event loop so a slow
        webhook/SMTP never parks the loop. Started (and cancelled) by the app lifespan."""
        self._q = asyncio.Queue()
        try:
            while True:
                item = await self._q.get()
                try:
                    await asyncio.to_thread(self._deliver, item["event"], item["payload"])
                except Exception:
                    _log.exception("notifier delivery failed (continuing)")
        except asyncio.CancelledError:
            pass

    # -- delivery (runs in a worker thread; each backend best-effort) ----------
    def _deliver(self, event: str, payload: dict) -> None:
        text = self._format(event, payload)
        if self._cfg.webhook_url:
            self._post_json(self._cfg.webhook_url,
                            {"event": event, "text": text, "payload": payload})
        if self._cfg.slack_url:
            self._post_json(self._cfg.slack_url, {"text": text})
        if self._cfg.smtp_host and self._cfg.smtp_to:
            self._send_email(f"[Command Post] {event}", text)

    @staticmethod
    def _format(event: str, payload: dict) -> str:
        try:
            detail = ", ".join(f"{k}={v}" for k, v in (payload or {}).items())
        except Exception:
            detail = ""
        return f"Command Post: {event}" + (f" ({detail})" if detail else "")

    @staticmethod
    def _post_json(url: str, body: dict) -> None:
        # http/https only, and never follow a redirect (see _NoRedirect) so a compromised
        # collector can't bounce us onto an internal/metadata endpoint.
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            _log.warning("notifier webhook URL rejected (scheme %r not http/https)", scheme)
            return
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=_HTTP_TIMEOUT) as resp:  # nosec B310 - scheme-checked, no-redirect
                resp.read()
        except Exception:
            _log.warning("notifier webhook POST failed", exc_info=True)

    def _send_email(self, subject: str, body: str) -> None:
        cfg = self._cfg
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.smtp_from or (cfg.smtp_user or "command-post@localhost")
        msg["To"] = cfg.smtp_to
        msg.set_content(body)
        try:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=_HTTP_TIMEOUT) as s:
                try:
                    s.starttls()
                except Exception:
                    pass  # plain server (dev relay); best-effort
                if cfg.smtp_user:
                    s.login(cfg.smtp_user, cfg.smtp_password)
                s.send_message(msg)
        except Exception:
            _log.warning("notifier SMTP send failed", exc_info=True)


def build_notifier(cfg: NotifierConfig | None = None) -> Notifier:
    """Factory used by create_app: a Notifier over the resolved config (disabled by default)."""
    from . import config as _config
    return Notifier(cfg if cfg is not None else _config.notifier_config())

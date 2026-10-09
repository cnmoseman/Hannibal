"""Redact inline secrets from a command string before it is written to the audit trail.

Mirrors frontend/src/console/shared/redact.ts: a secret a user (or the console) types inline —
URL credentials, --password=/--token/--api-key, curl -u user:pass, Authorization/cookie headers,
query-string tokens — is masked in the audit_log rows and the append-only log file. Only what is
RECORDED is redacted; the command the executor actually runs is never touched. Elevation secrets
never appear in the command string at all (they travel in request meta)."""
from __future__ import annotations

import re

_MASK = "***"


def _auth_repl(m: "re.Match[str]") -> str:
    scheme = m.group(2)
    return m.group(1) + (scheme + " " if scheme else "") + _MASK


# (pattern, replacement) — replacement is a str template or a callable, mirroring redact.ts rule
# for rule. Flags match the JS side: rules 1/2/4/5 are case-insensitive; the -u/--user rule is not.
_RULES = [
    # scheme://user:pass@host  → keep scheme+user, mask pass
    (re.compile(r"([a-z][a-z0-9+.-]*://)([^\s/:@]+):([^\s/@]+)@", re.I), r"\1\2:" + _MASK + "@"),
    # --password=x / --token x / --api-key=x / --secret x
    (re.compile(
        r"(--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|access[-_]?key|client[-_]?secret)(?:=|\s+))"
        r"(\"[^\"]*\"|'[^']*'|\S+)", re.I), r"\1" + _MASK),
    # curl -u user:pass / --user user:pass  (closing quote must match the opening one, via \2).
    # `(?!//)` after the colon so a URL like `-u "http://target"` is NOT read as user:pass
    # (which erased the target from the audit); URL credentials are handled by rule 1.
    (re.compile(r"((?:^|\s)(?:-u|--user)(?:=|\s+))(\"?)([^\s:\"]+):(?!//)([^\s\"]+)\2"),
     r"\1\2\3:" + _MASK + r"\2"),
    # Authorization / x-api-key / x-auth-token: value is a single whitespace-free token
    # (bearer token, base64 basic-auth). Stop at whitespace so a following argument
    # (e.g. the target URL) is not swallowed. Keep the scheme word, mask the credential.
    (re.compile(
        r"((?:authorization|x-api-key|x-auth-token|x-goog-api-key)\s*:\s*)(?:(bearer|basic|token)\s+)?([^\s\"'\n]+)", re.I),
     _auth_repl),
    # Same sensitive headers rendered as a QUOTED dict/JSON key, e.g. a provider error that
    # str()s the request headers: {'x-goog-api-key': 'AIza…'} or "authorization": "Bearer …".
    # The quote between key and colon defeats the raw-header rule above, so handle it too.
    # Group 1 keeps the key + colon + opening value-quote; the value token (stopping at the
    # closing quote) is masked, leaving e.g. 'x-goog-api-key': '***'.
    (re.compile(
        r"(['\"](?:authorization|x-api-key|x-auth-token|x-goog-api-key)['\"]\s*:\s*['\"]?)"
        r"(?:(bearer|basic|token)\s+)?([^\s\"'\n]+)", re.I),
     _auth_repl),
    # Cookie header, QUOTED (`-H "Cookie: a=1; b=2"`): several `name=value; …` pairs share the
    # one arg, so mask the whole value up to the matching closing quote (kept via \1).
    (re.compile(r"([\"'])(cookie\s*:\s*)[^\"'\n]*\1", re.I), r"\1\2" + _MASK + r"\1"),
    # Cookie header, UNQUOTED (`Cookie:sid=1`): a bare cookie is one whitespace-free arg (a space
    # would split it in the shell), so stop at whitespace — otherwise a following arg (the target
    # URL) is swallowed, the same audit-erasure class fixed above for -u / auth headers.
    (re.compile(r"(cookie\s*:\s*)([^\s\"'\n]+)", re.I), r"\1" + _MASK),
    # query-string secrets
    (re.compile(r"([?&](?:token|access_token|api_key|apikey|key|password|secret|sig|signature)=)[^&\s\"']+", re.I),
     r"\1" + _MASK),
]


def redact_command(command: str) -> str:
    """Return `command` with inline secrets masked. Safe on any string; never raises."""
    if not command:
        return command
    out = command
    for pattern, repl in _RULES:
        out = pattern.sub(repl, out)
    return out


def clean_error(exc: Exception | str, limit: int = 300) -> str:
    """A compact, secret-masked one-liner from a provider/transport exception, safe to return
    to a client or UI. Collapses whitespace, then layers two redactors: the structural one
    above (URL creds, auth/cookie headers, query-string keys) AND the curated secret-pattern
    redactor (AIza… Google keys, sk-…/ghp_… tokens, JWTs, …). The structural rules only catch a
    secret in a recognised shape; a provider that drops the key into free-form prose
    (`API key AIza… is invalid`) or a quoted dict value defeats them, so the pattern pass is what
    actually closes that leak. Never raises; the pattern redactor is imported lazily to avoid an
    import cycle (secret_scan pulls in the HTTP client)."""
    msg = " ".join(str(exc).split()).strip() or (
        exc.__class__.__name__ if isinstance(exc, Exception) else "error")
    # Bound the redaction work on a pathological payload (e.g. a provider returning a multi-KB
    # HTML error page as the exception text). The result is truncated to `limit` below, and any
    # secret that overlaps the kept window [0, limit) is far shorter than this cap, so only
    # scanning the head can never let a secret slip into the output unmasked.
    msg = msg[:max(limit * 8, 4096)]
    try:
        from src.webscan.secret_scan import redact_text
        masked = redact_text(redact_command(msg))
    except Exception:
        masked = redact_command(msg)   # structural pass still applies if patterns are unavailable
    return masked[:limit]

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
    # curl -u user:pass / --user user:pass  (closing quote must match the opening one, via \2)
    (re.compile(r"((?:^|\s)(?:-u|--user)(?:=|\s+))(\"?)([^\s:\"]+):([^\s\"]+)\2"),
     r"\1\2\3:" + _MASK + r"\2"),
    # Authorization / x-api-key / x-auth-token / cookie headers (keep the scheme word, mask value)
    (re.compile(
        r"((?:authorization|x-api-key|x-auth-token|cookie)\s*:\s*)(?:(bearer|basic|token)\s+)?([^\"'\n]+)", re.I),
     _auth_repl),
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

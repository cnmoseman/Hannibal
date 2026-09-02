"""Whitelist-validating extractor for typed tool output (autopilot W4).

The deterministic chainer (src/autopilot/chaining.py) fills a next-command's placeholders from
tokens drained here — and every token originates in a TARGET's stdout, i.e. attacker-influenced
data. So extraction is deliberately conservative and DOUBLE-GATED: a permissive FIND regex pulls
candidate substrings out of the blob, then EVERY candidate is re-validated against a strict
whitelist pattern (or a fixed value set) before it is ever returned. The whitelist charsets
exclude shell metacharacters (`; | & $ ( ) \\` < >`), whitespace and quotes, so a validated token
can never smuggle a second command or a substitution into a built command line. An out-of-scope
host CAN still validate as a well-formed token (e.g. `http://evil.test`); catching that is the
job of the unchanged scope gate downstream, not of this module.

Public surface:
- extract(kind, output) -> list[str]        # ordered, de-duplicated, all validated
- extract_all(produces, output) -> dict     # {kind: extract(kind, output)} for a tool's produces
"""
from __future__ import annotations

import re
from typing import Callable, Sequence

# ── open_ports ────────────────────────────────────────────────────────────────
# nmap/masscan line shape: "80/tcp open http". Capture the port number of any tcp/udp port
# reported OPEN. The \d{1,5} bound plus the strict validator below cap it to a real port.
_PORT_FIND = re.compile(r"\b(\d{1,5})/(?:tcp|udp)\s+open\b", re.IGNORECASE)
_PORT_OK = re.compile(r"^\d{1,5}$")


def _valid_port(tok: str) -> bool:
    if not _PORT_OK.match(tok):
        return False
    try:
        n = int(tok)
    except ValueError:
        return False
    return 1 <= n <= 65535


# ── http_urls ─────────────────────────────────────────────────────────────────
# scheme://host[:port][/path]. Host is the hostname charset only; path is a conservative safe
# charset with NO query string and NO shell metacharacters. The FIND and OK patterns share the
# same charset so a hostile suffix truncates cleanly, e.g. "http://evil.test$(x)" -> "http://evil.test".
_URL_BODY = r"https?://[A-Za-z0-9.\-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/\-]*)?"
_URL_FIND = re.compile(_URL_BODY)
_URL_OK = re.compile(r"^" + _URL_BODY + r"$")


def _valid_url(tok: str) -> bool:
    return bool(_URL_OK.match(tok))


# ── subdomains / hosts ──────────────────────────────────────────────────────────
# RFC-1123 dotted hostname: labels of [A-Za-z0-9-] (not starting/ending with '-'), a TLD of
# letters. Charset excludes every shell metacharacter.
_HOST_BODY = r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
_HOST_FIND = re.compile(_HOST_BODY)
_HOST_OK = re.compile(r"^" + _HOST_BODY + r"$")


def _valid_host(tok: str) -> bool:
    return len(tok) <= 253 and bool(_HOST_OK.match(tok))


# ── cms ─────────────────────────────────────────────────────────────────────────
# A closed vocabulary — the only tokens that can ever come out are members of this set, so a
# cms fact is metacharacter-free by construction regardless of what the target printed.
_CMS_VOCAB = ("wordpress", "drupal", "joomla", "magento")


def _extract_cms(output: str) -> list[str]:
    low = output.lower()
    return [name for name in _CMS_VOCAB if name in low]


# ── dispatch ─────────────────────────────────────────────────────────────────────
def _extract_re(find: re.Pattern, ok: Callable[[str], bool], output: str) -> list[str]:
    """Find all candidates, keep only those passing the strict validator, de-dup preserving order."""
    out: list[str] = []
    for m in find.finditer(output or ""):
        tok = m.group(1) if find.groups else m.group(0)
        if ok(tok) and tok not in out:
            out.append(tok)
    return out


_EXTRACTORS: dict[str, Callable[[str], list[str]]] = {
    "open_ports": lambda o: _extract_re(_PORT_FIND, _valid_port, o),
    "http_urls": lambda o: _extract_re(_URL_FIND, _valid_url, o),
    "subdomains": lambda o: _extract_re(_HOST_FIND, _valid_host, o),
    "hosts": lambda o: _extract_re(_HOST_FIND, _valid_host, o),
    "cms": _extract_cms,
}


def extract(kind: str, output: str) -> list[str]:
    """Return the validated, de-duplicated tokens of `kind` found in `output` (empty if none / kind unknown)."""
    fn = _EXTRACTORS.get(kind)
    if fn is None:
        return []
    return fn(output or "")


def extract_all(produces: Sequence[str], output: str) -> dict[str, list[str]]:
    """Extract every declared `produces` kind from one output blob -> {kind: [validated tokens]}.

    Kinds that yield nothing are omitted, so the merged fact store stays free of empty buckets.
    """
    result: dict[str, list[str]] = {}
    for kind in produces:
        toks = extract(kind, output)
        if toks:
            result[kind] = toks
    return result

"""Shared primitives for the active-probe analyzers: the XML-entity-guarded parse
(defence against XXE / billion-laughs) and the registrable-domain / scope-gate
helpers, imported by the per-analyzer submodules."""
from __future__ import annotations

import ipaddress
import re
from xml.etree import ElementTree as ET


# Guard every XML parse against internal-entity declarations, mirroring
# src.parsers._XML_ENTITY_DECL_RE (defence in depth): stdlib ElementTree expands
# declared entities, so a billion-laughs / XXE document could exhaust memory/CPU.
# nmap's own output only carries a benign `<!DOCTYPE nmaprun>` (no <!ENTITY), so it
# is unaffected. See audit findings L7 / M15.
_XML_ENTITY_DECL_RE = re.compile(r"<!\s*ENTITY", re.IGNORECASE)


def _safe_fromstring(xml_str: str) -> ET.Element:
    """``ET.fromstring`` with the entity-declaration guard. Raises ``ET.ParseError``
    (which every caller here already handles → returns an empty result) when the
    document declares internal entities."""
    if _XML_ENTITY_DECL_RE.search(xml_str or ""):
        raise ET.ParseError("XML entity declarations are not allowed (possible entity-expansion / XXE)")
    return ET.fromstring(xml_str)


# A hostname or IPv4 literal we'll pass to nmap as an argument. Anything else
# (spaces, flags, shell metacharacters) is rejected so a target string can never
# smuggle extra nmap arguments. The first char MUST be alphanumeric: a real host/IP
# never starts with '-', and allowing a leading '-' let flag-shaped targets ('-oN',
# '-A', '--script') pass and be parsed by nmap as OPTIONS — including under sudo in
# nmap_deep_scan. See audit finding M8.
_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

# Registered domains whose public suffix is two labels (so the registrable domain
# is three). Not exhaustive — the common ccTLD second-levels — good enough to keep
# redirect scope gating from treating all of ".co.uk" as one scope.
_MULTI_TLDS = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.jp", "com.au", "net.au", "org.au", "co.nz", "org.nz", "co.za",
    "com.br", "com.cn", "com.mx", "co.in", "co.kr", "com.sg", "com.tr",
})


# ── scope: registrable-domain comparison ────────────────────────────────────

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    """The eTLD+1 for `host` (best-effort, no PSL dependency). IPs pass through
    unchanged. 'a.b.example.co.uk' → 'example.co.uk'; 'x.example.com' → 'example.com'."""
    host = (host or "").strip().strip(".").lower()
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def host_in_scope(target_host: str, other_host: str) -> bool:
    """True if `other_host` shares the target's registrable domain (so a redirect
    to it stays on the target's own estate). IPs must match exactly."""
    th = (target_host or "").strip().strip(".").lower()
    oh = (other_host or "").strip().strip(".").lower()
    if not th or not oh:
        return False
    if _is_ip(th) or _is_ip(oh):
        return th == oh
    return registrable_domain(th) == registrable_domain(oh)

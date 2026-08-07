"""Scope gating: validate command targets against engagement-authorized scope.

No bypass flag exists. All commands pass through check_scope() before execution.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional


# IPv4 literal. IPv6 is handled separately (below) because the old single regex only
# matched fully-expanded IPv6 and silently missed every "::"-compressed address — a
# scope-gate bypass for the whole compressed-IPv6 space (audit H5).
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# IPv6 CANDIDATE: a run of hex groups joined by colons, with at least two colons so a
# bare "host:port" isn't nominated. The regex only nominates; ipaddress.ip_address()
# decides — so compressed ("::"), bracketed, and full forms are all validated uniformly.
_IPV6_RE = re.compile(r"\[?([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})\]?")
# Hostname pattern (domain-like tokens that are not flags)
_HOST_RE = re.compile(
    r"\b(?![-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)


@dataclass
class ScopeResult:
    allowed: bool
    reason: str
    blocked_targets: list[str]


@dataclass
class Scope:
    """Parsed engagement scope."""
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    domains: list[str]      # exact or wildcard, e.g. "*.example.com"
    extra_ips: list[str]    # individual IPs not covered by a CIDR
    time_window: Optional[dict]  # {"start": ISO, "end": ISO} or None


def parse_scope(scope_json: dict) -> Scope:
    cidrs = []
    for c in scope_json.get("cidrs", []):
        try:
            cidrs.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass

    extra_ips = []
    for ip in scope_json.get("ips", []):
        try:
            ipaddress.ip_address(ip)
            extra_ips.append(ip)
        except ValueError:
            pass

    domains = scope_json.get("domains", [])
    time_window = scope_json.get("time_window")

    return Scope(cidrs=cidrs, domains=domains, extra_ips=extra_ips, time_window=time_window)


def _ip_in_scope(ip_str: str, scope: Scope) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip_str in scope.extra_ips:
        return True
    return any(addr in net for net in scope.cidrs)


# Best-effort DNS cache so an authorized domain's resolved IP(s) count as in-scope —
# a target's IP form (e.g. nmap on the resolved address) is the same authorized host.
# Shared-hosting/CDN caveat: an authorized domain on shared infra resolves to an IP that
# may host others; this treats that IP as in-scope by the operator's choice.
_DNS_CACHE: dict[str, tuple[float, frozenset[str]]] = {}
_DNS_TTL = 300.0  # seconds


def _lookup_ips(domain: str, timeout: float = 1.5) -> frozenset[str]:
    """Resolve a domain to its IPs, bounded by a timeout so a slow/blackholed resolver can
    never hang the safety gate. getaddrinfo ignores socket timeouts, so run it in a daemon
    thread and abandon it on timeout (returns empty → caller falls to the pause flow)."""
    import socket
    import threading
    box: dict[str, frozenset[str]] = {"ips": frozenset()}

    def _run() -> None:
        ips: set[str] = set()
        try:
            for info in socket.getaddrinfo(domain, None):
                ips.add(info[4][0])
        except Exception:
            pass
        box["ips"] = frozenset(ips)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout)
    return box["ips"]


def _resolve_domain_ips(domain: str) -> frozenset[str]:
    import time as _t
    now = _t.monotonic()
    hit = _DNS_CACHE.get(domain)
    if hit and now - hit[0] < _DNS_TTL:
        return hit[1]
    frozen = _lookup_ips(domain)
    _DNS_CACHE[domain] = (now, frozen)
    return frozen


def _ip_matches_scope_domains(ip_str: str, scope: Scope) -> bool:
    """True if the target IP is one that an authorized domain resolves to."""
    for d in scope.domains:
        host = d[2:] if d.startswith("*.") else d
        if ip_str in _resolve_domain_ips(host):
            return True
    return False


def _domain_in_scope(domain: str, scope: Scope) -> bool:
    domain = domain.lower()
    for pattern in scope.domains:
        p = pattern.lower()
        if p.startswith("*."):
            # wildcard: *.example.com matches sub.example.com but not example.com
            suffix = p[2:]
            if domain.endswith("." + suffix) or domain == suffix:
                return True
        else:
            if domain == p or domain.endswith("." + p):
                return True
    return False


def _in_time_window(time_window: Optional[dict]) -> bool:
    if not time_window:
        return True
    now = datetime.now(timezone.utc)
    try:
        start = datetime.fromisoformat(time_window["start"])
        end = datetime.fromisoformat(time_window["end"])
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return start <= now <= end
    except (KeyError, ValueError):
        return True


_URL_RE = re.compile(r"https?://([^/:?\s]+)", re.IGNORECASE)
# For stripping, consume the WHOLE URL (path + query), not just the host, so path
# segments like '/Login.asp' don't leak into the hostname scan as phantom targets.
_URL_STRIP_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_SKIP_EXTS = (
    ".yaml", ".yml", ".json", ".py", ".sh", ".txt", ".log", ".xml", ".md",
    # Web file extensions — a path like 'login.asp' is a page, not a hostname.
    ".asp", ".aspx", ".php", ".php3", ".php4", ".php5", ".html", ".htm",
    ".jsp", ".jspx", ".do", ".action", ".cgi", ".pl", ".cfm",
)


# Single-label internal hostnames (dc01, intranet, fileserver) match neither the dotted
# _HOST_RE nor _IP_RE, so they used to slip past the gate entirely (audit M1). We capture
# them from two UNAMBIGUOUS positions only — never every bare token, which would flag
# flags/ports/script-names and over-block:
#   • UNC paths:  //host/share  or  \\host\share
#   • the positional argument to a small set of tools that idiomatically take a bare host,
#     when it is NOT a flag or a flag's value (previous token isn't a flag) and not numeric.
_UNC_RE = re.compile(r"[\\/]{2}([A-Za-z0-9][A-Za-z0-9._-]*)")
_BARE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")   # single label, no dot
_TARGET_BINS = frozenset({
    "nmap", "masscan", "ping", "ping6", "ssh", "telnet", "rdesktop", "xfreerdp", "hydra",
})


def extract_targets(command: str) -> list[str]:
    """Extract IP addresses and hostnames from a shell command string.

    URLs (http://host/path) are reduced to just the hostname before scope checking.
    """
    targets: list[str] = []

    # Pull hostnames out of URLs first so the path/TLD doesn't confuse the regex
    for m in _URL_RE.finditer(command):
        host = m.group(1).lower()
        try:
            ipaddress.ip_address(host)
            if host not in targets:
                targets.append(host)
        except ValueError:
            if host not in targets:
                targets.append(host)

    # Strip whole URLs (host + path + query) before the general hostname scan so neither
    # the already-captured host nor a path segment is re-counted.
    stripped = _URL_STRIP_RE.sub(" ", command)

    # Skip IP-shaped version tokens embedded in a User-Agent, e.g. the "150.0.0.0" in
    # "Chrome/150.0.0.0". URLs were already stripped above, so a genuine bare-IP target is
    # never immediately preceded by '/'; a leading slash means it's a Product/w.x.y.z
    # version string, not a host — otherwise a UA leaks into detected targets (and the
    # scope gate) and gets copied into the audit spreadsheet as a bogus target.
    for m in _IP_RE.finditer(stripped):
        ip = m.group(0)
        if m.start() > 0 and stripped[m.start() - 1] == "/":
            continue
        if ip not in targets:
            targets.append(ip)

    # IPv6: nominate colon-hex runs, then let ipaddress validate — this catches the
    # "::"-compressed forms the old pattern missed (audit H5). Reject a candidate that
    # is embedded in a longer alphanumeric token (e.g. the 'a::' inside
    # 'sekurlsa::logonpasswords') so mimikatz-style args aren't mistaken for targets.
    for m in _IPV6_RE.finditer(stripped):
        cand = m.group(1)
        before = stripped[m.start(1) - 1] if m.start(1) > 0 else " "
        after = stripped[m.end(1)] if m.end(1) < len(stripped) else " "
        if before.isalnum() or after.isalnum():
            continue
        try:
            if ipaddress.ip_address(cand).version != 6:
                continue
        except ValueError:
            continue
        if cand not in targets:
            targets.append(cand)

    for m in _HOST_RE.finditer(stripped):
        host = m.group(0).lower()
        if any(host.endswith(ext) for ext in _SKIP_EXTS):
            continue
        # Skip the key of a key=value assignment — these are tool parameters, not
        # targets. e.g. nmap NSE script-args 'http-sql-injection.maxpages=20' look
        # like a hostname (name.name) but a real target is never written 'host='.
        if stripped[m.end():m.end() + 1] == "=":
            continue
        if host not in targets:
            targets.append(host)

    # Single-label internal hosts (audit M1) — only from unambiguous positions.
    for m in _UNC_RE.finditer(stripped):          # //host/share, \\host\share
        h = m.group(1).lower()
        if h not in targets:
            targets.append(h)
    toks = stripped.split()
    if toks and toks[0].lower() in _TARGET_BINS:
        for i in range(1, len(toks)):
            tok = toks[i]
            if not _BARE_HOST_RE.match(tok) or tok.isdigit():
                continue
            if toks[i - 1].startswith("-"):        # likely the value of a flag — skip (safe)
                continue
            low = tok.lower()
            if low not in targets:
                targets.append(low)

    return list(dict.fromkeys(targets))


# ── command-chaining containment ────────────────────────────────────────────────
# The target scan above only sees off-scope NETWORK targets; a chained command with a
# local side-effect (no target) or a substitution-obfuscated target would slip past it —
# dangerous when the autopilot runs unattended. So the executor rejects operators that
# start a NEW command or substitute one, while still allowing a single pipeline (|) and
# redirects (>, >>, <, 2>&1, &>). One scoped command per step.
_SUBST_RE = re.compile(r"\$\(|`|<\(|>\(")          # $( … )  `…`  <( )  >( )
_SEP_RE = re.compile(r";|&&|\|\|")                 # ;  &&  ||   (NOT a single | pipe)


def check_command_chaining(command: str) -> Optional[str]:
    """Return a block reason if `command` chains or substitutes another command, else None.

    Substitution ($(), backticks, process-subst) is checked with only single-quoted spans
    removed — it still executes inside double quotes. Separators (; && || & newline) are
    checked with both quote styles removed, since they're literal inside any quotes."""
    cmd = command or ""
    subst_scan = re.sub(r"'[^']*'", " ", cmd)                       # single quotes disable $( )
    m = _SUBST_RE.search(subst_scan)
    if m:
        return f"command substitution `{m.group(0)}` is not allowed — run one command per step"
    sep_scan = re.sub(r"'[^']*'|\"[^\"]*\"", " ", cmd)             # both quote styles quiet ; && &
    m = _SEP_RE.search(sep_scan)
    if m:
        return f"command chaining `{m.group(0)}` is not allowed — run one command per step"
    if re.search(r"\n\s*\S", sep_scan):
        return "multiple statements (newline) are not allowed — run one command per step"
    # A bare `&` that backgrounds then runs more; redirects (2>&1, >&2, &>file) and a lone
    # trailing `&` (e.g. a GUI launch) are fine.
    no_redir = re.sub(r"\d*>&\d*|&>+", " ", sep_scan)
    if re.search(r"&(?!&)\s*\S", no_redir):
        return "backgrounding/chaining with `&` is not allowed — run one command per step"
    return None


def check_scope(command: str, scope_json: dict) -> ScopeResult:
    """Gate a command against authorized scope. Returns ScopeResult with allowed=False if any target is out of scope."""
    scope = parse_scope(scope_json)

    if not _in_time_window(scope.time_window):
        return ScopeResult(
            allowed=False,
            reason="Current time is outside the authorized engagement window.",
            blocked_targets=[],
        )

    targets = extract_targets(command)
    if not targets:
        # No identifiable network targets — allow (agent/LLM commands, local ops)
        return ScopeResult(allowed=True, reason="No network targets detected.", blocked_targets=[])

    blocked = []
    for target in targets:
        # Try as IP first
        try:
            ipaddress.ip_address(target)
            if not _ip_in_scope(target, scope) and not _ip_matches_scope_domains(target, scope):
                blocked.append(target)
            continue
        except ValueError:
            pass
        # Try as domain
        if not _domain_in_scope(target, scope):
            blocked.append(target)

    if blocked:
        return ScopeResult(
            allowed=False,
            reason=(
                f"BLOCKED — target(s) not in authorized scope: {', '.join(blocked)}. "
                f"Authorized scope: CIDRs={[str(c) for c in scope.cidrs]}, "
                f"domains={scope.domains}, IPs={scope.extra_ips}."
            ),
            blocked_targets=blocked,
        )

    return ScopeResult(allowed=True, reason="All targets are within authorized scope.", blocked_targets=[])

"""Scope gating: validate command targets against engagement-authorized scope.

No bypass flag exists. All commands pass through check_scope() before execution.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger(__name__)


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


# Alias key-sets. The SAME scope_json is read identically by this canonical gate and the
# funnel adapter (src/osint/active_funnel/scope.py) so both paths agree on one authorization.
# Clean-room rule for reading a scope item: one that parses as an ipaddress network is a CIDR
# even under a domain key; everything else is a domain.
_IN_KEYS = ("in_scope", "domains", "targets", "scope", "hosts", "include")
_DENY_KEYS = ("out_of_scope", "deny", "exclude", "excluded", "blacklist")
_CIDR_KEYS = ("cidrs", "networks", "ranges", "ip_ranges")


def _clean_host(v) -> str:
    """Reduce a URL/host to its bare hostname (scheme, path, port stripped). IPv6-aware: a bare
    IPv6 literal is full of colons, so only strip a trailing :port when the value is not one."""
    v = (str(v) if v is not None else "").strip().lower().rstrip(".")
    if v.startswith("http"):
        v = v.split("//", 1)[-1]
    v = v.split("/")[0]
    if v.startswith("["):                 # [2001:db8::1]:443 → 2001:db8::1
        return v[1:].split("]")[0]
    if v.count(":") > 1:                  # bare IPv6 literal (no brackets, no port) — leave intact
        return v
    return v.split(":")[0]                # host:port or bare host/IPv4


def _looks_like_cidr(x) -> bool:
    if "/" not in str(x):
        return False
    try:
        ipaddress.ip_network(str(x).strip(), strict=False)
        return True
    except ValueError:
        return False


def _is_bare_ip(x) -> bool:
    """True for a bare IP literal with no mask (e.g. '10.0.0.5', '2001:db8::1'). Such a value must
    be treated as a network/host on the IP side, never routed to the domain bucket — otherwise a
    bare-IP deny entry lands in deny_domains (never consulted for IP values) and is silently
    ignored, and a bare-IP in-scope entry only matches by accidental DNS self-resolution."""
    try:
        ipaddress.ip_address(str(x).strip())
        return True
    except ValueError:
        return False


def _to_networks(items):
    out = []
    for it in items:
        try:
            out.append(ipaddress.ip_network(str(it).strip(), strict=False))
        except ValueError:
            continue
    return out


def _normalize_scope_json(scope_json) -> dict:
    """Accept a dict, a JSON string, or None and always return a dict — so every caller
    (executor, funnel, autopilot) reads the same scope identically."""
    if isinstance(scope_json, dict):
        return scope_json
    if isinstance(scope_json, str):
        s = scope_json.strip()
        if not s:
            return {}
        try:
            data = json.loads(s)
            return data if isinstance(data, dict) else {}
        except (ValueError, TypeError):
            return {}
    return {}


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
    resolve_dns: bool = True      # resolve scope domains to IPs so scanning an authorized
                                  # domain's own A-record is in scope. parse_scope sets a smart
                                  # default (opt-in when an explicit IP scope is drawn, on for
                                  # domain-only); non-public resolved IPs are rejected unless...
    allow_private_expansion: bool = False  # ...this is set (an INTERNAL engagement): then a scope
                                  # domain may resolve to an RFC1918/CGNAT host. Loopback,
                                  # link-local (incl. cloud metadata), multicast and unspecified
                                  # stay blocked even so — those are never a legit scan target.
    deny_domains: list[str] = field(default_factory=list)   # carve-outs that always win
    deny_cidrs: list = field(default_factory=list)          # denied networks that always win

    @property
    def enforced(self) -> bool:
        """True once any in-scope rule exists. When False the scope is UNCONFIGURED and
        value-level decisions FAIL CLOSED (deny) — the unconfigured case is exactly the
        dangerous one. (The command gate's separate no-target local-op allow lives in
        check_scope and is untouched by this.)"""
        return bool(self.domains or self.cidrs or self.extra_ips)

    def allows(self, value: str) -> bool:
        """Value-level decision for a single host/IP: deny-wins, then FAIL-CLOSED when the
        scope is unconfigured, then in-scope membership (IP → CIDR/extra-IP or, opt-in, an
        authorized domain's resolved IP; host → domain suffix/wildcard)."""
        if _is_denied(value, self):
            return False
        if not self.enforced:
            return False
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return _domain_in_scope(value, self)
        return _ip_in_scope(value, self) or _ip_matches_scope_domains(value, self)


def parse_scope(scope_json) -> Scope:
    """Parse an engagement scope (dict OR JSON string) into a canonical Scope.

    Reads the canonical keys (domains/cidrs/ips/time_window) AND the alias key-sets so a
    config written with in_scope/hosts/out_of_scope/deny is understood identically by the
    command gate and the funnel gate. An in-scope item that parses as a network is folded
    into cidrs; a deny item likewise splits into deny_domains vs deny_cidrs."""
    data = _normalize_scope_json(scope_json)

    def _collect(keys) -> list[str]:
        vals: list[str] = []
        for k in keys:
            v = data.get(k)
            if isinstance(v, str):
                vals.append(v)
            elif isinstance(v, list):
                vals.extend(str(x) for x in v)
        return vals

    raw_in = _collect(_IN_KEYS)
    raw_cidr = _collect(_CIDR_KEYS)
    raw_deny = _collect(_DENY_KEYS)

    # In-scope: a network item is a CIDR even under a domain key; a bare IP is a host (never a
    # domain); everything else is a domain.
    domains = [_clean_host(x) for x in raw_in
               if not _looks_like_cidr(x) and not _is_bare_ip(x) and _clean_host(x)]
    cidrs = _to_networks([x for x in raw_in if _looks_like_cidr(x)] + raw_cidr)

    # Individual in-scope IPs: the canonical "ips" key PLUS any bare IP supplied under an in-scope
    # alias key (in_scope/hosts/targets/...). Both go to extra_ips so membership is exact and does
    # NOT depend on DNS resolving an IP literal to itself (which fails when resolve_dns=False).
    extra_ips = []
    for ip in (data.get("ips") or []):
        try:
            ipaddress.ip_address(str(ip))
            extra_ips.append(str(ip))
        except ValueError:
            pass
    for x in raw_in:
        if not _looks_like_cidr(x) and _is_bare_ip(x):
            extra_ips.append(str(ipaddress.ip_address(str(x).strip())))

    # Deny-list carve-outs (always win) — split the same way; a bare deny IP becomes a /32 (or
    # /128) in deny_cidrs so _is_denied's IP path actually consults it.
    deny_domains = [_clean_host(x) for x in raw_deny
                    if not _looks_like_cidr(x) and not _is_bare_ip(x) and _clean_host(x)]
    deny_cidrs = _to_networks([x for x in raw_deny if _looks_like_cidr(x)]
                              + [x for x in raw_deny if _is_bare_ip(x)])

    time_window = data.get("time_window")
    # DNS-based scope expansion: scanning the IP an authorized DOMAIN resolves to counts as the
    # same authorized host. Smart default (audit S7): an engagement that draws an explicit IP
    # boundary (any CIDR or bare IP in scope) defaults expansion OFF — opt-in — so a DNS-rebinding
    # or shared-CDN record can't silently widen that boundary; a DOMAIN-ONLY engagement defaults
    # ON, since resolving its domains is the only way its hosts get scanned by IP. An explicit
    # resolve_dns_expansion overrides either way. Independently of this flag, expansion NEVER
    # admits a non-public IP (see _ip_matches_scope_domains) — the classic rebinding/SSRF pivot
    # is always blocked.
    has_explicit_ip_scope = bool(cidrs or extra_ips)
    _rd = data.get("resolve_dns_expansion")
    resolve_dns = bool(_rd) if _rd is not None else (not has_explicit_ip_scope)
    # Internal engagement opt-in (audit S7 / F3): when set, DNS expansion may reach RFC1918/CGNAT
    # hosts (a domain-only internal engagement resolving dc01.corp.local -> 10.x). Off by default
    # so a normal external engagement still can't be rebound to internal space.
    allow_private_expansion = bool(data.get("allow_private_expansion")
                                   or data.get("internal_engagement"))

    return Scope(cidrs=cidrs, domains=domains, extra_ips=extra_ips,
                 time_window=time_window, resolve_dns=resolve_dns,
                 allow_private_expansion=allow_private_expansion,
                 deny_domains=deny_domains, deny_cidrs=deny_cidrs)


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


# Carrier-grade NAT (RFC 6598): `ipaddress` does NOT classify 100.64/10 as private on any current
# Python (3.13 included), so DNS expansion must check it explicitly to treat it as non-public.
_CGNAT4 = ipaddress.ip_network("100.64.0.0/10")


def _ip_is_public_routable(ip_str: str) -> bool:
    """True only for a globally-routable public IP. Excludes private (RFC1918 + CGNAT 100.64/10),
    loopback, link-local (which includes 169.254.169.254 cloud metadata), reserved, multicast and
    the unspecified address — exactly the targets a DNS-rebinding record points at to pivot inward.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT4:
        return False
    return True


def _ip_allowed_for_expansion(ip_str: str, allow_private: bool) -> bool:
    """Whether a DNS-resolved IP may widen scope. Public IPs always may. When the engagement is
    explicitly internal (`allow_private`), RFC1918/CGNAT hosts may too — but loopback, link-local
    (incl. cloud metadata), multicast and the unspecified address are NEVER admitted via expansion,
    internal or not: a scope domain rebinding to those is the SSRF/infra pivot the guard exists for.
    """
    if _ip_is_public_routable(ip_str):
        return True
    if not allow_private:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return True  # RFC1918 / CGNAT under a deliberate internal engagement


def _ip_matches_scope_domains(ip_str: str, scope: Scope) -> bool:
    """True if the target IP is one that an authorized domain resolves to.

    Gated behind the engagement's DNS-expansion setting (smart default in parse_scope: opt-in
    when an explicit IP boundary is drawn, on for domain-only engagements). With it off, resolving
    a scope domain never widens the authorized IP set. A resolved NON-PUBLIC IP is admitted only
    when the engagement is explicitly internal (`allow_private_expansion`, and even then loopback/
    link-local/metadata stay blocked — see _ip_allowed_for_expansion); otherwise it is the classic
    DNS-rebinding / SSRF pivot and is refused (audit S7). Explicitly scoped internal IPs always pass
    via _ip_in_scope; this guard only limits DNS-derived expansion."""
    if not scope.resolve_dns:
        return False
    if not _ip_allowed_for_expansion(ip_str, scope.allow_private_expansion):
        return False
    for d in scope.domains:
        host = d[2:] if d.startswith("*.") else d
        if ip_str in _resolve_domain_ips(host):
            return True
    return False


def _match_domain(domain: str, patterns: list[str]) -> bool:
    """True if `domain` matches any suffix/wildcard pattern in `patterns`."""
    domain = domain.lower()
    for pattern in patterns:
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


def _domain_in_scope(domain: str, scope: Scope) -> bool:
    return _match_domain(domain, scope.domains)


def _ip_in_networks(ip_str: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _is_denied(value: str, scope: Scope) -> bool:
    """Deny-wins: a denied host/IP is blocked even when it sits under an in-scope
    suffix/CIDR. No deny-list → never denies (identical to the pre-deny behavior)."""
    if not (scope.deny_domains or scope.deny_cidrs):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return _match_domain(value, scope.deny_domains)
    return _ip_in_networks(value, scope.deny_cidrs)


def allows(value: str, scope_json, *, allow_when_unscoped: bool = False) -> bool:
    """Shared value-level scope decision for a single host/IP. FAIL-CLOSED by default: an
    empty/unconfigured scope DENIES. `allow_when_unscoped=True` is the ONLY way to restore
    the old permissive (allow-all) behavior for a genuinely scope-less internal flow — none
    exists today — and the deny-list still wins even then."""
    scope = parse_scope(scope_json)
    if allow_when_unscoped and not scope.enforced and not _is_denied(value, scope):
        return True
    return scope.allows(value)


def _in_time_window(time_window: Optional[dict]) -> bool:
    # No window configured → always inside (the engagement placed no time boundary).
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
    except (KeyError, ValueError, TypeError) as e:
        # A malformed/partial window (missing key, bad ISO, non-dict) must FAIL CLOSED — treat
        # it as OUTSIDE the authorized window and block (audit L6). Failing open would let a
        # typo'd time_window silently disable the engagement's time boundary entirely.
        log.warning("Unparseable engagement time_window %r (%s) — failing CLOSED (blocking).",
                    time_window, e)
        return False


# Capture the whole URL authority (host, optional userinfo and :port) up to the path/query/
# fragment — _url_host then strips userinfo (S-D), surrounding quotes (S-B) and the port.
_URL_RE = re.compile(r"https?://([^/?#\s]+)", re.IGNORECASE)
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

# hydra (and similar) take a positional SERVICE-MODULE keyword after the host — `hydra -l a
# -P w <host> ssh`. That keyword is not a target; extracting it over-blocks every hydra run
# (audit S-A). Skip these in the positional host scan so only the real host is nominated.
_SERVICE_MODULES = frozenset({
    "ssh", "ftp", "smb", "http-get", "http-post-form", "https-get", "https-post-form",
    "rdp", "vnc", "telnet", "mysql", "mssql", "postgres", "postgresql", "ldap", "smtp",
    "pop3", "imap", "snmp", "rsh", "rlogin",
})

# Alternate IPv4 encoding candidate: a dotless whole (decimal 134744072 / hex 0x08080808) or a
# FULL 4-octet dotted form (each part hex/decimal/leading-zero-octal). Partial 2- or 3-part
# forms are intentionally NOT matched: socket.inet_aton is lenient and would expand `192.168`
# to `192.0.0.168` / `192.168.1` to `192.168.0.1`, nominating a phantom target (review fix).
# Only nominates; socket.inet_aton() still decides. A plain dotted-quad is also handled by the
# normal dotted-IP scan; decoding it here is a harmless identity.
_NUMERIC_IP_PART = r"(?:0[xX][0-9A-Fa-f]+|\d+)"
_NUMERIC_IP_RE = re.compile(rf"^{_NUMERIC_IP_PART}(?:\.{_NUMERIC_IP_PART}){{3}}$|^{_NUMERIC_IP_PART}$")


def _decode_numeric_ip(tok: str) -> Optional[str]:
    """Decode an alternate IPv4 encoding — decimal (134744072), hex (0x08080808) or
    dotted-octal (0010.0010.0010.0010) — to its canonical dotted-quad, or None if `tok` is not
    such an encoding (audit S-C). These forms slip every dotted/hostname pattern and would
    otherwise yield NO target (silently allowed). A bare small decimal is a port/count/rate, not
    a host, so a single all-digit token <= 0xFFFF is rejected — 80, 100, 5000, 65535 stay
    non-targets while 134744072 decodes to 8.8.8.8."""
    if not tok or not _NUMERIC_IP_RE.match(tok):
        return None
    if tok.isdigit() and int(tok) <= 0xFFFF:      # a port / count / rate, never a host
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(tok))
    except OSError:
        return None


def _url_host(raw: str) -> str:
    """Reduce a URL authority to its bare host: strip surrounding quotes (audit S-B), drop
    `user:pw@` userinfo (audit S-D), then strip the port (IPv6-aware, mirroring _clean_host)."""
    h = str(raw).strip().strip("'\"")
    if "@" in h:                          # user:pw@host → host
        h = h.rsplit("@", 1)[-1]
    h = h.strip("'\"")
    if h.startswith("["):                 # [2001:db8::1]:443 → 2001:db8::1
        return h[1:].split("]")[0]
    if h.count(":") > 1:                  # bare IPv6 literal (no brackets, no port)
        return h
    return h.split(":")[0]


def extract_targets(command: str) -> list[str]:
    """Extract IP addresses and hostnames from a shell command string.

    URLs (http://host/path) are reduced to just the hostname before scope checking.
    """
    targets: list[str] = []

    # Pull hostnames out of URLs first so the path/TLD doesn't confuse the regex. _url_host
    # strips surrounding quotes (S-B), userinfo (S-D) and the port before scope checking.
    for m in _URL_RE.finditer(command):
        host = _url_host(m.group(1)).lower()
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            dec = _decode_numeric_ip(host)     # http://134744072/ → 8.8.8.8 (audit S-C)
            if dec:
                host = dec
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
            if toks[i - 1].startswith("-"):        # likely the value of a flag — skip (safe)
                continue
            tok = toks[i].strip("'\"")
            # Alternate IPv4 encodings in host position (audit S-C) — decode before the
            # bare-host test so a decimal/hex/octal-dotted host isn't dropped as "numeric".
            dec = _decode_numeric_ip(tok)
            if dec:
                if dec not in targets:
                    targets.append(dec)
                continue
            low = tok.lower()
            if low in _SERVICE_MODULES:            # hydra service-module keyword, not a host (S-A)
                continue
            if not _BARE_HOST_RE.match(tok) or tok.isdigit():
                continue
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

# Interpreter / shell sinks: a segment that pipes INTO one of these executes whatever the
# upstream stage emitted. e.g. `httpx -u <in-scope-target> | bash` pipes the target's HTTP
# RESPONSE BODY straight into bash on the operator's box = remote code execution on the
# operator (audit S1). A single "|" is otherwise legitimate (nmap … | grep), so we don't ban
# pipes wholesale — we ban a pipe whose DOWNSTREAM binary is an interpreter sink. Names are
# compared lowercased and path-stripped, so `/bin/bash`, `sudo sh`, `xargs python3` all match.
_SINK_BINS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "csh", "tcsh", "ash", "fish",
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "deno", "bun",
    "php", "lua", "luajit", "tclsh", "wish", "rscript", "osascript",
    "powershell", "pwsh", "eval", "exec", "source",
})
# Downstream pipe ALLOWLIST (audit H1): the ONLY binaries permitted after a `|`. An
# interpreter sink (bash) runs target output as code, but so does a NON-interpreter destructive
# binary a Tier-1 tool could be piped into — `nmap <in-scope> | dd of=/dev/sda`, `| tee -a
# /root/.ssh/authorized_keys`, `| xargs rm -rf`, `| mkfs …`. A denylist can't enumerate every
# such writer/executor, so downstream stages are gated by an ALLOWLIST of read-only text filters
# that only transform stdin→stdout. Anything else (tee/dd/shred/cp/mv/chmod/chown/mkfs/rm and
# xargs, plus any unknown binary) is blocked. Names are compared lowercased + path-stripped,
# after the same wrapper-skipping _segment_binary already applies.
# DELIBERATELY EXCLUDED even though they "look" like text filters: awk/gawk/sed are
# general-purpose interpreters — awk runs shell via BEGIN{system("…")} and writes files via
# print > "/path"; GNU sed executes via the `e` command and writes via `w`/`-i`. The pagers
# less/more can spawn a subshell (`!cmd`, LESSOPEN). All of those would re-open the exact
# RCE/writer hole H1 closes, so they are NOT on the allowlist. (Residual: `sort -o FILE` can
# write a file — no code-exec — accepted as low-risk for the unattended path.)
_SAFE_PIPE_FILTERS = frozenset({
    "grep", "egrep", "fgrep", "rg", "sort", "uniq",
    "head", "tail", "wc", "cut", "tr", "rev", "column", "cat", "nl", "tac",
})
# Wrappers that precede the real binary in a pipe segment and must be skipped to find it.
_SEG_WRAPPERS = frozenset({
    "sudo", "doas", "env", "nice", "ionice", "nohup", "stdbuf", "time", "timeout",
    "proxychains", "proxychains4", "xargs", "command", "builtin", "exec",
})
# Other tokens that can sit in front of the real binary and must be skipped so a sink can't
# hide behind them (audit follow-up: `timeout 5 bash`, `FOO=1 bash`, `2>&1 bash`, the `&` of
# `|&`). Wrapper FLAGS (`-n`) and quotes are handled inline in _segment_binary.
_SEG_STRAY_OPS = frozenset({"&", "(", ")", "{", "}", "!"})   # stray shell operators
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")     # VAR=val env-assignment prefix
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhdSMHD]?$")     # a wrapper's numeric arg: 5 / 5s / 1.5h
_REDIR_RE = re.compile(r"^\d*[<>]|^&>")                       # a redirection token: 2>&1, >f, <f, &>f


def _split_pipeline(cmd: str) -> list[str]:
    """Split `cmd` on top-level single `|` (pipe), keeping `||` intact and ignoring any pipe
    inside single/double quotes. Returns the raw pipeline segments (>=1)."""
    segs: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    i, n = 0, len(cmd)
    while i < n:
        ch = cmd[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "|":
            if i + 1 < n and cmd[i + 1] == "|":      # `||` is a separator, not a pipe
                buf.append("||")
                i += 2
                continue
            # A single `|` — or bash's `|&`, which pipes stdout+stderr — starts a new segment.
            # Drop the trailing `&` of `|&` so it can't leave a stray `&` in front of the
            # downstream binary and disguise a sink (`httpx <t> |& bash`).
            segs.append("".join(buf))
            buf = []
            i += 2 if (i + 1 < n and cmd[i + 1] == "&") else 1
            continue
        buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return segs


def _segment_binary(seg: str) -> str:
    """Leading binary of a pipeline segment, lowercased, unquoted and path-stripped, skipping
    every token that can precede the real binary so a sink can't hide behind one: wrappers
    (sudo, env, timeout, xargs, …), their flags (`-n`), `VAR=val` env-assignments, a wrapper's
    numeric/duration arg (`timeout 5`, `5s`), redirections (`2>&1`), a stray leading operator
    (the `&` of `|&`), and surrounding/embedded quotes. So `timeout 5 bash`, `FOO=1 bash`,
    `"bash"`, `b"as"h`, `2>&1 bash` and `|& bash` all resolve to their sink binary instead of
    returning a decoy token. `sudo -n /usr/bin/python3 -c …` → `python3`."""
    for raw in seg.strip().split():
        t = raw.replace("'", "").replace('"', "").replace("\\", "")  # b"as"h / "bash" / b\ash → bash
        low = t.lower()
        if (not t
                or t in _SEG_STRAY_OPS
                or low in _SEG_WRAPPERS
                or t.startswith("-")                 # a flag
                or _ENV_ASSIGN_RE.match(t)           # VAR=val
                or _DURATION_RE.match(t)             # a wrapper's 5 / 5s / 1.5h
                or _REDIR_RE.match(t)):              # 2>&1, >f, <f
            continue
        return low.rsplit("/", 1)[-1]
    return ""


_VERSION_SUFFIX_RE = re.compile(r"[-.]?\d[\d.\-]*$")   # python3.11 / php8.2 / node20 → base name


def _is_sink_binary(binary: str) -> bool:
    """True if `binary` (already lowercased + path-stripped) is an interpreter/shell sink.
    Matches version-suffixed real names too — python3.11, php8.2, perl5.36, node20 all
    normalize to a base that is in _SINK_BINS — so a versioned interpreter can't slip the
    pipe-into-shell guard (audit S1 follow-up)."""
    # A downstream binary that is an unexpanded shell variable or positional ($SHELL, ${SHELL},
    # $0) could expand to ANY interpreter when the line runs — it can't be statically cleared, so
    # block a pipe into it conservatively (closes the `… | $SHELL` bypass of the S1 sink guard).
    if binary.startswith("$"):
        return True
    if binary in _SINK_BINS:
        return True
    base = _VERSION_SUFFIX_RE.sub("", binary)
    return bool(base) and base in _SINK_BINS


def _is_safe_pipe_filter(binary: str) -> bool:
    """True only for a known read-only text filter safe to appear as a DOWNSTREAM pipe stage
    (audit H1). An empty binary (unparseable segment), an unexpanded shell variable/positional
    (`$SHELL`, could expand to anything), or any binary not on the allowlist is UNSAFE — a
    conservative allowlist is the only sound guard against the open set of destructive writers/
    executors a Tier-1 tool's output could be piped into (dd, tee, shred, xargs, rm, mkfs, …)."""
    if not binary or binary.startswith("$"):
        return False
    return binary in _SAFE_PIPE_FILTERS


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
    # Downstream pipe containment: a single `|` is allowed only when it feeds a read-only text
    # filter (grep/sort/cut/…). A pipe into an interpreter sink (audit S1) runs target output as
    # code; a pipe into a destructive writer/executor (audit H1: dd/tee/shred/xargs/rm/mkfs/…)
    # lets a Tier-1 tool's output drive a destructive local action unattended. Both are blocked
    # via the safe-filter ALLOWLIST — a denylist can't enumerate every dangerous downstream binary.
    segs = _split_pipeline(cmd)
    for seg in segs[1:]:                                            # only DOWNSTREAM segments
        b = _segment_binary(seg)
        if _is_sink_binary(b):
            return (f"piping into an interpreter (`{b}`) is not allowed — a pipe into a "
                    f"shell/interpreter can execute target-controlled output as code; "
                    f"run one command per step")
        if not _is_safe_pipe_filter(b):
            return (f"piping into `{b or '?'}` is not allowed — only read-only text filters "
                    f"(grep, sort, uniq, cut, head, tail, wc, …) may follow a pipe; a writer or "
                    f"executor (tee, dd, xargs, rm, and awk/sed which can run shell or write "
                    f"files) can destroy data or run code with target-controlled output; run "
                    f"one command per step")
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


def check_scope(command: str, scope_json: dict, *, unattended: bool = False) -> ScopeResult:
    """Gate a command against authorized scope. Returns ScopeResult with allowed=False if any target is out of scope.

    `unattended` (keyword-only, default False) is accepted for the autopilot call site. A
    command with NO identifiable network target is a local/agent op (extract_targets finds no
    host to gate) and is allowed in BOTH modes — the unattended defence against a hijacked
    autopilot emitting a destructive local command is the tier gate (an unknown binary is
    Tier 2 → confirm) plus command-chaining containment, not a blanket no-target block, which
    would stall the autopilot on every legitimate local step (audit S8: reconsidered)."""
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
        # Deny-wins: a denied target is blocked even if it sits under an in-scope suffix/CIDR.
        # Closes the command-gate deny-list blind spot (the funnel honored deny; this didn't).
        if _is_denied(target, scope):
            blocked.append(target)
            continue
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

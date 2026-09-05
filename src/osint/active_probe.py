"""Active-scan analyzers for src/osint/active.py — kept here to hold active.py
under the file-size limit and to make each analyzer unit-testable in isolation.

Everything is read-only intelligence extraction:
- nmap service/version parsing (real -sV vs. a 256-byte banner grab)
- TLS certificate inspection (expiry, weak protocol, SAN → free subdomains)
- security-header analysis (from headers we already fetch — zero new requests)
- registrable-domain scope check for redirect gating
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import re
import shutil
import socket
import ssl
from datetime import datetime, timezone
from typing import Mapping, Optional
from xml.etree import ElementTree as ET

from src.osint import audit_exec

log = logging.getLogger(__name__)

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


# ── security headers (from an already-fetched response) ─────────────────────

# name → (human label, optional required-value substring)
_SEC_HEADERS: list[tuple[str, str, str]] = [
    ("strict-transport-security", "HSTS", ""),
    ("content-security-policy", "Content-Security-Policy", ""),
    ("x-frame-options", "X-Frame-Options", ""),
    ("x-content-type-options", "X-Content-Type-Options", "nosniff"),
    ("referrer-policy", "Referrer-Policy", ""),
    ("permissions-policy", "Permissions-Policy", ""),
]


def analyze_security_headers(headers: Mapping[str, str],
                             cookies: Optional[list[str]] = None) -> dict:
    """Grade the response's security headers and cookie flags. Pure — no requests.

    Returns {present:{label:value}, missing:[label], weak:[note], cookie_issues:[note],
             cors:str|None, grade:'A'..'F'}."""
    low = {str(k).lower(): str(v) for k, v in dict(headers).items()}
    present: dict[str, str] = {}
    missing: list[str] = []
    weak: list[str] = []

    for name, label, required in _SEC_HEADERS:
        if name in low:
            val = low[name]
            present[label] = val[:200]
            if required and required.lower() not in val.lower():
                weak.append(f"{label} is '{val[:60]}' (expected '{required}')")
        else:
            missing.append(label)

    # A permissive HSTS with a tiny/zero max-age is effectively absent.
    hsts = low.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts)
    if hsts and m and int(m.group(1)) < 86400:
        weak.append(f"HSTS max-age is low ({m.group(1)}s)")

    cors = low.get("access-control-allow-origin")
    if cors == "*":
        weak.append("CORS Access-Control-Allow-Origin is '*' (any origin)")

    cookie_issues: list[str] = []
    for raw in (cookies or []):
        name = raw.split("=", 1)[0].strip()
        flags = raw.lower()
        missing_flags = [f for f in ("secure", "httponly") if f not in flags]
        if "samesite" not in flags:
            missing_flags.append("samesite")
        if missing_flags:
            cookie_issues.append(f"cookie '{name}' missing: {', '.join(missing_flags)}")

    # Simple grade: start at A, drop a step per missing core header (capped at F).
    core_missing = sum(1 for lbl in ("HSTS", "Content-Security-Policy",
                                     "X-Frame-Options", "X-Content-Type-Options")
                       if lbl in missing)
    grade = "ABCDF"[min(core_missing, 4)]
    return {"present": present, "missing": missing, "weak": weak,
            "cookie_issues": cookie_issues, "cors": cors, "grade": grade}


# ── TLS / certificate inspection ────────────────────────────────────────────

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def summarize_cert(cert, protocol: str = "", cipher: Optional[tuple] = None) -> dict:
    """Structured summary of an x509 certificate + the negotiated TLS parameters.

    Split out from the socket code so it's testable with a generated cert."""
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    def _cn(name) -> str:
        try:
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return attrs[0].value if attrs else ""
        except Exception:
            return ""

    def _org(name) -> str:
        try:
            attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            return attrs[0].value if attrs else ""
        except Exception:
            return ""

    # cryptography >= 42 exposes tz-aware *_utc; fall back for older builds.
    not_before = getattr(cert, "not_valid_before_utc", None) or \
        cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or \
        cert.not_valid_after.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        pass

    try:
        sig_algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    except Exception:
        sig_algo = ""

    issues: list[str] = []
    if days_left < 0:
        issues.append(f"certificate expired {abs(days_left)} days ago")
    elif days_left < 30:
        issues.append(f"certificate expires in {days_left} days")
    if protocol in _WEAK_PROTOCOLS:
        issues.append(f"weak TLS protocol: {protocol}")
    if sig_algo in ("md5", "sha1"):
        issues.append(f"weak signature algorithm: {sig_algo}")
    if _cn(cert.subject) and _cn(cert.subject) == _cn(cert.issuer) and _org(cert.issuer) == _org(cert.subject):
        issues.append("self-signed certificate")

    return {
        "subject_cn": _cn(cert.subject),
        "issuer_cn": _cn(cert.issuer),
        "issuer_org": _org(cert.issuer),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "expired": days_left < 0,
        "san_hosts": sorted(set(sans)),
        "signature_algorithm": sig_algo,
        "tls_protocol": protocol,
        "cipher": cipher[0] if cipher else "",
        "issues": issues,
    }


def _tls_connect(host: str, port: int, timeout: float):
    """Blocking: open a TLS socket (verification OFF so we still see bad certs) and
    return (der_bytes, protocol, cipher)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            return der, ssock.version(), ssock.cipher()


async def tls_inspect(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Inspect the target's TLS cert + negotiated parameters. Read-only handshake.

    Returns summarize_cert(...) plus the host/port, or {"error": ...} on failure."""
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return {"error": "invalid host"}
    try:
        from cryptography import x509
        loop = asyncio.get_event_loop()
        der, protocol, cipher = await asyncio.wait_for(
            loop.run_in_executor(None, _tls_connect, host, port, timeout),
            timeout=timeout + 2,
        )
        if not der:
            return {"error": "no certificate returned", "host": host, "port": port}
        cert = x509.load_der_x509_certificate(der)
        out = summarize_cert(cert, protocol, cipher)
        out["host"] = host
        out["port"] = port
        return out
    except Exception as exc:
        return {"error": str(exc)[:120], "host": host, "port": port}


# ── nmap service/version detection ──────────────────────────────────────────

def parse_nmap_xml(xml_str: str) -> list[dict]:
    """Parse `nmap -oX -` output into [{port, protocol, state, service, product,
    version, extrainfo, cpe}]. Tolerant of missing fields."""
    out: list[dict] = []
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    for host in root.iter("host"):
        for port in host.iter("port"):
            state_el = port.find("state")
            svc = port.find("service")
            cpes = [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text]
            out.append({
                "port": int(port.get("portid", 0) or 0),
                "protocol": port.get("protocol", "tcp"),
                "state": state_el.get("state", "") if state_el is not None else "",
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                "cpe": cpes,
            })
    return out


async def nmap_service_scan(host: str, ports: list[int],
                            timeout: float = 120.0) -> Optional[list[dict]]:
    """Run `nmap -sV` over `ports` and return parsed open services, or None if nmap
    is unavailable / the host is unsafe / the scan errors — so callers fall back to
    the pure-Python connect scan. Deliberately NOT aggressive: -sV only, no -A, no
    NSE scripts, version-light, capped timing."""
    binary = shutil.which("nmap")
    if not binary:
        return None
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return None
    portspec = ",".join(str(int(p)) for p in ports)
    cmd = [binary, "-sT", "-sV", "-Pn", "-T4", "--version-light",
           "-p", portspec, "-oX", "-", host]
    try:
        out = await audit_exec.run_with_timeout(
            *cmd, timeout=timeout,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except asyncio.TimeoutError:
        log.info("nmap -sV timed out for %s", host)
        return None
    except Exception as exc:
        log.info("nmap -sV failed for %s: %s", host, exc)
        return None
    return parse_nmap_xml(out.decode("utf-8", "replace"))


# Web ports the liveness pre-filter checks — the same set httpx would probe, so a host with
# NONE open is one httpx couldn't have reached anyway (a filtered/closed port to nmap's connect
# scan is filtered/closed to httpx's connect too).
_WEB_ALIVE_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 8081, 9443]

# Stealth profile → nmap timing template. Port scanning is target-facing, so the quieter profiles
# get slower templates. `polite` is the gentlest ACTIVE tier (paranoid/sneaky pre-filter passively
# via InternetDB, so their entries here are only a fallback) and maps to nmap's own "Polite" -T2:
# serialized probes with a ~0.4s inter-probe delay.
_NMAP_TIMING = {"paranoid": "-T1", "sneaky": "-T2", "polite": "-T2",
                "normal": "-T4", "aggressive": "-T5"}


def _parse_nmap_open_hosts(xml_str: str) -> set[str]:
    """IPs with ≥1 OPEN port from a bulk `nmap -oX -` run (multiple <host> elements)."""
    out: set[str] = set()
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        if not any((p.find("state") is not None and p.find("state").get("state") == "open")
                   for p in host.findall("ports/port")):
            continue
        for addr in host.findall("address"):
            if addr.get("addr"):
                out.add(addr.get("addr"))
    return out


async def nmap_web_alive(ips: list[str], *, profile=None,
                         ports: Optional[list[int]] = None,
                         timeout: Optional[float] = None) -> Optional[set[str]]:
    """Fast nmap CONNECT scan over `ips` on web ports; return the set of IPs with ≥1 open port.

    The liveness PRE-FILTER: httpx only needs to probe hosts whose IP has an open web port, so
    the genuinely-TCP-dead cohort is skipped before the expensive HTTP layer. `-sT` (connect) is
    a faithful proxy for 'can httpx connect' — a filtered/closed port to nmap is filtered/closed
    to httpx too — and it catches WAF hosts (their 443 IS open; the WAF only RSTs later at TLS/
    HTTP), so those still pass through to the browser-TLS escalation.

    FAIL-OPEN: returns None when nmap is missing, the scan errors/times out, OR it finds zero
    open hosts across the whole cohort (more likely a blocked scan than a truly all-dead cohort).
    The caller then probes everything, so the pre-filter can NEVER cause a false-negative."""
    binary = shutil.which("nmap")
    ips = [ip for ip in dict.fromkeys(ips) if ip and _SAFE_HOST_RE.match(ip)]
    if not binary or not ips:
        return None
    import os
    import tempfile
    ports = ports or _WEB_ALIVE_PORTS
    timing = _NMAP_TIMING.get(getattr(profile, "name", ""), "-T4")
    portspec = ",".join(str(int(p)) for p in ports)
    timeout = timeout or max(120.0, min(3600.0, len(ips) * 0.25 + 60.0))
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="hann-nmap-", suffix=".txt")
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(ips))
        cmd = [binary, "-sT", "-Pn", "-n", timing, "--open",
               "-p", portspec, "-oX", "-", "-iL", tmp]
        out = await audit_exec.run_with_timeout(
            *cmd, timeout=timeout,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except asyncio.TimeoutError:
        log.warning("nmap web pre-filter timed out after %.0fs over %d IP(s)", timeout, len(ips))
        return None                                    # fail-open
    except Exception as exc:
        log.info("nmap web pre-filter failed: %s", exc)
        return None                                    # fail-open
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    open_hosts = _parse_nmap_open_hosts(out.decode("utf-8", "replace"))
    return open_hosts or None                          # zero-open → fail-open (likely blocked)


# Shodan's keyless InternetDB is fast (~10k req/s) but a big cohort can still trip its 429 line,
# so bound the concurrent lookups. No target contact — this is entirely Shodan-facing.
_INTERNETDB_CONCURRENCY = 20


async def internetdb_web_alive(ips: list[str], *,
                               ports: Optional[list[int]] = None,
                               concurrency: Optional[int] = None) -> Optional[set[str]]:
    """PASSIVE liveness pre-filter — the stealth counterpart to `nmap_web_alive`. Ask Shodan's
    FREE, keyless InternetDB which of `ips` have a web port open, WITHOUT sending the target a
    single packet. On stealthy profiles a multi-port nmap fan-out is a classic IDS/port-scan
    signature, so we consult Shodan's passive scan data instead of scanning.

    Returns the set of IPs to KEEP (probe with httpx):
      • InternetDB shows an open WEB port                → keep (confident probe)
      • InternetDB has NO record (404) or the lookup errored → keep (UNKNOWN — *absence of data
        is not death*: scanner-blocking / brand-new hosts are exactly the ones InternetDB misses)
      • InternetDB KNOWS the host but shows no web port  → DROP (silent dead-skip)

    FAIL-OPEN: returns None (⇒ the caller probes everything) when no lookup gave a decisive
    answer, when nothing would be dropped, or when EVERY host would be dropped (more likely a
    rate-limited/blocked sweep than a truly all-dead cohort) — so the pre-filter can never cause
    a false-negative."""
    from src.osint.passive import internetdb_host
    ips = [ip for ip in dict.fromkeys(ips) if ip and _SAFE_HOST_RE.match(ip)]
    if not ips:
        return None
    web = {int(p) for p in (ports or _WEB_ALIVE_PORTS)}
    sem = asyncio.Semaphore(concurrency or _INTERNETDB_CONCURRENCY)

    async def _lookup(ip: str):
        async with sem:
            try:
                return ip, await internetdb_host(ip)
            except Exception as exc:
                return ip, {"error": str(exc)[:120]}

    results = await asyncio.gather(*[_lookup(ip) for ip in ips])
    keep: set[str] = set()
    decisive = False                                   # got ≥1 real 200/404 answer from InternetDB
    for ip, rec in results:
        if not isinstance(rec, dict) or rec.get("error"):
            keep.add(ip)                               # our lookup failed → unknown → probe
            continue
        decisive = True
        if rec.get("note"):                            # 404 / no record → unknown → probe
            keep.add(ip)
        elif set(rec.get("ports") or []) & web:        # a web port is open → probe
            keep.add(ip)
        # else: Shodan knows this host and it has no web port → drop (omit from keep)
    if not decisive or not keep or keep == set(ips):
        return None                                    # no signal / nothing (or all) dropped → fail-open
    return keep


# ── two-phase deep port scan (the loud PORTS stage, per selected host) ──────────────────────

# Curated TCP discovery ports: Lee Baird's discover CUSTOM profile + modern infra/container/MQ/AD
# additions (Docker-TLS, etcd, kubelet, k8s-api, ActiveMQ, RabbitMQ, Kafka, Consul, AD-GC, WinRM-
# HTTPS, Kibana, Elasticsearch, Mongo-shard, alt-web/HTTPS). Explicit list (not --top-ports) so the
# niche high-value ports are guaranteed covered.
_DEEP_TCP_PORTS = (
    "1-1040,1050,1080,1099,1158,1344,1352,1414,1433,1521,1720,1723,1883,1911,1962,2049,2202,2375,"
    "2628,2947,3000,3031,3050,3260,3306,3310,3389,3500,3632,4242,4369,4786,5000,5019,5060,5094,"
    "5432,5560,5631,5632,5666,5672,5850,5900,5920,5984,5985,6000,6001,6002,6003,6004,6005,6633,"
    "6653,6379,6666,7210,7634,7777,8000,8009,8080,8081,8091,8140,8222,8332,8333,8400,8443,8834,"
    "9000,9084,9100,9160,9600,9998,9999,10000,10443,10809,11211,12000,12345,13364,19150,20256,"
    "27017,28784,30718,35871,37777,46824,49152,50000,50030,50060,50070,50075,50090,60010,60030,"
    "2376,2379,2380,3268,3269,5601,5986,6443,7001,7002,8090,8161,8500,8888,9092,9200,9300,9443,"
    "10250,15672,27018,61616"
)

# Curated UDP discovery ports: discover's UDP profile + rpcbind / IPsec-NAT-T / SIP / L2TP. Kept
# SMALL on purpose — UDP scanning is slow (per-port timeouts + ICMP rate-limiting), so a top-1000
# UDP sweep is infeasible at the stealth pacing.
_DEEP_UDP_PORTS = (
    "53,67,69,111,123,137,161,407,500,523,623,1434,1604,1701,1900,2302,2362,3478,3671,4500,4800,"
    "5060,5353,5683,6481,17185,31337,34964,44818,47808"
)

# Per-profile nmap pacing for the loud PORTS stage. --max-parallelism is pinned to 1 (fully serial)
# on EVERY profile — the profile scales only the timing template + the packet-rate cap (0 = uncapped).
_PORTS_PACE = {
    "paranoid":   ("-T1", 1),
    "sneaky":     ("-T2", 5),
    "polite":     ("-T2", 20),
    "normal":     ("-T4", 0),
    "aggressive": ("-T5", 0),
}

# NSE selection for phase 2: enumeration (default) + non-intrusive vuln detection (safe∩vuln).
_DEEP_NSE = "default or (safe and vuln)"

# Ceilings per invocation (a safety cap, not the expected runtime). UDP + the deep pass are slow.
_DEEP_TIMEOUTS = {"tcp": 1200.0, "udp": 2400.0, "deep": 3600.0}

_SUDO_FAIL_SIGNS = ("incorrect password", "sorry, try again", "a password is required",
                    "no password was provided", "authentication failure")


def ports_pace_flags(profile) -> list[str]:
    """nmap pacing flags for `profile`: profile-scaled timing + rate, parallelism pinned to 1."""
    timing, rate = _PORTS_PACE.get(getattr(profile, "name", ""), ("-T2", 20))
    flags = [timing, "--max-parallelism", "1"]
    if rate > 0:
        flags += ["--max-rate", str(rate)]
    return flags


async def _run_nmap_xml(argv: list[str], *, sudo_password: Optional[str],
                        timeout: float) -> Optional[str]:
    """Run one nmap invocation and return its XML stdout, or None on error/timeout.

    When `sudo_password` is supplied the command runs privileged via `sudo -S -p ''` with the
    password fed over STDIN — never on the command line. On a sudo auth failure the cached
    credential is cleared so the caller re-prompts."""
    binary = shutil.which("nmap")
    if not binary:
        return None
    cmd = [binary] + argv[1:]
    stdin_data = None
    if sudo_password:
        cmd = ["sudo", "-S", "-p", ""] + cmd
        stdin_data = (sudo_password + "\n").encode()
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE if stdin_data else None,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(input=stdin_data), timeout=timeout)
    except asyncio.TimeoutError:
        log.warning("nmap deep scan timed out after %.0fs", timeout)
        return None
    except Exception as exc:
        log.info("nmap deep scan failed: %s", exc)
        return None
    finally:
        # Never orphan nmap (it may run privileged via sudo) on ANY exit path — the
        # timeout above, an operator Halt / client disconnect (CancelledError, a
        # BaseException the excepts don't catch), or any other error. Kill synchronously
        # then reap so no zombie / leaked scan is left behind.
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
            with contextlib.suppress(Exception):
                await proc.wait()
    if sudo_password and err:
        low = err.decode("utf-8", "replace").lower()
        if any(sig in low for sig in _SUDO_FAIL_SIGNS):
            from src.safeguards import sudo_session
            sudo_session.clear()                       # bad password → drop the cache, re-prompt
            return None
    return out.decode("utf-8", "replace")


def _parse_open_by_proto(xml_str: str) -> dict[str, list[int]]:
    """{'tcp': [...], 'udp': [...]} — open ports per protocol from a single-host nmap XML."""
    out: dict[str, list[int]] = {"tcp": [], "udp": []}
    for p in parse_nmap_xml(xml_str):
        if p.get("state") == "open" and p.get("protocol") in out and p.get("port"):
            out[p["protocol"]].append(p["port"])
    return {k: sorted(set(v)) for k, v in out.items()}


def parse_nmap_deep(xml_str: str) -> dict:
    """Parse a phase-2 nmap XML: open services (with per-port NSE script output), host-level
    scripts, and the OS guess. Returns {open_ports:[...], os:str, host_scripts:[...]}."""
    out: dict = {"open_ports": [], "os": "", "host_scripts": []}
    try:
        root = _safe_fromstring(xml_str)
    except ET.ParseError:
        return out
    host = root.find("host")
    if host is None:
        return out
    osmatch = host.find("os/osmatch")
    if osmatch is not None and osmatch.get("name"):
        out["os"] = osmatch.get("name", "")
    for port in host.findall("ports/port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = port.find("service")
        cpes = [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text]
        scripts = [{"id": s.get("id", ""), "output": (s.get("output", "") or "").strip()[:2000]}
                   for s in port.findall("script") if s.get("id")]
        out["open_ports"].append({
            "port": int(port.get("portid", 0) or 0),
            "proto": port.get("protocol", "tcp"),
            "service": svc.get("name", "") if svc is not None else "",
            "product": svc.get("product", "") if svc is not None else "",
            "version": svc.get("version", "") if svc is not None else "",
            "cpe": cpes,
            "scripts": scripts,
        })
    out["open_ports"].sort(key=lambda p: (p["proto"], p["port"]))
    out["host_scripts"] = [{"id": s.get("id", ""), "output": (s.get("output", "") or "").strip()[:2000]}
                           for s in host.findall("hostscript/script") if s.get("id")]
    return out


async def nmap_deep_scan(host: str, *, profile=None, tcp: bool = True, udp: bool = False,
                         sudo_password: Optional[str] = None, ua: str = "",
                         tcp_ports: Optional[str] = None,
                         udp_ports: Optional[str] = None) -> dict:
    """Two-phase privileged deep scan of ONE selected host — the loud PORTS stage.

    Phase 1 discovers open ports cheaply (SYN for TCP over the curated list, `-sU` for the curated
    UDP set); phase 2 runs `-sV -O` + the `default or (safe and vuln)` NSE scripts ONLY on the ports
    found open. Every invocation is `--max-parallelism 1` (serial), profile-paced, and privileged via
    `sudo -S` (password over stdin). `ua` sets the HTTP scripts' User-Agent (rotated by the caller).
    Returns {open_ports, os, host_scripts, method, scanned}. method='sudo_failed' when the sudo
    credential was rejected (cache cleared) so the caller can re-prompt."""
    from src.safeguards import sudo_session
    host = (host or "").strip()
    if not host or not _SAFE_HOST_RE.match(host):
        return {"open_ports": [], "method": "skipped", "error": "invalid host"}
    if not shutil.which("nmap"):
        return {"open_ports": [], "method": "unavailable", "error": "nmap not installed"}
    pace = ports_pace_flags(profile)
    tcp_ports = tcp_ports or _DEEP_TCP_PORTS
    udp_ports = udp_ports or _DEEP_UDP_PORTS
    open_by_proto: dict[str, list[int]] = {"tcp": [], "udp": []}

    # ── phase 1: discovery (SYN for TCP, -sU for UDP) ─────────────────────────────────────────
    if tcp:
        xml = await _run_nmap_xml(
            ["nmap", "-sS", "-n", "-Pn", *pace, "--max-retries", "1", "--open",
             "--stats-every", "15s", "-p", tcp_ports, host, "-oX", "-"],
            sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["tcp"])
        if xml is None and not sudo_session.is_active():
            return {"open_ports": [], "method": "sudo_failed"}
        if xml:
            open_by_proto["tcp"] = _parse_open_by_proto(xml)["tcp"]
    if udp:
        xml = await _run_nmap_xml(
            ["nmap", "-sU", "-n", "-Pn", *pace, "--max-retries", "1", "--open",
             "--stats-every", "15s", "-p", udp_ports, host, "-oX", "-"],
            sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["udp"])
        if xml is None and not sudo_session.is_active():
            return {"open_ports": [], "method": "sudo_failed"}
        if xml:
            open_by_proto["udp"] = _parse_open_by_proto(xml)["udp"]

    if not (open_by_proto["tcp"] or open_by_proto["udp"]):
        return {"open_ports": [], "os": "", "host_scripts": [], "method": "nmap",
                "scanned": {"tcp": tcp, "udp": udp}}

    # ── phase 2: deep scan (-sV -O + NSE) on ONLY the open ports ──────────────────────────────
    scan_types: list[str] = []
    portspec_parts: list[str] = []
    if open_by_proto["tcp"]:
        scan_types.append("-sT")
        portspec_parts.append("T:" + ",".join(str(p) for p in open_by_proto["tcp"]))
    if open_by_proto["udp"]:
        scan_types.append("-sU")
        portspec_parts.append("U:" + ",".join(str(p) for p in open_by_proto["udp"]))
    argv = ["nmap", *scan_types, "-n", "-Pn", *pace, "--max-retries", "1", "--stats-every", "15s",
            "-p", ",".join(portspec_parts), "-sV", "-O", "--script", _DEEP_NSE]
    if ua:
        argv += ["--script-args", f"http.useragent={ua}"]
    argv += [host, "-oX", "-"]
    xml = await _run_nmap_xml(argv, sudo_password=sudo_password, timeout=_DEEP_TIMEOUTS["deep"])
    if xml is None and not sudo_session.is_active():
        return {"open_ports": [], "method": "sudo_failed"}
    result = parse_nmap_deep(xml) if xml else {"open_ports": [], "os": "", "host_scripts": []}
    if not result["open_ports"]:                       # phase 2 failed → report the bare open ports
        result["open_ports"] = [{"port": p, "proto": proto, "service": "", "scripts": []}
                                for proto in ("tcp", "udp") for p in open_by_proto[proto]]
    result["method"] = "nmap"
    result["scanned"] = {"tcp": tcp, "udp": udp}
    return result

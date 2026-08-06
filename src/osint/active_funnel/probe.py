"""Single batched httpx probe — the funnel's "one contact, maximum signal" core.

Instead of contacting each host several times (a python liveness GET, then a fingerprint
GET + TLS handshake, then a per-host httpx tech subprocess), one batched `httpx-toolkit`
pass over the WHOLE alive cohort returns status, title, server, tech, TLS, CDN/WAF,
favicon hash, JARM, resolved IP and the redirect target in a single concurrent run — paced
by the stealth profile's flags. Fewer origin touches = faster AND quieter, and the favicon
hash / JARM it yields for free are what host-identity de-duplication (a later slice) needs.

Best-effort: if `httpx-toolkit` isn't installed the caller falls back to the per-host python
probe, so nothing here is load-bearing for correctness — only for efficiency. The JSON
parsing guards every field because httpx's output shape varies with version and flags.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import subprocess
from datetime import datetime, timezone
from typing import Callable, Optional

from src.osint.active_funnel.tech_detect import _resolve_binary
from src.osint import audit_exec

log = logging.getLogger(__name__)

# Does this httpx binary support emitting response headers in JSON? Cached per binary path.
# None (not yet probed) vs "" (probed, unsupported) vs a flag string (probed, supported).
_RESP_HEADER_FLAG: dict[str, str] = {}


def _response_header_flag(binary: str, *, help_text: Optional[Callable[[], str]] = None) -> str:
    """The httpx flag that adds response headers to the JSON output, or "" if this binary
    doesn't support it. Detected by reading the binary's own `-h` help — never guessed —
    because an UNSUPPORTED flag makes httpx exit empty, which the funnel would misread as
    'all hosts dead'. Result cached per binary; `help_text` is injectable for tests."""
    if binary in _RESP_HEADER_FLAG:
        return _RESP_HEADER_FLAG[binary]
    text = ""
    try:
        if help_text is not None:
            text = help_text()
        else:
            p = subprocess.run([binary, "-h"], capture_output=True, text=True, timeout=5)
            text = (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError):
        text = ""
    flag = "-include-response-header" if "include-response-header" in text else ""
    _RESP_HEADER_FLAG[binary] = flag
    return flag

# Flags are SPLIT so liveness stays a cheap one-round-trip decision that enrichment can't
# stall (the batched-probe timeout came from `-jarm` ≈10 TLS handshakes + `-favicon` extra
# fetch amplifying per-host work ~12× while the timeout formula assumed 1 req/host).
_BASE_FLAGS = ["-json", "-silent", "-no-color", "-disable-update-check"]

# Per-request httpx timeout (seconds). Explicit + tight so a DEAD/filtered host fails fast
# instead of hanging on httpx's larger default — this is the dominant cost of a re-run over a
# mostly-dead cohort. Also feeds the batch-timeout math in stages._probe_pacing, so keep them
# in sync. A slow-but-alive host the batch drops here still gets a second, longer chance in the
# per-host browser-TLS escalation, so a tight value here doesn't cost real hosts.
_LIVENESS_REQ_TIMEOUT = 7

# LIVENESS: is this host a live web server? `-no-fallback` probes BOTH http AND https
# (httpx defaults to https-first, the #1 http-only false-negative); `-retries 1` rides out a
# single dropped SYN/handshake (the httpx CLI default is 0). Retries were 2, but `-no-fallback`
# already doubles the request count and a 2nd retry mostly just punishes dead hosts — on a
# slow profile (sneaky = 90 req/min) that amplification blew the batch timeout. 1 retry keeps
# ~all of the transient-drop protection at half the cost. Any HTTP status counts as alive
# downstream, so no `-mc` filter — httpx already emits every host that returned any response.
_LIVENESS_FLAGS = _BASE_FLAGS + [
    "-status-code", "-title", "-web-server", "-location",
    "-follow-redirects", "-no-fallback", "-retries", "1",
    "-timeout", str(_LIVENESS_REQ_TIMEOUT),
]

# ENRICH: the heavy identity/TLS/tech signals, run as a SEPARATE batched pass over the
# already-alive cohort (fewer hosts, off the liveness timeout path). `-tls-grab`/`-favicon`/
# `-jarm` feed dedup + scoring + export; `-tech-detect` unions with gowitness.
_ENRICH_FLAGS = _BASE_FLAGS + [
    "-status-code", "-title", "-web-server", "-tech-detect", "-tls-grab",
    "-favicon", "-jarm", "-cdn", "-location", "-follow-redirects",
]

# Back-compat alias: the pre-split combined set (older imports/tests reference this name).
_PROBE_FLAGS = _ENRICH_FLAGS
_TIMEOUT = 300.0

# Scheme-pinned wide web-port set for the LIVENESS probe. A host whose only web app listens on a
# non-default port (e.g. :8080) is the #1 false-"dead" — httpx's default 80/443 never sees it. The
# pairs are scheme-pinned (httpx #2162: a bare `-ports 8080` probes it as HTTPS) so each port is
# tried with the right scheme. Auto-narrowed to 80/443 on the stealthy profiles (wide = louder).
_WIDE_LIVENESS_PORTS = ("http:80,https:443,http:8080,https:8443,http:8000,http:8888,"
                        "http:3000,http:5000,http:8081,https:9443")
_NARROW_LIVENESS_PORTS = "http:80,https:443"


def liveness_ports(profile) -> str:
    """The scheme-pinned `-ports` value for the liveness pass under `profile`: the wide set,
    narrowed to 80/443 on the stealthy profiles (paranoid/sneaky). profile None → wide."""
    from src.osint.active_funnel.governor import STEALTHY_PROFILES
    return _NARROW_LIVENESS_PORTS if getattr(profile, "name", "") in STEALTHY_PROFILES \
        else _WIDE_LIVENESS_PORTS


def liveness_ports_flag(profile) -> list[str]:
    """`-ports <scheme:port,...>` httpx flag for the liveness pass (see liveness_ports)."""
    return ["-ports", liveness_ports(profile)]


def _host_of(url: str) -> str:
    u = (url or "").strip().lower().rstrip(".")
    if u.startswith("http"):
        u = u.split("//", 1)[-1]
    return u.split("/")[0].split("?")[0].split(":")[0]


def _tech_names(raw) -> list[str]:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out = []
    for t in raw:
        name = t.get("value") or t.get("name") if isinstance(t, dict) else t
        if name:
            out.append(str(name))
    return out


# httpx TLS version strings → the exact weak-protocol labels the EASM scorer flags.
_WEAK_TLS = {"tls10": "TLSv1", "tls1.0": "TLSv1", "tlsv1": "TLSv1", "tlsv1.0": "TLSv1",
             "tls11": "TLSv1.1", "tls1.1": "TLSv1.1", "tlsv1.1": "TLSv1.1"}


def _tls_signals(tls) -> dict:
    """Derive the score-relevant TLS flags (expired / self_signed / protocol) from httpx's
    tls object. Field names vary by version, so probe defensively; empty when unknown."""
    if not isinstance(tls, dict):
        return {}
    out: dict = {}
    proto = str(tls.get("tls_version") or tls.get("version") or "").lower().replace(" ", "")
    if proto in _WEAK_TLS:
        out["protocol"] = _WEAK_TLS[proto]          # scorer penalizes TLSv1 / TLSv1.1
    elif proto:
        out["protocol"] = proto.upper()
    not_after = tls.get("not_after") or tls.get("notafter")
    if not_after:
        try:
            exp = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            out["expired"] = exp < datetime.now(timezone.utc)
        except (ValueError, TypeError):
            pass
    subj = (tls.get("subject_cn") or "").strip().lower()
    issuer = (tls.get("issuer_cn") or "").strip().lower()
    if subj and issuer and subj == issuer:
        out["self_signed"] = True
    return out


def _header_signals(o: dict) -> dict:
    """Header/cookie inputs for product fingerprinting, IF the probe emitted response headers.
    httpx only includes them when run with `-include-response-header` (`-irh`); the JSON shape
    varies by version, so probe several field names and stay silent when absent. Cookie NAMES
    only (never token values); Set-Cookie dropped from the kept headers. Returns {} when no
    headers are present, so this is a no-op until the flag is added to `_PROBE_FLAGS`."""
    hdr = (o.get("header") or o.get("response_header")
           or o.get("response_headers") or o.get("headers"))
    if not isinstance(hdr, dict) or not hdr:
        return {}
    from src.webscan.fingerprint import cookie_names_from_set_cookie
    lower = {str(k).lower(): v for k, v in hdr.items()}
    set_cookie = lower.get("set-cookie") or lower.get("set_cookie") or ""
    if isinstance(set_cookie, list):
        set_cookie = ", ".join(str(c) for c in set_cookie)
    out: dict = {}
    names = cookie_names_from_set_cookie(str(set_cookie))
    if names:
        out["cookie_names"] = names
    kept = {k: str(v)[:200] for k, v in lower.items() if k not in ("set-cookie", "set_cookie")}
    if kept:
        out["resp_headers"] = kept
    return out


def _port_of(o: dict) -> int:
    """Responding port from an httpx JSON object — explicit `port` field, else parsed from the
    URL, else the scheme default (443 https / 80 http)."""
    p = o.get("port")
    if p:
        try:
            return int(p)
        except (TypeError, ValueError):
            pass
    m = re.search(r"://[^/:]+:(\d+)", str(o.get("url") or ""))
    if m:
        return int(m.group(1))
    return 443 if str(o.get("scheme") or "").lower() == "https" else 80


def _port_rank(scheme: str, port: int) -> tuple:
    """Primary-port selection order (lower = better): https before http, a scheme-default port
    (443/80) before a non-default one, then the lower port number."""
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return (0 if scheme == "https" else 1, 0 if default else 1, port)


# Display-light per-port summary kept on the primary rec's `ports` list (one row per responding
# web port). The heavy identity fields (tls/jarm/favicon/tech) stay only on the primary.
_PORT_SUMMARY_KEYS = ("port", "scheme", "http_status", "title", "server", "technologies", "final_url")


def parse_probe_json(text: str) -> dict[str, dict]:
    """Parse httpx JSONL into {host: primary_fields} the funnel node model consumes. With the
    wide `-ports` liveness set httpx emits one line per responding host:port; we group them by
    host, pick a PRIMARY (prefer https:443 → http:80 → lowest port) whose fields populate the
    node's top-level scheme/status/title/server (backward-compatible), and attach the full set of
    responding ports as `primary["ports"]` (host-node + port-children model). Every key guarded
    because presence varies with the requested flags."""
    by_host: dict[str, list[dict]] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except (ValueError, TypeError):
            continue
        host = _host_of(o.get("input") or o.get("url") or "") or str(o.get("host") or "")
        if not host:
            continue
        ips = o.get("a") or []
        h = o.get("hash")
        fav = o.get("favicon") or o.get("favicon_hash") or ""
        if not fav and isinstance(h, dict):
            fav = h.get("favicon") or h.get("favicon_mmh3") or ""
        rec = {
            "http_status": o.get("status_code"),
            "scheme": o.get("scheme") or "https",
            "port": _port_of(o),
            "title": o.get("title") or "",
            "server": o.get("webserver") or "",
            "technologies": _tech_names(o.get("tech") or o.get("technologies")),
            "ip": (ips[0] if isinstance(ips, list) and ips else o.get("host") or ""),
            "final_url": o.get("location") or o.get("url") or "",
            "cdn": bool(o.get("cdn")),
            "cdn_name": o.get("cdn_name") or "",
            "favicon_hash": str(fav) if fav else "",
            "jarm": o.get("jarm") or "",
            "tls": _tls_signals(o.get("tls")),
            **_header_signals(o),
        }
        # Drop empties so a re-probe never overwrites good data with blanks; mark _probed
        # so Fingerprint knows it can score from this data without a fresh network contact.
        clean = {k: v for k, v in rec.items() if v not in (None, "", [], {})}
        clean["port"] = rec["port"]                   # keep even the (never-empty) default port
        clean["_probed"] = True
        by_host.setdefault(host, []).append(clean)

    out: dict[str, dict] = {}
    for host, recs in by_host.items():
        recs.sort(key=lambda r: _port_rank(r.get("scheme", "https"), r.get("port", 0)))
        primary = dict(recs[0])
        # Every responding port as a light summary (drives the per-port sub-rows + scans).
        primary["ports"] = [{k: r[k] for k in _PORT_SUMMARY_KEYS if k in r} for r in recs]
        out[host] = primary
    return out


_BROWSER_FLAGS: Optional[list[str]] = None


def _browser_header_flags() -> list[str]:
    """httpx-toolkit `-H` flags giving the batched probe a coherent browser fingerprint.
    One fixed Chrome/Windows persona covers the whole batch (per-host rotation isn't
    possible in a single call). Accept-Encoding is left to the tool to negotiate."""
    global _BROWSER_FLAGS
    if _BROWSER_FLAGS is None:
        from src.osint.http_client import browser_headers, USER_AGENTS
        hdrs = browser_headers(ua=USER_AGENTS[0])
        hdrs.pop("Accept-Encoding", None)
        flags: list[str] = []
        for k, v in hdrs.items():
            flags += ["-H", f"{k}: {v}"]
        _BROWSER_FLAGS = flags
    return _BROWSER_FLAGS


def httpx_available() -> bool:
    """Whether the fast batched ProjectDiscovery httpx binary is installed. When it
    isn't, liveness/fingerprint fall back to the slow per-host python probe, so the
    caller warns the operator instead of silently crawling."""
    return _resolve_binary() is not None


async def probe_hosts_result(urls: list[str], *, base_flags: Optional[list[str]] = None,
                             extra_flags: Optional[list[str]] = None, want_headers: bool = False,
                             timeout: float = _TIMEOUT) -> tuple[dict[str, dict], bool, str]:
    """Run one batched httpx probe and report the results, whether it completed, and WHY it
    didn't when it failed. `base_flags` selects the pass: `_LIVENESS_FLAGS` (default — cheap
    alive check) or `_ENRICH_FLAGS` (heavy identity/TLS/tech). `want_headers` adds response-
    header capture (enrichment only). `reason` is "" on a clean run, "timeout" when the run
    exceeded `timeout`, or "error: <detail>" on an OSError — surfaced (and logged) so the
    funnel can tell the operator which happened. `ran` is True only on a clean run; when False
    the caller must verify per-host (an empty result there means 'unknown', not 'all dead')."""
    base_flags = base_flags if base_flags is not None else _LIVENESS_FLAGS
    binary = _resolve_binary()
    urls = [u for u in dict.fromkeys(urls) if u]
    if not binary or not urls:
        return {}, False, ""
    # Add response-header capture ONLY when enriching AND this binary supports it (enables
    # header/cookie product fingerprinting). Capability-gated so an older httpx never gets an
    # unknown flag; skipped on the liveness pass, which doesn't need headers.
    header_flags: list[str] = []
    if want_headers:
        rh_flag = await asyncio.to_thread(_response_header_flag, binary)
        header_flags = [rh_flag] if rh_flag else []
    cmd = [binary, *base_flags, *header_flags, *_browser_header_flags(), *(extra_flags or [])]
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        out_bytes, _ = await asyncio.wait_for(
            proc.communicate(input="\n".join(urls).encode()), timeout=timeout)
    except asyncio.TimeoutError:
        _kill(proc)
        log.warning("batched httpx probe timed out after %.0fs over %d host(s)", timeout, len(urls))
        return {}, False, "timeout"
    except OSError as exc:
        _kill(proc)
        log.warning("batched httpx probe errored: %s", exc)
        return {}, False, f"error: {exc}"
    return parse_probe_json(out_bytes.decode("utf-8", "replace")), True, ""


def _kill(proc) -> None:
    if proc and proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def probe_hosts(urls: list[str], *, extra_flags: Optional[list[str]] = None,
                      timeout: float = _TIMEOUT) -> dict[str, dict]:
    """Run one batched httpx probe over `urls`; return {host: fields}. Empty when httpx is
    absent or errors (back-compat wrapper; see probe_hosts_result for the ran flag)."""
    probed, _ran, _reason = await probe_hosts_result(urls, extra_flags=extra_flags, timeout=timeout)
    return probed


async def enrich_hosts_result(urls: list[str], *, extra_flags: Optional[list[str]] = None,
                              timeout: float = _TIMEOUT) -> tuple[dict[str, dict], bool, str]:
    """Batched ENRICHMENT probe (heavy TLS/identity/tech flags + response headers) over the
    already-alive cohort. Same return shape as probe_hosts_result. Run at Fingerprint time,
    NOT liveness, so a hung enrichment sub-op can never sink the liveness verdict."""
    return await probe_hosts_result(urls, base_flags=_ENRICH_FLAGS, extra_flags=extra_flags,
                                    want_headers=True, timeout=timeout)

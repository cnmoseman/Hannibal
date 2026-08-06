"""WAF detection — signature + behavioral, reimplemented from leebaird/discover's
dev-waf-detect (MIT) as a native, testable module.

Two independent signals:
  - signature: known WAF fingerprints in response headers / cookies / body
  - behavioral: a benign baseline request vs. an obvious-attack request; a WAF typically
    flips a 200/3xx into a 403/406/429/501/502 when it sees the attack payload.

Tier 1 / fingerprint stage: sends ~2 requests, no exploitation. Invoked by the autopilot
as the console script ``hannibal-wafdetect <url>``.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional
from urllib.parse import urlsplit

from src.osint import http_client

# name -> regex matched (case-insensitive) against combined headers+cookies+body text.
WAF_SIGNATURES: dict[str, str] = {
    "Cloudflare": r"cloudflare|cf-ray|__cfduid|cf-cache-status|cf-request-id",
    "Imperva Incapsula": r"incap_ses|visid_incap|imperva|incapsula|x-iinfo",
    "Akamai": r"akamai|akamaighost|x-akamai",
    "AWS WAF": r"awselb|aws-?waf|x-amzn-(requestid|errortype)|x-amz-cf-",
    "F5 BIG-IP ASM": r"big-?ip|bigipserver|x-waf-event|f5-",
    "Sucuri": r"sucuri|x-sucuri",
    "Barracuda": r"barracuda|barra_counter",
    "ModSecurity": r"mod_?security|x-mod-security",
    "Wordfence": r"wordfence|x-wf-",
    "FortiWeb": r"fortiweb|fortigate|fortinet",
    "Citrix NetScaler": r"netscaler|ns_af=|citrix|x-citrix",
    # Zscaler ZPA Browser Access — clientless ZTNA broker fronting an internal app; the
    # `Server: ZBA/1.0` banner is its tell. A gateway, not a WAF, but a high-value auth edge.
    "Zscaler ZPA (Browser Access)": r"zba/\d|zscaler",
    "DDoS-Guard": r"ddos-guard",
    "StackPath": r"stackpath",
    "Radware AppWall": r"radware|x-sl-compstate",
    "Wallarm": r"wallarm|nginx-wallarm",
    "Reblaze": r"reblaze|rbzid",
    "Azure Front Door / WAF": r"x-azure-ref|azurefd|x-fd-",
}

# Statuses a WAF commonly returns when it blocks an obvious attack.
_BLOCK_STATUSES = {403, 406, 419, 429, 501, 502, 503}
# An obvious-attack query string a WAF should object to (SQLi + XSS).
_ATTACK_QS = "id=1' OR '1'='1&q=<script>alert(1)</script>"
# Headers that make the attack request look like a scanner, to trip the WAF.
_ATTACK_HEADERS = {"User-Agent": "sqlmap/1.7", "X-Forwarded-For": "127.0.0.1"}

# get(url, attack) -> (status, headers, body). Injected so tests skip the network.
Fetch = Callable[[str, bool], Awaitable[tuple[int, dict, str]]]


@dataclass
class WafResult:
    url: str
    detected: bool = False
    wafs: list[str] = field(default_factory=list)
    behavioral: bool = False
    baseline_status: Optional[int] = None
    attack_status: Optional[int] = None

    def summary(self) -> str:
        host = urlsplit(self.url).netloc or self.url
        if not self.detected:
            return (f"[WAF] {host} — none detected "
                    f"(baseline {self.baseline_status}, attack {self.attack_status})")
        bits = []
        if self.wafs:
            bits.append("signature: " + ", ".join(self.wafs))
        if self.behavioral:
            bits.append(f"behavioral block ({self.baseline_status} -> {self.attack_status})")
        names = ", ".join(self.wafs) if self.wafs else "unidentified WAF"
        return f"[WAF] {host} — DETECTED: {names} ({'; '.join(bits)})"


def match_signatures(headers: dict, body: str) -> list[str]:
    """Names of any WAFs whose fingerprint appears in the headers or body."""
    hay = (" ".join(f"{k}: {v}" for k, v in (headers or {}).items())
           + "\n" + (body or "")).lower()
    return [name for name, pat in WAF_SIGNATURES.items()
            if re.search(pat, hay, re.IGNORECASE)]


def behavioral_waf(baseline_status: Optional[int], attack_status: Optional[int]) -> bool:
    """Infer a WAF when a benign request is allowed but an attack request is blocked."""
    if baseline_status is None or attack_status is None:
        return False
    benign_ok = baseline_status < 400 or baseline_status == 401
    return (benign_ok and attack_status in _BLOCK_STATUSES
            and attack_status != baseline_status)


async def _default_get(url: str, attack: bool) -> tuple[int, dict, str]:
    from src.osint import egress
    headers = dict(_ATTACK_HEADERS) if attack else None
    proxy = egress.for_host(urlsplit(url).hostname or "")   # per-host egress affinity
    async with http_client.async_client(follow_redirects=True, headers=headers, proxy=proxy) as client:
        target = url
        if attack:
            target = url + ("&" if "?" in url else "?") + _ATTACK_QS
        r = await client.get(target)
        return r.status_code, dict(r.headers), r.text[:20000]


async def detect(url: str, *, get: Optional[Fetch] = None) -> WafResult:
    """Probe a URL for a WAF via signatures (baseline + block page) and behavior."""
    fetch = get or _default_get
    res = WafResult(url=url)

    base_status, base_headers, base_body = await fetch(url, False)
    res.baseline_status = base_status
    res.wafs = match_signatures(base_headers, base_body)

    atk_status, atk_headers, atk_body = await fetch(url, True)
    res.attack_status = atk_status
    # Signatures sometimes only appear on the block page.
    for name in match_signatures(atk_headers, atk_body):
        if name not in res.wafs:
            res.wafs.append(name)

    res.behavioral = behavioral_waf(base_status, atk_status)
    res.detected = bool(res.wafs) or res.behavioral
    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-wafdetect",
        description="Detect a Web Application Firewall via response signatures + a behavioral probe.")
    ap.add_argument("url", help="target URL or host (http:// assumed if no scheme)")
    args = ap.parse_args(argv)
    url = args.url if "://" in args.url else "http://" + args.url
    try:
        res = asyncio.run(detect(url))
    except Exception as exc:  # noqa: BLE001 — a CLI tool should fail soft with a message
        print(f"[WAF] error probing {url}: {exc}", file=sys.stderr)
        return 1
    print(res.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

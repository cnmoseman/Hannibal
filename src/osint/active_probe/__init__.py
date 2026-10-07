"""Active-scan analyzers for src/osint/active.py — read-only intelligence extraction,
split into submodules to stay under the file-size limit and keep each analyzer
unit-testable in isolation:
- nmap service/version parsing + the two-phase deep port scan
- TLS certificate inspection (expiry, weak protocol, SAN → free subdomains)
- security-header analysis (from headers we already fetch — zero new requests)
- registrable-domain scope check for redirect gating

This package facade keeps the import surface stable for active.py, the active-funnel
stages, and the tests (which also patch `nmap_scan.shutil` / `web_alive.shutil`)."""
from ._common import registrable_domain, host_in_scope, _SAFE_HOST_RE
from .headers import analyze_security_headers
from .tls import summarize_cert, tls_inspect
from .nmap_scan import parse_nmap_xml, nmap_service_scan
from .web_alive import (
    _parse_nmap_open_hosts, _NMAP_TIMING, _WEB_ALIVE_PORTS,
    nmap_web_alive, internetdb_web_alive,
)
from .deep import parse_nmap_deep, nmap_deep_scan

__all__ = [
    "registrable_domain", "host_in_scope", "_SAFE_HOST_RE",
    "analyze_security_headers", "summarize_cert", "tls_inspect",
    "parse_nmap_xml", "nmap_service_scan",
    "_parse_nmap_open_hosts", "_NMAP_TIMING", "_WEB_ALIVE_PORTS",
    "nmap_web_alive", "internetdb_web_alive",
    "parse_nmap_deep", "nmap_deep_scan",
]

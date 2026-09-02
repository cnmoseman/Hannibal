"""Pluggable multi-source CVE enrichment.

A small registry of per-provider adapter modules behind ``registry.discover_all`` — consumed by
``cve_lookup.lookup_cves``. Discovery sources (NVD, Shodan CVEDB, OSV, GHSA, VulnCheck, ENISA
EUVD, offline searchsploit) answer "what real CVEs apply to this product+version?"; signal
sources (FIRST.org EPSS, CVE Crowd) overlay ``epss`` / ``trending`` / ``exploited`` onto the
merged set. Every adapter is offline-graceful and additive — see ``base`` for the contract.
"""
from __future__ import annotations

from src.osint.cve_sources.base import (DiscoverySource, SignalSource, merge_records,
                                        normalized)
from src.osint.cve_sources.registry import discover_all

__all__ = ["discover_all", "merge_records", "normalized", "DiscoverySource", "SignalSource"]

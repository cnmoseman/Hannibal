"""DNS map — unresolved subdomains (no IP) must not appear (IP-centric map)."""
from __future__ import annotations

from src.api.routes.dns_map import _dns_map_svg


def test_fallback_excludes_unresolved_subdomains():
    a = {
        "subs": {
            "resolved.example.com": {"ips": {"1.2.3.4"}, "sources": {"Pentest-Tools"}},
            "dead.example.com": {"ips": set(), "sources": {"CT"}},
        },
        "dns": {},
    }
    svg, _ = _dns_map_svg(a)
    assert "resolved.example.com" in svg      # has an IP → shown
    assert "dead.example.com" not in svg       # never resolved → excluded


def test_fallback_empty_when_no_resolved_subs():
    a = {"subs": {"dead.example.com": {"ips": set(), "sources": set()}}, "dns": {}}
    svg, count = _dns_map_svg(a)
    assert svg == "" and count == 0


def test_map_merges_scan_graph_and_imported_subs():
    # Every resolving subdomain must appear — from the passive dns_graph AND the aggregate
    # (e.g. Pentest-Tools import). Previously, when a dns_graph existed the aggregate subs
    # were ignored, so imported subdomains were missing from the map.
    a = {
        "dns_graph": {"apex": "example.com", "nodes": [
            {"host": "example.com", "kind": "apex", "ips": ["10.0.0.1"]},
            {"host": "scan.example.com", "kind": "sub", "ips": ["10.0.0.2"]}],
            "ips": {"10.0.0.2": {"asn": "AS1", "org": "Acme"}}},
        "subs": {
            "imported.example.com": {"ips": {"10.0.0.3"}, "sources": {"Pentest-Tools"}},
            "scan.example.com": {"ips": {"10.0.0.2"}, "sources": {"CT"}}},
        "dns": {},
    }
    svg, _ = _dns_map_svg(a)
    assert "scan.example.com" in svg        # from the passive scan's dns_graph
    assert "imported.example.com" in svg    # from the aggregate (Pentest-Tools)

"""Cross-candidate clustering (display-only) — all network mocked.

Verifies the grouping logic (NS/ASN/cert edges, noise + fan-out suppression, the ≥2
independent-signal rule) and, critically, that clustering NEVER changes a verdict.
"""
import asyncio

import pytest

from src.osint import attribution_cluster as C
from src.osint import passive
from src.osint.attribution import Candidate, VERIFIED, NEEDS_REVIEW, NO_MATCH


# ── network fakes ──────────────────────────────────────────────────────────────
def _mk_doh(a_map=None, ns_map=None, calls=None):
    a_map = a_map or {}
    ns_map = ns_map or {}

    async def _doh(client, name, rtype):
        if calls is not None:
            calls.append((name, rtype))
        if rtype == "A":
            return list(a_map.get(name, []))
        if rtype == "NS":
            return list(ns_map.get(name, []))
        return []

    return _doh


def _mk_asn(ip_map):
    async def _asn(client, ip):
        return dict(ip_map.get(ip, {}))

    return _asn


def _mk_crtsh(name_map):
    async def _ct(client, domain):
        return ("ok", set(name_map.get(domain, [])), [])

    return _ct


def _patch(monkeypatch, *, doh=None, asn=None, crtsh=None):
    monkeypatch.setattr(passive, "_doh", doh or _mk_doh())
    monkeypatch.setattr(passive, "_asn_for_ip", asn or _mk_asn({}))
    monkeypatch.setattr(passive, "_ct_crtsh", crtsh or _mk_crtsh({}))


def _run_cluster(candidates, records):
    return asyncio.run(C.cluster_candidates(candidates, object(), records=records))


# ── edges: each family forms a link ────────────────────────────────────────────
def test_ns_apex_edge_clusters_on_two_distinct_values(monkeypatch):
    # Two candidates sharing TWO distinct non-managed NS apexes → a cluster (two distinct
    # values in one family are independent).
    _patch(monkeypatch)
    records = {
        "a.com": {"nameservers": ["ns1.shared-dns.net", "ns2.other-dns.net"]},
        "b.com": {"nameservers": ["ns5.shared-dns.net", "ns9.other-dns.net"]},
    }
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    assert len(clusters) == 1
    assert clusters[0].members == ["a.com", "b.com"]
    assert {s["family"] for s in clusters[0].shared} == {"ns"}
    assert {s["value"] for s in clusters[0].shared} == {"shared-dns.net", "other-dns.net"}
    assert clusters[0].confidence == 0.7          # 0.5 + 0.10*2 values


def test_asn_and_ns_two_families_cluster(monkeypatch):
    # One shared NS apex + the same (non-cloud) ASN → two DIFFERENT families → a cluster.
    _patch(
        monkeypatch,
        doh=_mk_doh(a_map={"a.com": ["1.1.1.1"], "b.com": ["2.2.2.2"]}),
        asn=_mk_asn({"1.1.1.1": {"asn": "64500", "org": "Metellus Financial"},
                     "2.2.2.2": {"asn": "64500", "org": "Metellus Financial"}}),
    )
    records = {"a.com": {"nameservers": ["ns1.shared-dns.net"]},
               "b.com": {"nameservers": ["ns1.shared-dns.net"]}}
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    assert len(clusters) == 1
    assert {s["family"] for s in clusters[0].shared} == {"ns", "asn"}
    assert clusters[0].confidence == 0.8          # 0.5 + 0.10*2 values + 0.10*(2 families - 1)


def test_prefix_membership_forms_a_second_edge_alongside_asn(monkeypatch):
    """When Team Cymru returns a prefix alongside the ASN, candidates in the SAME
    prefix cluster on TWO independent signals (asn + prefix) — a much tighter edge
    than 'same AS' alone. Confidence rises to reflect the extra family."""
    _patch(
        monkeypatch,
        doh=_mk_doh(a_map={"a.com": ["1.2.3.4"], "b.com": ["1.2.3.5"]}),
        asn=_mk_asn({
            "1.2.3.4": {"asn": "64500", "org": "Metellus Financial", "prefix": "1.2.3.0/24"},
            "1.2.3.5": {"asn": "64500", "org": "Metellus Financial", "prefix": "1.2.3.0/24"},
        }),
    )
    records = {"a.com": {"nameservers": []}, "b.com": {"nameservers": []}}
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    assert len(clusters) == 1
    fams = {s["family"] for s in clusters[0].shared}
    assert fams == {"asn", "prefix"}
    assert any(s["value"] == "1.2.3.0/24" for s in clusters[0].shared)


def test_prefix_membership_suppressed_when_asn_is_noise(monkeypatch):
    """Cloudflare-style noise ASN → prefix must NOT be emitted, or every candidate behind
    Cloudflare would falsely cluster on the same prefix."""
    _patch(
        monkeypatch,
        doh=_mk_doh(a_map={"a.com": ["1.2.3.4"], "b.com": ["1.2.3.5"]}),
        asn=_mk_asn({
            "1.2.3.4": {"asn": "13335", "org": "Cloudflare, Inc.", "prefix": "1.2.3.0/24"},
            "1.2.3.5": {"asn": "13335", "org": "Cloudflare, Inc.", "prefix": "1.2.3.0/24"},
        }),
    )
    records = {"a.com": {"nameservers": []}, "b.com": {"nameservers": []}}
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    # No cluster: both asn and prefix suppressed → no signals → no edge.
    assert clusters == []


def test_cert_san_apex_edge_clusters(monkeypatch):
    # Certs that name both candidates alongside two shared third-party apexes → a cluster.
    _patch(monkeypatch, crtsh=_mk_crtsh({
        "a.com": {"www.a.com", "x.barca-logistics.com", "y.shared-brand.io"},
        "b.com": {"b.com", "z.barca-logistics.com", "w.shared-brand.io"},
    }))
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)],
                            {"a.com": {"nameservers": []}, "b.com": {"nameservers": []}})
    assert len(clusters) == 1
    assert {s["family"] for s in clusters[0].shared} == {"cert"}
    assert {s["value"] for s in clusters[0].shared} == {"barca-logistics.com", "shared-brand.io"}


# ── the ≥2-independent-signal rule ─────────────────────────────────────────────
def test_single_shared_value_does_not_cluster(monkeypatch):
    _patch(monkeypatch)
    records = {"a.com": {"nameservers": ["ns1.shared-dns.net"]},
               "b.com": {"nameservers": ["ns1.shared-dns.net"]}}
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    assert clusters == []                          # one shared value is corroboration, not identity


# ── noise suppression ──────────────────────────────────────────────────────────
def test_managed_ns_and_noise_asn_are_suppressed(monkeypatch):
    # A candidate on Cloudflare DNS + a Cloudflare ASN must yield only the ONE real apex.
    _patch(
        monkeypatch,
        doh=_mk_doh(a_map={"a.com": ["3.3.3.3"]}),
        asn=_mk_asn({"3.3.3.3": {"asn": "13335", "org": "Cloudflare, Inc."}}),
        crtsh=_mk_crtsh({"a.com": {"a.com"}}),     # only its own apex → dropped
    )
    cand = Candidate("a.com", verdict=VERIFIED)
    values = asyncio.run(C._extract(cand, object(),
                                    {"nameservers": ["kate.ns.cloudflare.com", "ns1.real-corp.net"]}))
    assert ("ns", "real-corp.net") in values
    assert not any(fam == "asn" for fam, _ in values)        # 13335 is denylisted
    assert not any("cloudflare" in val for _, val in values)  # managed NS dropped


def test_fanout_guard_suppresses_over_shared_value():
    # 10 candidates all sharing the SAME two values — that is shared infrastructure, not a
    # 10-way estate — so the fan-out guard forms no edges even though each pair shares ≥2.
    over = {("ns", "big-shared.net"), ("asn", "AS111 mega host")}
    per_candidate = {f"d{i}.com": set(over) for i in range(10)}
    assert C._build_clusters(per_candidate) == []


# ── invariant: clustering never changes a verdict ──────────────────────────────
def test_clustering_never_mutates_verdicts(monkeypatch):
    _patch(monkeypatch)
    records = {
        "a.com": {"nameservers": ["ns1.shared-dns.net", "ns2.other-dns.net"]},
        "b.com": {"nameservers": ["ns5.shared-dns.net", "ns9.other-dns.net"]},
        "c.com": {"nameservers": ["ns1.someoneelse.org"]},
    }
    cands = [Candidate("a.com", verdict=VERIFIED),
             Candidate("b.com", verdict=NEEDS_REVIEW),
             Candidate("c.com", verdict=NO_MATCH)]
    before = {c.domain: c.verdict for c in cands}
    clusters = _run_cluster(cands, records)
    assert len(clusters) == 1 and set(clusters[0].members) == {"a.com", "b.com"}
    assert {c.domain: c.verdict for c in cands} == before   # verdicts untouched by grouping


# ── DoH enrichment for redacted nameservers ────────────────────────────────────
def test_doh_enrichment_fills_redacted_ns(monkeypatch):
    calls: list[tuple[str, str]] = []
    _patch(monkeypatch, doh=_mk_doh(
        ns_map={"a.com": ["ns1.enriched-dns.net", "ns1.backup-dns.org"],
                "b.com": ["ns7.enriched-dns.net", "ns7.backup-dns.org"]},
        calls=calls,
    ))
    # Records carry NO nameservers (redacted/empty) → clustering must enrich via DoH NS.
    records = {"a.com": {"nameservers": []}, "b.com": {"nameservers": []}}
    clusters = _run_cluster([Candidate("a.com", verdict=VERIFIED),
                             Candidate("b.com", verdict=VERIFIED)], records)
    assert ("a.com", "NS") in calls and ("b.com", "NS") in calls     # DoH NS fallback fired
    assert len(clusters) == 1
    assert {s["value"] for s in clusters[0].shared} == {"enriched-dns.net", "backup-dns.org"}


# ── streaming integration: a 'cluster' event follows 'ranking' ─────────────────
def test_verify_stream_emits_cluster_after_ranking(monkeypatch):
    from src.osint import attribution as A

    async def rdap(domain):
        # Both candidates self-host NS on the same two apexes → they should cluster.
        ns = ["ns1.estate-dns.net", "ns1.estate-mail.org"]
        return {"domain": domain, "found": True, "source_server": "rdap.x",
                "emails": [], "contacts": {}, "nameservers": ns}

    _patch(monkeypatch)   # DoH/ASN/crt.sh all no-op; NS comes from the rdap records

    async def run():
        return [ev async for ev in A._verify_stream(
            ["a.com", "b.com"], A.CompanyIdentity.build(["X"], ["seed.com"]),
            rdap=rdap, whois=None, ai=False, ai_invoke=None)]

    events = asyncio.run(run())
    types = [e["type"] for e in events]
    assert "ranking" in types and "cluster" in types
    assert types.index("cluster") > types.index("ranking")   # cluster comes AFTER ranking
    cluster_ev = [e for e in events if e["type"] == "cluster"][0]
    assert cluster_ev["clusters"] and set(cluster_ev["clusters"][0]["members"]) == {"a.com", "b.com"}


def test_verify_stream_survives_one_failed_lookup(monkeypatch):
    # A single verify() blowing up must not abort the whole stream or orphan its
    # sibling tasks — the healthy candidate + ranking still come through.
    from src.osint import attribution as A
    _patch(monkeypatch)

    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.x",
                "emails": [], "contacts": {}, "nameservers": []}

    orig = A.verify

    async def flaky_verify(domain, *a, **k):
        if domain == "bad.com":
            raise RuntimeError("rdap exploded")
        return await orig(domain, *a, **k)
    monkeypatch.setattr(A, "verify", flaky_verify)

    async def run():
        return [ev async for ev in A._verify_stream(
            ["good.com", "bad.com"], A.CompanyIdentity.build(["X"], ["seed.com"]),
            rdap=rdap, whois=None, ai=False, ai_invoke=None)]

    events = asyncio.run(run())
    cand_domains = {e["domain"] for e in events if e["type"] == "candidate"}
    assert "good.com" in cand_domains and "bad.com" not in cand_domains
    assert any(e["type"] == "ranking" for e in events)

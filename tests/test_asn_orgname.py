"""RIPE-DB whois → aut-num extractors (AS ↔ org-name)."""
from __future__ import annotations

from src.osint.asn_orgname import extract_asn_candidates, extract_asn_org


# Realistic RIPE-DB search.json shape for a single-ASN aut-num lookup.
_AUT_NUM_ACME = {
    "objects": {
        "object": [{
            "type": "aut-num",
            "source": {"id": "RIPE"},
            "attributes": {"attribute": [
                {"name": "aut-num", "value": "AS64500"},
                {"name": "as-name", "value": "ACME-TEST"},
                {"name": "descr", "value": "ACME Test Labs"},
                {"name": "descr", "value": "Amsterdam"},
                {"name": "org", "value": "ORG-ACME1-RIPE"},
                {"name": "mnt-by", "value": "ACME-MNT"},
                {"name": "source", "value": "RIPE"},
            ]},
        }]
    }
}


def test_extract_asn_org_pulls_identifying_fields():
    r = extract_asn_org(_AUT_NUM_ACME)
    assert r["asn"] == "64500"
    assert r["as_name"] == "ACME-TEST"
    assert "ACME Test Labs" in r["descr"] and "Amsterdam" in r["descr"]
    assert r["org_handle"] == "ORG-ACME1-RIPE"
    assert r["source"] == "RIPE"


def test_extract_asn_org_skips_non_aut_num():
    payload = {"objects": {"object": [
        {"type": "organisation", "attributes": {"attribute": [{"name": "org-name", "value": "irrelevant"}]}},
    ]}}
    assert extract_asn_org(payload) == {}


def test_extract_asn_org_handles_bad_shapes():
    assert extract_asn_org(None) == {}
    assert extract_asn_org({}) == {}
    assert extract_asn_org({"objects": None}) == {}


# Free-text search response — three aut-nums, two clearly ACME-related, one noise.
_ORG_SEARCH_ACME = {
    "objects": {
        "object": [
            {"type": "aut-num", "source": {"id": "RIPE"},
             "attributes": {"attribute": [
                 {"name": "aut-num", "value": "AS64500"},
                 {"name": "as-name", "value": "ACME-PROD"},
                 {"name": "descr", "value": "ACME Test Labs (production)"},
                 {"name": "org", "value": "ORG-ACME1-RIPE"},
             ]}},
            {"type": "aut-num", "source": {"id": "RIPE"},
             "attributes": {"attribute": [
                 {"name": "aut-num", "value": "AS64501"},
                 {"name": "as-name", "value": "ACME-CDN"},
                 {"name": "descr", "value": "ACME Test Labs (edge)"},
                 {"name": "org", "value": "ORG-ACME1-RIPE"},
             ]}},
            # Duplicate of first — dedupe.
            {"type": "aut-num", "source": {"id": "RADB"},
             "attributes": {"attribute": [
                 {"name": "aut-num", "value": "AS64500"},
                 {"name": "as-name", "value": "ACME-PROD"},
             ]}},
            # Noise match: mentions "acme" only in a coincidental context.
            {"type": "aut-num", "source": {"id": "ARIN"},
             "attributes": {"attribute": [
                 {"name": "aut-num", "value": "AS64999"},
                 {"name": "as-name", "value": "OTHER-CORP"},
                 {"name": "descr", "value": "unrelated hosting provider"},
             ]}},
            # Non-aut-num — ignore.
            {"type": "organisation", "attributes": {"attribute": [
                {"name": "org-name", "value": "ACME Test Labs"}]}},
        ]
    }
}


def test_extract_asn_candidates_dedupes_and_scores():
    hits = extract_asn_candidates(_ORG_SEARCH_ACME, org_hint="ACME Test Labs")
    ids = [h["asn"] for h in hits]
    # Deduped: AS64500 appears once even though it's in RIPE + RADB.
    assert ids == ["64500", "64501", "64999"]
    # First two are strong (mention "acme" and "test" and "labs" — a subset of the hint);
    # the third is weak (no such tokens).
    by_asn = {h["asn"]: h for h in hits}
    assert by_asn["64500"]["match_quality"] == "strong"
    assert by_asn["64501"]["match_quality"] == "strong"
    assert by_asn["64999"]["match_quality"] == "weak"


def test_extract_asn_candidates_orders_strong_first():
    # Even if the noise hit appears first in the raw response, sorting must surface
    # strong matches ahead of weak ones.
    payload = {"objects": {"object": [
        {"type": "aut-num", "source": {"id": "ARIN"},
         "attributes": {"attribute": [
             {"name": "aut-num", "value": "AS64999"},
             {"name": "descr", "value": "noise"}]}},
        {"type": "aut-num", "source": {"id": "RIPE"},
         "attributes": {"attribute": [
             {"name": "aut-num", "value": "AS64500"},
             {"name": "descr", "value": "ACME hosting"}]}},
    ]}}
    hits = extract_asn_candidates(payload, org_hint="ACME")
    assert [h["asn"] for h in hits] == ["64500", "64999"]


def test_extract_asn_candidates_no_hint():
    # No hint → every match is 'weak', ordering by ASN.
    hits = extract_asn_candidates(_ORG_SEARCH_ACME, org_hint="")
    ids = [h["asn"] for h in hits]
    assert set(ids) == {"64500", "64501", "64999"}
    assert all(h["match_quality"] == "weak" for h in hits)


def test_extract_asn_candidates_handles_bad_shape():
    assert extract_asn_candidates(None) == []
    assert extract_asn_candidates({}) == []

"""Owner attribution + verification engine (offline, injected RDAP)."""
import asyncio

import pytest

from src.osint import attribution as A
from src.osint.attribution import CompanyIdentity, VERIFIED, NEEDS_REVIEW, NO_MATCH


def _identity():
    return CompanyIdentity.build(["Test Inc."], ["test.com"])


def _rdap(**rec):
    async def _fn(domain):
        base = {"domain": domain, "found": True, "source_server": "rdap.verisign.com"}
        base.update(rec)
        return base
    return _fn


async def _noop_as(domain):
    """Offline no-op for the AS-owner check — keeps stream tests network-free."""
    return {}


async def _noop_org_asns(name):
    """Offline no-op for the org→ASNs search — keeps stream tests network-free."""
    return []


def test_verify_emits_as_owner_signal_when_ripe_org_matches():
    """When the candidate's IP is on an AS whose RIPE-DB descr/as-name matches the target
    org, verify() adds an `as_owner` signal tagged with the source_server."""
    async def as_owner(domain):
        return {"asn": "64500", "as_name": "TEST-CORP",
                "descr": "Test Incorporated hosting", "source_server": "rest.db.ripe.net"}

    rec = {"contacts": {}, "nameservers": []}          # no domain-side signals
    verdict, sigs = asyncio.run(A.verify(
        "hello.com", _identity(),
        rdap=_rdap(**rec), ns_rdap=_rdap(**rec), as_owner=as_owner))
    assert verdict == VERIFIED
    as_sigs = [s for s in sigs if s.source == "as_owner"]
    assert len(as_sigs) == 1
    assert as_sigs[0].source_server == "rest.db.ripe.net"
    assert "AS64500" in as_sigs[0].evidence


def test_verify_skips_as_owner_when_no_match():
    """A non-matching AS descr must NOT emit a signal (would false-verify every domain
    hosted on a big provider whose descr contains generic words)."""
    async def as_owner(domain):
        return {"asn": "64500", "as_name": "AMAZON-02",
                "descr": "Amazon.com, Inc.", "source_server": "rest.db.ripe.net"}

    rec = {"contacts": {}, "nameservers": []}
    _verdict, sigs = asyncio.run(A.verify(
        "hello.com", _identity(),
        rdap=_rdap(**rec), ns_rdap=_rdap(**rec), as_owner=as_owner))
    assert [s for s in sigs if s.source == "as_owner"] == []


def test_attribute_emits_asn_candidate_events_from_org_name_search():
    """When org_to_asns returns AS hits, attribute() streams them as `asn_candidate`
    events so the frontend can render them as scope-expansion suggestions."""
    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.x",
                "registrant": {"org": "Test Inc."}, "emails": [], "contacts": {}, "nameservers": []}

    async def reverse_whois(term, key):
        return {"domains": [], "term": term}

    async def org_to_asns(name):
        return [
            {"asn": "64500", "as_name": "TEST-PROD", "descr": "Test Inc. hosting",
             "org_handle": "ORG-TEST1-RIPE", "source": "RIPE", "match_quality": "strong"},
            {"asn": "64501", "as_name": "TEST-CDN", "descr": "Test Inc. edge",
             "org_handle": "ORG-TEST1-RIPE", "source": "RIPE", "match_quality": "strong"},
        ]

    async def run():
        return [ev async for ev in A.attribute(
            owner_name="Test Inc.", seeds=["test.com"],
            rdap=rdap, reverse_whois=reverse_whois, wx_key="X",
            as_owner=_noop_as, org_to_asns=org_to_asns)]

    events = asyncio.run(run())
    asn_events = [e for e in events if e["type"] == "asn_candidate"]
    assert [e["asn"] for e in asn_events] == ["64500", "64501"]
    assert all(e["match_quality"] == "strong" for e in asn_events)
    assert all(e["pivot_term"] for e in asn_events)


def test_attribute_ptr_sweep_folds_discovered_domains_into_candidates():
    """When ptr_sweep is on, strong-match asn_candidates get PTR-swept and the returned
    apex domains become additional candidates for verification."""
    async def rdap(domain):
        recs = {
            "test.com": {"found": True, "source_server": "rdap.x",
                         "registrant": {"org": "Test Inc."},
                         "emails": ["dnsadmin@test.com"], "contacts": {}, "nameservers": []},
            # ptr-swept domain we care about verifying:
            "webhost.com": {"found": True, "source_server": "rdap.x",
                            "registrant": {"org": "Test Inc."}, "emails": [],
                            "contacts": {}, "nameservers": []},
        }
        r = {"domain": domain, "found": False}
        r.update(recs.get(domain, {}))
        return r

    async def reverse_whois(term, key):
        return {"domains": [], "term": term}

    async def org_to_asns(name):
        return [{"asn": "64500", "as_name": "TEST-CORP", "descr": "Test Inc. hosting",
                 "org_handle": "ORG-TEST1-RIPE", "source": "RIPE", "match_quality": "strong"}]

    async def ptr_sweeper(asn):
        return {"asn": asn, "swept_prefixes": ["10.0.0.0/30"], "skipped_prefixes": [],
                "ips": [{"ip": "10.0.0.1", "ptr": "web.webhost.com"}],
                "domains": ["webhost.com"], "lookups_run": 2}

    async def run():
        return [ev async for ev in A.attribute(
            owner_name="Test Inc.", seeds=["test.com"],
            rdap=rdap, reverse_whois=reverse_whois, wx_key="X",
            as_owner=_noop_as, org_to_asns=org_to_asns,
            ptr_sweep=True, ptr_sweeper=ptr_sweeper)]

    events = asyncio.run(run())
    ranking = [e for e in events if e["type"] == "ranking"][0]
    domains = {c["domain"] for c in ranking["candidates"]}
    # webhost.com came from the PTR-sweep and was verified end-to-end.
    assert "webhost.com" in domains
    verified = [c for c in ranking["candidates"] if c["domain"] == "webhost.com"][0]
    assert verified["verdict"] == VERIFIED


def test_attribute_ptr_sweep_off_by_default():
    """When ptr_sweep is not passed, no sweep runs (safety default)."""
    ptr_calls: list[str] = []

    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.x",
                "registrant": {"org": "Test Inc."}, "emails": ["a@test.com"],
                "contacts": {}, "nameservers": []}

    async def reverse_whois(term, key): return {"domains": [], "term": term}
    async def org_to_asns(name):
        return [{"asn": "64500", "as_name": "T", "descr": "Test Inc.",
                 "org_handle": "", "source": "RIPE", "match_quality": "strong"}]
    async def sweeper(asn):
        ptr_calls.append(asn)
        return {"asn": asn, "domains": [], "ips": []}

    asyncio.run(_drain(A.attribute(
        owner_name="Test Inc.", seeds=["test.com"],
        rdap=rdap, reverse_whois=reverse_whois, wx_key="X",
        as_owner=_noop_as, org_to_asns=org_to_asns, ptr_sweeper=sweeper)))
    assert ptr_calls == []


async def _drain(gen):
    return [x async for x in gen]


def test_verify_as_owner_check_never_raises():
    """If the AS lookup errors, verify() must swallow it and keep the other verdicts intact."""
    async def flaky(domain):
        raise RuntimeError("boom")

    rec = {"contacts": {"registrant": {"email": "dnsadmin@test.com"}}, "nameservers": []}
    verdict, sigs = asyncio.run(A.verify(
        "hello.com", _identity(),
        rdap=_rdap(**rec), ns_rdap=_rdap(**rec), as_owner=flaky))
    assert verdict == VERIFIED   # existing email signal survives
    assert any(s.source == "contact_email" for s in sigs)
    assert [s for s in sigs if s.source == "as_owner"] == []


def _verify(domain, identity=None, **rec):
    identity = identity or _identity()
    return asyncio.run(A.verify(domain, identity, rdap=_rdap(**rec), ns_rdap=_rdap(**rec)))


# ── normalization ─────────────────────────────────────────────────────────────
def test_norm_org_strips_suffixes_and_punct():
    assert A._norm_org("Test, Inc.") == "test"
    assert A._norm_org("TEST INCORPORATED") == "test"
    assert A._norm_org("Hello Holdings LLC") == "hello"


def test_email_domain():
    assert A._email_domain("dnsadmin@test.com") == "test.com"
    assert A._email_domain("garbage") == ""


def test_managed_ns_detection():
    assert A._is_managed_ns("ns-123.awsdns-45.org")
    assert A._is_managed_ns("kate.ns.cloudflare.com")
    assert not A._is_managed_ns("ns1.test.com")


# ── verification verdicts ─────────────────────────────────────────────────────
def test_verified_by_company_email():
    verdict, sigs = _verify("hello.com", contacts={"registrant": {"email": "dnsadmin@test.com"}},
                            nameservers=["ns.x.io"])
    assert verdict == VERIFIED
    assert any(s.source == "contact_email" for s in sigs)
    assert sigs[0].source_server == "rdap.verisign.com"   # provenance carried


def test_verified_by_merged_registrant_org():
    # Some records/paths populate the merged `registrant` field but leave per-role contacts
    # empty — the org must still be seen (this was the "registrant is Test Inc but NEEDS REVIEW").
    verdict, sigs = _verify("hello.com", registrant={"org": "Test Inc."},
                            nameservers=["ns.managed.awsdns-01.com"])
    assert verdict == VERIFIED
    assert any(s.source == "rdap_org" for s in sigs)


def test_parse_whois_kv_extracts_registrant_org_email_ns():
    raw = ("Domain Name: hello.com\nRegistrant Organization: Test Inc\n"
           "Registrant Email: dnsadmin@test.com\nName Server: ns1.test.com\n"
           "Name Server: ns2.test.com\nRegistrar Abuse Contact Email: abuse@comlaude.com\n")
    rec = A._parse_whois_record("hello.com", {"raw": raw, "parsed": A._parse_whois_kv(raw)})
    assert rec["contacts"]["registrant"]["org"] == "Test Inc"
    assert rec["contacts"]["registrant"]["email"] == "dnsadmin@test.com"
    assert set(rec["nameservers"]) >= {"ns1.test.com", "ns2.test.com"}
    # The registrar abuse email is NOT a registrant/admin/tech contact → excluded from owner signal.
    assert A._contact_emails(rec) == ["dnsadmin@test.com"]


def test_verified_by_nameserver_on_company_domain():
    verdict, sigs = _verify("hello.com", emails=[], nameservers=["ns1.test.com", "ns2.test.com"])
    assert verdict == VERIFIED
    assert any(s.source == "ns_ownership" for s in sigs)


def test_verified_by_org_name_variant():
    verdict, sigs = _verify("hello.com", contacts={"registrant": {"org": "Test, Incorporated"}},
                            nameservers=["ns.managed.awsdns-01.com"])
    assert verdict == VERIFIED
    assert any(s.source == "rdap_org" for s in sigs)


def test_freemail_and_proxy_emails_do_not_verify():
    # A gmail contact and a privacy-proxy contact are not the company identity.
    verdict, sigs = _verify("hello.com",
                            contacts={"registrant": {"email": "someone@gmail.com"},
                                      "technical": {"email": "x@withheldforprivacy.com"}},
                            nameservers=["ns.managed.awsdns-01.com"])
    assert verdict == NO_MATCH        # data present, nothing tied to Test Inc.
    assert sigs == []


def test_needs_review_when_no_public_data():
    # Redacted registration + managed nameservers = nothing checkable.
    verdict, sigs = _verify("hello.com", emails=[], contacts={},
                            nameservers=["kate.ns.cloudflare.com"])
    assert verdict == NEEDS_REVIEW
    assert sigs == []


def test_needs_review_when_rdap_not_found():
    async def _nf(domain):
        return {"domain": domain, "found": False, "source_server": "rdap.org"}
    verdict, sigs = asyncio.run(A.verify("hello.com", _identity(), rdap=_nf, ns_rdap=_nf))
    assert verdict == NEEDS_REVIEW


def test_no_match_when_data_present_but_unrelated():
    verdict, sigs = _verify("hello.com", emails=["admin@totallyother.com"],
                            contacts={"registrant": {"org": "Some Other Corp"}},
                            nameservers=["ns1.someoneelse.net"])
    assert verdict == NO_MATCH


def test_ns_indirect_second_hop_matches_org():
    # hello.com's NS apex ex.ca is itself registered to Test Inc.
    async def rdap(domain):
        if domain == "hello.com":
            return {"domain": domain, "found": True, "source_server": "rdap.ca",
                    "emails": [], "contacts": {}, "nameservers": ["ns.ex.ca"]}
        if domain == "ex.ca":
            return {"domain": domain, "found": True, "source_server": "rdap.ca",
                    "contacts": {"technical": {"email": "hostmaster@test.com"}}, "nameservers": []}
        return {"domain": domain, "found": False}
    verdict, sigs = asyncio.run(A.verify("hello.com", _identity(), rdap=rdap, ns_rdap=rdap))
    assert verdict == VERIFIED
    assert any(s.source == "ns_ownership" and "ex.ca" in s.evidence for s in sigs)


# ── scoring / ranking ─────────────────────────────────────────────────────────
def test_score_does_not_stack_same_source():
    from src.osint.attribution import Candidate, Signal
    c = Candidate("h.com", [Signal("contact_email", "a", A.W_EMAIL),
                            Signal("contact_email", "b", A.W_EMAIL)])
    assert c.score == A.W_EMAIL      # two emails don't double the score


def test_rank_orders_verified_first():
    from src.osint.attribution import Candidate, Signal
    cands = [
        Candidate("nomatch.com", [], NO_MATCH),
        Candidate("review.com", [], NEEDS_REVIEW),
        Candidate("yes.com", [Signal("ns_ownership", "e", A.W_NS_DIRECT)], VERIFIED),
    ]
    ranked = A.rank(cands)
    assert [c.domain for c in ranked] == ["yes.com", "review.com", "nomatch.com"]


# ── discovery orchestration ────────────────────────────────────────────────────
def test_attribute_discovers_and_verifies(monkeypatch):
    # Keyless discovery now ALWAYS runs (augmenting the keyed reverse-WHOIS path), so stub the
    # module-level discover to keep this keyed-path test deterministic and network-free.
    async def _no_discovery(*a, **k):
        return {}
    monkeypatch.setattr("src.osint.attribution_discover.discover", _no_discovery)

    async def rdap(domain):
        recs = {
            "test.com": {"found": True, "source_server": "rdap.verisign.com",
                         "registrant": {"org": "Test Inc."}, "emails": ["dnsadmin@test.com"],
                         "contacts": {}, "nameservers": []},
            "hello.com": {"found": True, "source_server": "rdap.verisign.com", "emails": [],
                          "contacts": {}, "nameservers": ["ns1.test.com"]},
        }
        r = {"domain": domain, "found": False}
        r.update(recs.get(domain, {}))
        return r

    async def reverse_whois(term, key):
        return {"domains": ["hello.com", "test.com"], "term": term}   # test.com is the seed, excluded

    async def run():
        events = []
        async for ev in A.attribute(seeds=["test.com"], rdap=rdap,
                                     reverse_whois=reverse_whois, wx_key="X",
                                     as_owner=_noop_as, org_to_asns=_noop_org_asns):
            events.append(ev)
        return events

    events = asyncio.run(run())
    ranking = [e for e in events if e["type"] == "ranking"][0]
    domains = [c["domain"] for c in ranking["candidates"]]
    assert domains == ["hello.com"]                          # seed excluded, candidate verified
    assert ranking["candidates"][0]["verdict"] == VERIFIED


def test_verify_many_verifies_a_list_against_seed_identity():
    async def rdap(domain):
        recs = {
            "abc.com": {"found": True, "source_server": "rdap.x", "emails": [], "nameservers": [],
                        "contacts": {"registrant": {"org": "Test Sverige AB"}}},   # the seed
            "xyz.com": {"found": True, "source_server": "rdap.x", "emails": [], "nameservers": [],
                        "contacts": {"administrative": {"org": "Test Sverige AB"}}},
            "other.com": {"found": True, "source_server": "rdap.x", "emails": [], "nameservers": [],
                          "contacts": {"registrant": {"org": "Someone Else Ltd"}}},
        }
        r = {"domain": domain, "found": False}
        r.update(recs.get(domain, {}))
        return r

    async def whois(domain):
        return {"raw": "", "parsed": {}}

    async def run():
        return [ev async for ev in A.verify_many(["xyz.com", "other.com"], owner_name="",
                                                 seeds=["abc.com"], rdap=rdap, whois=whois,
                                                 as_owner=_noop_as)]

    events = asyncio.run(run())
    ranking = [e for e in events if e["type"] == "ranking"][0]
    by = {c["domain"]: c for c in ranking["candidates"]}
    assert by["xyz.com"]["verdict"] == VERIFIED      # org learned from the abc.com seed
    assert by["other.com"]["verdict"] == NO_MATCH


def test_attribute_without_key_still_emits_info(monkeypatch):
    # The no-key path now runs the keyless discovery feeders; stub the module-level discover so
    # this stays deterministic and network-free (mirrors test_attribution_route.py).
    async def _no_discovery(*a, **k):
        return {}
    monkeypatch.setattr("src.osint.attribution_discover.discover", _no_discovery)

    async def rdap(domain):
        return {"domain": domain, "found": True, "registrant": {}, "emails": [],
                "contacts": {}, "nameservers": []}

    async def whois(domain):                       # empty whois → no live fallback in test
        return {"raw": "", "parsed": {}}

    async def run():
        return [ev async for ev in A.attribute(seeds=["test.com"], rdap=rdap, whois=whois,
                                                wx_key="", as_owner=_noop_as,
                                                org_to_asns=_noop_org_asns)]

    events = asyncio.run(run())
    assert any(e["type"] == "info" and "WhoisXML" in e["message"] for e in events)


def test_verify_via_whois_fallback_and_seed_derived_org():
    """RDAP is redacted (no contacts); the org lives in WHOIS. The identity org is learned
    from the seed's WHOIS, so the candidate verifies with NO owner name typed — the exact
    'abc.com and xyz.com both show Test Sverige AB' case."""
    async def rdap(domain):
        return {"domain": domain, "found": True, "source_server": "rdap.x",
                "emails": [], "contacts": {}, "nameservers": []}      # redacted / empty

    async def whois(domain):
        return {"parsed": {"admin_organization": "Test Sverige AB",
                           "tech_organization": "Test Sverige AB",
                           "name_server": "nc.wm.net"},
                "raw": "Admin Organization: Test Sverige AB\n"
                       "Tech Organization: Test Sverige AB\n"
                       "Name Server: nc.wm.net\n"}

    cand = asyncio.run(A.verify_domain("xyz.com", "", ["abc.com"], rdap=rdap, whois=whois))
    assert cand.verdict == VERIFIED
    assert any(s.source == "rdap_org" for s in cand.signals)         # org matched via WHOIS
    assert all(s.source_server == "whois" for s in cand.signals)     # provenance = whois

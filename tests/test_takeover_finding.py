"""Dangling-CNAME takeover → a first-class funnel finding + an EASM score signal (W6)."""
from __future__ import annotations

from src import findings_store
from src.osint.active_funnel import Funnel
from src.osint.active_funnel.scoring import signals_from_fingerprint


def _funnel_with_takeover(confidence="confirmed", eid="e1"):
    f = Funnel(eid)
    f.seed(["blog.acme.com"], [])
    n = f.nodes["blog.acme.com"]
    n.data.update({
        "scheme": "https", "cname": "acme.github.io",
        "takeover": {"service": "github-pages", "confidence": confidence,
                     "detail": "unclaimed-page fingerprint", "cname": "acme.github.io"},
    })
    return f


def test_derive_emits_confirmed_takeover_as_critical():
    cands = findings_store.derive_from_funnel("e1", _funnel_with_takeover("confirmed"))
    tko = next(c for c in cands if c["source"] == "funnel-takeover")
    assert tko["severity"] == "critical"
    assert tko["category"] == "takeover"
    assert tko["asset"] == "blog.acme.com"
    assert tko["endpoint"] == "acme.github.io"
    assert "Reclaim or remove" in tko["remediation"]


def test_derive_emits_potential_takeover_as_high_never_critical():
    cands = findings_store.derive_from_funnel("e1", _funnel_with_takeover("potential"))
    tko = next(c for c in cands if c["source"] == "funnel-takeover")
    # A 'potential' verdict (dangling CNAME, no body fingerprint) is HIGH — never auto-promoted.
    assert tko["severity"] == "high"


def test_derive_emits_no_takeover_finding_when_safe():
    f = _funnel_with_takeover("confirmed")
    f.nodes["blog.acme.com"].data.pop("takeover")     # host is safe / claimed
    cands = findings_store.derive_from_funnel("e1", f)
    assert not any(c["source"] == "funnel-takeover" for c in cands)


def test_takeover_fingerprint_is_stable_on_host_and_cname():
    a = findings_store.derive_from_funnel("e1", _funnel_with_takeover("confirmed"))
    b = findings_store.derive_from_funnel("e1", _funnel_with_takeover("confirmed"))
    fa = next(c for c in a if c["source"] == "funnel-takeover")["fingerprint"]
    fb = next(c for c in b if c["source"] == "funnel-takeover")["fingerprint"]
    assert fa == fb


def test_signals_include_confirmed_takeover_key():
    sig = signals_from_fingerprint("blog.acme.com",
                                   {"takeover": {"confidence": "confirmed"}})
    assert sig.get("confirmed_takeover") is True
    assert "potential_takeover" not in sig


def test_signals_include_potential_takeover_key():
    sig = signals_from_fingerprint("blog.acme.com",
                                   {"takeover": {"confidence": "potential"}})
    assert sig.get("potential_takeover") is True
    assert "confirmed_takeover" not in sig

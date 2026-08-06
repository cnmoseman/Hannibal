"""Mail-security posture — pure record parsers + injected-DNS async assess."""
import asyncio

from src.osint.mail_posture import (
    assess,
    grade_posture,
    parse_dkim_record,
    parse_dmarc,
    parse_spf,
    render,
    to_scorer_mail,
)


# ── SPF ───────────────────────────────────────────────────────────────────────
def test_parse_spf_hardfail():
    rec, pol = parse_spf(["v=spf1 include:_spf.google.com -all", "other-txt"])
    assert rec and pol == "hardfail"


def test_parse_spf_softfail():
    _, pol = parse_spf(["v=spf1 mx ~all"])
    assert pol == "softfail"


def test_parse_spf_passall_is_flagged():
    _, pol = parse_spf(["v=spf1 +all"])
    assert pol == "passall"


def test_parse_spf_absent():
    rec, pol = parse_spf(["some=unrelated", "google-site-verification=abc"])
    assert rec is None and pol is None


# ── DMARC ─────────────────────────────────────────────────────────────────────
def test_parse_dmarc_reject():
    rec, pol, pct = parse_dmarc(["v=DMARC1; p=reject; rua=mailto:x@y.com; pct=100"])
    assert rec and pol == "reject" and pct == 100


def test_parse_dmarc_quarantine_partial_pct():
    _, pol, pct = parse_dmarc(["v=DMARC1; p=quarantine; pct=50"])
    assert pol == "quarantine" and pct == 50


def test_parse_dmarc_absent():
    rec, pol, pct = parse_dmarc(["unrelated"])
    assert rec is None and pol == "absent"


# ── DKIM ──────────────────────────────────────────────────────────────────────
def test_parse_dkim_present():
    assert parse_dkim_record("v=DKIM1; k=rsa; p=MIGfMA0GCSq...") is True


def test_parse_dkim_revoked_empty_key():
    assert parse_dkim_record("v=DKIM1; p=") is False


def test_parse_dkim_not_a_dkim_record():
    assert parse_dkim_record("v=spf1 -all") is False


# ── grade ─────────────────────────────────────────────────────────────────────
def test_grade_full_posture_is_A():
    g = grade_posture(spf_policy="hardfail", dmarc_policy="reject", dkim=True, dnssec=True)
    assert g == "A"


def test_grade_nothing_is_F():
    g = grade_posture(spf_policy=None, dmarc_policy="absent", dkim=False, dnssec=False)
    assert g == "F"


def test_grade_monotonic_reject_beats_none():
    strong = grade_posture(spf_policy="hardfail", dmarc_policy="reject", dkim=True, dnssec=False)
    weak = grade_posture(spf_policy="hardfail", dmarc_policy="none", dkim=True, dnssec=False)
    assert strong < weak  # better grade sorts earlier: "A" < "C"


# ── assess (injected DNS/HTTP) ────────────────────────────────────────────────
def _txt(mapping):
    async def _r(name):
        return mapping.get(name, [])
    return _r


def test_assess_strong_domain():
    txt = _txt({
        "good.com": ["v=spf1 include:_spf.google.com -all"],
        "_dmarc.good.com": ["v=DMARC1; p=reject; rua=mailto:d@good.com"],
        "google._domainkey.good.com": ["v=DKIM1; k=rsa; p=MIGABC"],
    })

    async def _dnssec(d):
        return True

    p = asyncio.run(assess("good.com", resolve_txt=txt, has_dnssec=_dnssec,
                           dkim_selectors=("google",)))
    assert p.spf and p.dmarc_policy == "reject" and p.dkim and p.dnssec
    assert p.grade == "A" and p.findings == ()


def test_assess_weak_domain_lists_findings():
    txt = _txt({})  # nothing configured

    async def _dnssec(d):
        return False

    p = asyncio.run(assess("bare.com", resolve_txt=txt, has_dnssec=_dnssec))
    assert p.dmarc_policy == "absent" and not p.spf and not p.dkim and not p.dnssec
    assert p.grade == "F"
    joined = " ".join(p.findings).lower()
    assert "spf" in joined and "dmarc" in joined and "dkim" in joined and "dnssec" in joined


# ── scorer seam ───────────────────────────────────────────────────────────────
def test_to_scorer_mail_contract():
    txt = _txt({})

    async def _dnssec(d):
        return False

    p = asyncio.run(assess("bare.com", resolve_txt=txt, has_dnssec=_dnssec))
    m = to_scorer_mail(p)
    # keys extract.py reads; "absent" must normalize to "none" so dmarc_absent fires
    assert m["spf"] is False and m["dmarc_policy"] == "none"
    assert m["dkim"] is False and m["dnssec"] is False


# ── render ────────────────────────────────────────────────────────────────────
def test_render_contains_grade_and_domain():
    txt = _txt({"ok.com": ["v=spf1 -all"]})

    async def _dnssec(d):
        return False

    p = asyncio.run(assess("ok.com", resolve_txt=txt, has_dnssec=_dnssec))
    out = render(p)
    assert "[MAILCHECK]" in out and "ok.com" in out and p.grade in out

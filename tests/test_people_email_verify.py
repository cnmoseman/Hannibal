"""Tests for the keyless MX/SMTP candidate-email verifier (GAP4).

The verifier upgrades permuted ``candidate`` emails to a new ``verified`` state when
the mail domain has MX (and, in opt-in SMTP mode, a live RCPT). All network is mocked
here — DNS via an injected/monkeypatched resolver and SMTP via a fake ``smtplib.SMTP``
— so nothing leaves the box. Authoritative ``confirmed`` (Hunter) and status-less
(SEC/ARIN) rows must be left alone, and the function must never raise."""
from __future__ import annotations

from src.osint.people import verify_people_emails


def _candidate(email: str = "jsmith@acme.example.com") -> dict:
    return {"name": "John Smith", "title": "Engineer", "email": email,
            "emails": [email], "email_status": "candidate", "source": "LinkedIn"}


async def _mx_ok(domain: str) -> list[str]:
    return ["mail.acme.example.com", "mx2.acme.example.com"]


async def _mx_none(domain: str) -> list[str]:
    return []


async def test_candidate_upgraded_on_mx():
    people = [_candidate()]
    res = await verify_people_emails(people, resolve_mx=_mx_ok)
    assert people[0]["email_status"] == "verified"
    assert people[0]["mx_ok"] is True
    assert res == {"checked": 1, "verified": 1}


async def test_candidate_stays_on_no_mx():
    people = [_candidate()]
    res = await verify_people_emails(people, resolve_mx=_mx_none)
    assert people[0]["email_status"] == "candidate"
    assert people[0]["mx_ok"] is False
    assert res["verified"] == 0


async def test_smtp_probe_upgrade_and_reject():
    # RCPT accepted → verified.
    ok = [_candidate("a@acme.example.com")]
    await verify_people_emails(ok, smtp_probe=True, resolve_mx=_mx_ok,
                               smtp_rcpt=lambda mx, email: True)
    assert ok[0]["email_status"] == "verified"
    assert ok[0]["mx_ok"] is True and ok[0]["smtp_ok"] is True

    # MX exists but RCPT rejected → stays candidate (stricter active check).
    bad = [_candidate("b@acme.example.com")]
    await verify_people_emails(bad, smtp_probe=True, resolve_mx=_mx_ok,
                               smtp_rcpt=lambda mx, email: False)
    assert bad[0]["email_status"] == "candidate"
    assert bad[0]["mx_ok"] is True and bad[0]["smtp_ok"] is False


async def test_confirmed_left_untouched():
    p = {"name": "Jane Doe", "email": "jane@acme.example.com",
         "emails": ["jane@acme.example.com"], "email_status": "confirmed",
         "source": "Hunter.io"}
    res = await verify_people_emails([p], resolve_mx=_mx_ok)
    assert p["email_status"] == "confirmed"      # authoritative — never re-verified
    assert "mx_ok" not in p                       # never probed
    assert res == {"checked": 0, "verified": 0}


async def test_missing_status_rows_handled():
    # SEC row: no email at all. ARIN row: an email but no email_status. Both untouched.
    sec = {"name": "Exec Person", "title": "CEO", "source": "SEC EDGAR"}
    arin = {"name": "NOC", "emails": ["noc@acme.example.com"], "source": "ARIN"}
    res = await verify_people_emails([sec, arin], resolve_mx=_mx_ok)
    assert "email_status" not in sec and "email_status" not in arin
    assert "mx_ok" not in sec and "mx_ok" not in arin
    assert res == {"checked": 0, "verified": 0}


async def test_never_raises_on_resolver_error():
    async def _boom(domain: str):
        raise RuntimeError("dns down")
    people = [_candidate()]
    res = await verify_people_emails(people, resolve_mx=_boom)  # must not raise
    assert people[0]["email_status"] == "candidate"
    assert res["verified"] == 0


async def test_malformed_email_and_none_input_safe():
    # A candidate with no usable email, plus an empty/None people list.
    junk = {"name": "No Email", "email": "not-an-email", "email_status": "candidate"}
    res = await verify_people_emails([junk], resolve_mx=_mx_ok)
    assert junk["email_status"] == "candidate" and res == {"checked": 0, "verified": 0}
    assert await verify_people_emails(None) == {"checked": 0, "verified": 0}


async def test_default_path_uses_mocked_dns_and_smtp(monkeypatch):
    """Exercise the real dnspython + smtplib code paths against mocks — no network."""
    import dns.resolver

    class _Rec:
        def __init__(self, exchange: str, preference: int):
            self.exchange = exchange
            self.preference = preference

    def _fake_resolve(domain, rtype):
        assert rtype == "MX"
        # Out-of-order preferences to exercise the sort.
        return [_Rec("mx2.acme.example.com.", 20), _Rec("mail.acme.example.com.", 10)]
    monkeypatch.setattr(dns.resolver, "resolve", _fake_resolve)

    import smtplib

    class _FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.host = host

        def ehlo_or_helo_if_needed(self):
            pass

        def mail(self, frm):
            return (250, b"ok")

        def rcpt(self, to):
            return (250, b"accepted")

        def quit(self):
            pass
    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)

    people = [_candidate()]
    res = await verify_people_emails(people, smtp_probe=True)
    assert people[0]["email_status"] == "verified"
    assert people[0]["mx_ok"] is True and people[0]["smtp_ok"] is True
    assert res == {"checked": 1, "verified": 1}

"""GoPhish integration — campaign launch (authorization-gated) + result parsing.

The integration boundary RE-ENFORCES the engagement authorization gate: a campaign
launch validates the engagement scope before any network call, so even a direct
call into this module cannot run phishing on an unauthorized / wrong-type engagement.
The GoPhish HTTP client is mocked — no live server is touched.
"""
import pytest

from src.integrations import gophish


class _SpyClient:
    """Records create_campaign calls so tests can assert a launch did/didn't fire."""
    def __init__(self):
        self.calls = []

    def create_campaign(self, spec):
        self.calls.append(spec)
        return {"id": 7, **spec}


def _authorized_scope(engagement_type="pentest"):
    return {
        "engagement_type": engagement_type,
        "phishing": {
            "authorized": True, "sow_reference": "SOW-9",
            "authorized_by": "Client CISO — 2026-06-01", "roe_document": "roe.pdf",
            "campaigns": [],
        },
    }


def test_launch_refuses_unauthorized_scope_without_calling_gophish():
    spy = _SpyClient()
    scope = {"engagement_type": "vuln_assessment",
             "phishing": {"authorized": True, "sow_reference": "S", "authorized_by": "x",
                          "roe_document": "r", "campaigns": []}}

    with pytest.raises(gophish.PhishingNotAuthorized) as exc:
        gophish.launch_campaign(scope, {"name": "c1"}, client=spy)

    assert "pentest or red_team" in str(exc.value)
    assert spy.calls == []   # the boundary blocked before any network call


def test_launch_on_authorized_pentest_creates_campaign():
    spy = _SpyClient()
    result = gophish.launch_campaign(_authorized_scope("pentest"), {"name": "Q3 sim"}, client=spy)
    assert spy.calls == [{"name": "Q3 sim"}]
    assert result["id"] == 7
    assert result["name"] == "Q3 sim"


def test_launch_refuses_when_engagement_has_no_phishing_block():
    spy = _SpyClient()
    # A plain pentest engagement with no phishing authorization must NOT be launchable.
    with pytest.raises(gophish.PhishingNotAuthorized):
        gophish.launch_campaign({"engagement_type": "pentest"}, {"name": "c1"}, client=spy)
    assert spy.calls == []


def test_parse_results_normalizes_gophish_stats():
    raw = {"id": 7, "name": "Q3 sim", "stats": {
        "total": 100, "sent": 98, "opened": 60, "clicked": 22,
        "submitted_data": 5, "email_reported": 9, "error": 2,
    }}
    m = gophish.parse_results(raw)
    assert m["total"] == 100
    assert m["sent"] == 98
    assert m["opened"] == 60
    assert m["clicked"] == 22
    assert m["submitted_data"] == 5
    assert m["reported"] == 9          # email_reported → reported


def test_parse_results_tolerates_missing_stats():
    assert gophish.parse_results({"id": 1})["sent"] == 0

"""Report engine unit + render-smoke tests (Tier-1 CP Report tab).

Covers the CP -> HC bridge (``report_engine.adapter``) and the vendored HC
builders it feeds:

  * adapter.map_findings mapping shape (cve_ids str-OR-list decode; withdrawn
    always excluded; promoted gating; target==asset);
  * render-smoke for the Technical / Exec / Surus builders (non-empty,
    self-contained HTML carrying the brand wordmark + sev_* CSS tokens; an
    all-empty engagement drops every empty subsystem with no traceback);
  * security invariants that MUST NOT regress: _SAFE_THEME_VALUE rejects
    url()/@import/expression()/javascript:/backslash, _safe_href drops
    javascript:/data:, and a seeded secret is masked when redact is ON and
    present when redact=0 — across all three builders;
  * adapter store-method parity (MemoryStore vs PgStore) by signature, since a
    live PgStore needs a Postgres backend that can't be stood up in-suite.

These import the vendored modules through ``report_engine`` (its __init__ puts
the internal ``src`` package on sys.path), so ``from src... import ...`` inside
the byte-exact builders resolves to the vendored copies + CP shims.
"""

from __future__ import annotations

import inspect

import pytest

import report_engine  # noqa: F401 — side effect: report_engine/src on sys.path
from core.fingerprint import AggFinding
from report_engine import adapter

# A fake GitHub PAT: ghp_ + exactly 36 alphanumerics, matches secret_scan's
# github_token pattern. Synthetic (not a real credential) — used to prove the
# redaction sweep actually fires on report output.
FAKE_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # gitleaks:allow — synthetic, split so no literal token in source
assert len(FAKE_SECRET) == 4 + 36


# --------------------------------------------------------------------------- #
# Seeding helpers
# --------------------------------------------------------------------------- #
def _agg(engagement_id="eng-1", fingerprint="fp-crit", source="surus-nuclei",
         severity="critical", title="Remote Code Execution", asset="10.0.0.5",
         *, promoted=True, withdrawn=False, data=None) -> AggFinding:
    a = AggFinding(
        engagement_id, fingerprint, source, severity, title, asset,
        {"alice"}, "2026-09-01T00:00:00Z", "2026-09-10T00:00:00Z",
        dict(data or {}),
    )
    a.promoted = promoted
    a.withdrawn = withdrawn
    return a


class FakeStore:
    """The MINIMAL store surface the adapter is allowed to touch — exactly the
    three methods present on BOTH MemoryStore and PgStore. Mirrors their
    filtering (promoted gate + withdrawn chokepoint) so the adapter behaves
    identically to production without pulling in the FastAPI app."""

    def __init__(self, aggs=None, engagements=None, audit=None):
        self._aggs = list(aggs or [])
        self._engagements = dict(engagements or {})
        self._audit = list(audit or [])

    def list_findings(self, engagement_id=None, severity=None,
                      promoted=None, include_withdrawn=False):
        out = list(self._aggs)
        if engagement_id is not None:
            out = [a for a in out if a.engagement_id == engagement_id]
        if promoted is not None:
            out = [a for a in out if bool(a.promoted) is promoted]
        if not include_withdrawn:
            out = [a for a in out if not a.withdrawn]
        return out

    def list_engagements(self):
        return dict(self._engagements)

    def operator_audit_for(self, engagement_id):
        return [dict(r) for r in self._audit if r.get("engagement_id") == engagement_id]


def _seeded_store():
    """One promoted critical Surus finding (with a secret + a str-encoded cve_ids
    field), one promoted high manual finding (list-encoded cve_ids), and one
    WITHDRAWN finding that must never surface. Plus a surus + a non-surus audit
    row."""
    crit = _agg(
        fingerprint="fp-crit", source="surus-nuclei", severity="critical",
        data={
            # The PAT rides in the endpoint URL — a field EVERY builder renders for
            # a surus-nuclei finding (Technical promoted section, Exec Surus
            # subsection, Surus report nuclei table), so the redaction assertion is
            # meaningful in all three.
            "endpoint": f"https://10.0.0.5/callback?token={FAKE_SECRET}",
            "description": f"Token leaked in response body: {FAKE_SECRET}",
            "remediation": "Rotate the credential.",
            "cve_ids": '["CVE-2021-44228", "CVE-2021-45046"]',  # JSON-string form
            "category": "injection", "cvss": 9.8,
        },
    )
    high = _agg(
        fingerprint="fp-high", source="manual", severity="high",
        title="Reflected XSS", asset="app.example.com",
        data={
            "description": "User input reflected without encoding.",
            "cve_ids": ["CVE-2020-0001"],  # already-a-list form
            "category": "xss",
        },
    )
    gone = _agg(fingerprint="fp-gone", source="surus-cve", severity="critical",
                title="WITHDRAWN SHOULD NOT APPEAR", withdrawn=True)
    audit = [
        {"engagement_id": "eng-1", "operator_id": "alice", "seq": 1,
         "fingerprint": "a1", "ts": "2026-09-05T10:00:00Z", "event_type": "executed",
         "agent_name": "surus-runner", "command": "nuclei -u https://10.0.0.5",
         "target": "10.0.0.5", "output": "1 finding", "exit_code": 0},
        {"engagement_id": "eng-1", "operator_id": "alice", "seq": 2,
         "fingerprint": "a2", "ts": "2026-09-05T11:00:00Z", "event_type": "executed",
         "agent_name": "nmap", "command": "nmap -sV 10.0.0.5",
         "target": "10.0.0.5", "output": "22/tcp open", "exit_code": 0},
    ]
    return FakeStore([crit, high, gone],
                     {"eng-1": {"name": "Operation Test"}}, audit)


# --------------------------------------------------------------------------- #
# adapter.map_findings — mapping shape
# --------------------------------------------------------------------------- #
def test_map_findings_shape_and_target_equals_asset():
    store = _seeded_store()
    rows = adapter.map_findings(store, "eng-1")
    # withdrawn excluded -> 2 rows (crit + high), not 3.
    assert len(rows) == 2
    titles = {r["title"] for r in rows}
    assert "WITHDRAWN SHOULD NOT APPEAR" not in titles

    by_fp = {r["fingerprint"]: r for r in rows}
    crit = by_fp["fp-crit"]
    # HC finding-row invariants the builders rely on.
    assert crit["target"] == crit["asset"] == "10.0.0.5"
    assert crit["severity"] == "critical"
    assert crit["source"] == "surus-nuclei"
    assert crit["promoted"] is True
    assert isinstance(crit["data_json"], str)  # builders json.loads() this
    assert isinstance(crit["id"], int) and crit["id"] > 0


def test_map_findings_cve_ids_decoded_str_or_list():
    store = _seeded_store()
    by_fp = {r["fingerprint"]: r for r in adapter.map_findings(store, "eng-1")}
    # JSON-string form decodes to a list.
    assert by_fp["fp-crit"]["cve_ids"] == ["CVE-2021-44228", "CVE-2021-45046"]
    # Already-a-list form passes through as a list of strings.
    assert by_fp["fp-high"]["cve_ids"] == ["CVE-2020-0001"]
    for r in by_fp.values():
        assert isinstance(r["cve_ids"], list)


def test_map_findings_promoted_gate():
    # A store where only ONE finding is promoted; promoted_only must drop the other.
    store = FakeStore([
        _agg(fingerprint="p1", promoted=True),
        _agg(fingerprint="p2", promoted=False),
    ], {"eng-1": {"name": "e"}})
    assert len(adapter.map_findings(store, "eng-1")) == 2
    only = adapter.map_findings(store, "eng-1", promoted_only=True)
    assert [r["fingerprint"] for r in only] == ["p1"]


def test_map_findings_empty_when_unbound_or_missing():
    assert adapter.map_findings(None, "eng-1") == []
    assert adapter.map_findings(_seeded_store(), "") == []


def test_severity_rollup_matches_hc_shape():
    store = _seeded_store()
    rollup = adapter.severity_rollup(adapter.map_findings(store, "eng-1"))
    assert set(rollup) == {"counts", "worst", "total"}
    assert rollup["total"] == 2
    assert rollup["worst"] == "critical"
    assert rollup["counts"].get("critical") == 1
    assert rollup["counts"].get("high") == 1


def test_build_commands_projection_and_order():
    store = _seeded_store()
    cmds = adapter.build_commands(store, "eng-1")
    assert [c["command"] for c in cmds] == [
        "nuclei -u https://10.0.0.5", "nmap -sV 10.0.0.5"]  # chronological by ts
    assert all(set(c) >= {"command", "output", "exit_code", "timestamp"} for c in cmds)
    assert cmds[0]["timestamp"] == "2026-09-05T10:00:00Z"


# --------------------------------------------------------------------------- #
# Render-smoke — Technical / Exec / Surus
# --------------------------------------------------------------------------- #
def _render_all(store, engagement_id="eng-1", redact=True, theme=None):
    """Run all three vendored builders under a report_context binding."""
    from src.api.routes.report_full import _build_report_html, _build_surus_report_html
    from src.api.routes.exec_report import _build_exec_report_html
    eng = adapter.build_eng(engagement_id, store)
    theme = theme or {}
    with adapter.report_context(store, engagement_id, redact):
        findings = adapter.map_findings(store, engagement_id)
        commands = adapter.build_commands(store, engagement_id)
        tech = _build_report_html(eng, [], findings, commands=commands, theme=theme,
                                  want_print=False, tz="UTC", hour="24",
                                  include=None, redact=redact)
        exec_ = _build_exec_report_html(eng, [], findings, theme=theme,
                                        want_print=False, classification="Confidential",
                                        prepared_for="", report_title="", overrides={},
                                        include=None, redact=redact)
        surus = _build_surus_report_html(eng, theme=theme, want_print=False,
                                         redact=redact)
    return {"technical": tech, "exec": exec_, "surus": surus}


_BRAND_WORDMARK = "ĦΔΠΠΙΒΔŁ"  # ĦΔΠΠΙΒΔŁ


@pytest.mark.parametrize("kind", ["technical", "exec", "surus"])
def test_render_smoke_nonempty_selfcontained(kind):
    page = _render_all(_seeded_store())[kind]
    assert isinstance(page, str) and len(page) > 2000
    # Self-contained: inline stylesheet, brand wordmark, and sev_* CSS tokens
    # (the severity strip / palette parity surface).
    assert "<style" in page
    assert _BRAND_WORDMARK in page
    assert "--sev-critical:" in page
    assert "--sev-high:" in page


def test_render_smoke_empty_engagement_drops_cleanly():
    # Empty store: no findings, no audit, no subsystems. Every builder must render
    # a non-empty page with NO traceback (empty subsystems degrade to dropped).
    store = FakeStore([], {"eng-empty": {"name": "Empty Op"}}, [])
    pages = _render_all(store, "eng-empty")
    for kind, page in pages.items():
        assert isinstance(page, str) and len(page) > 1000, kind
        assert _BRAND_WORDMARK in page, kind


# --------------------------------------------------------------------------- #
# Security — theme sanitization, href scheme filter, redaction
# --------------------------------------------------------------------------- #
def test_safe_theme_value_rejects_injection():
    from src.api.routes.report_full import _SAFE_THEME_VALUE
    # Legit color-shaped values are accepted.
    for good in ("#fff", "#0a0a0a", "#0affce80", "rgb(10,20,30)",
                 "rgba(0,0,0,0.5)", "transparent", "currentColor"):
        assert _SAFE_THEME_VALUE.match(good.strip()), good
    # CSS-injection payloads are rejected.
    for bad in ("url(x)", "url(javascript:alert(1))", "@import 'x'",
                "expression(alert(1))", "javascript:alert(1)",
                "\\", "#fff;}body{display:none", "red;background:url(x)",
                "</style>"):
        assert not _SAFE_THEME_VALUE.match(bad.strip()), bad


def test_safe_href_drops_scripting_schemes():
    from src.api.routes.report_common import _safe_href
    assert _safe_href("javascript:alert(1)") == ""
    assert _safe_href("data:text/html,<script>") == ""
    assert _safe_href("vbscript:msgbox") == ""
    assert _safe_href("java\nscript:alert(1)") == ""  # whitespace-smuggling bypass
    # Legit schemes / scheme-less URLs survive.
    assert _safe_href("https://example.com/a") == "https://example.com/a"
    assert _safe_href("/relative/path") == "/relative/path"


def test_theme_injection_does_not_reach_report_css():
    # A junk theme value that names a scripting scheme must be rejected by the
    # builder's own sanitizer and never appear in the emitted CSS.
    poison = {"bg": "url(javascript:alert(1))", "sev_critical": "expression(alert(1))"}
    pages = _render_all(_seeded_store(), theme=poison)
    for kind, page in pages.items():
        assert "javascript:alert" not in page, kind
        assert "expression(alert" not in page, kind


@pytest.mark.parametrize("kind", ["technical", "exec", "surus"])
def test_secret_masked_when_redact_on_present_when_off(kind):
    store = _seeded_store()
    redacted = _render_all(store, redact=True)[kind]
    raw = _render_all(store, redact=False)[kind]
    # The seeded PAT must be scrubbed from the redacted deliverable...
    assert FAKE_SECRET not in redacted, f"{kind}: secret leaked with redact ON"
    # ...and present in the raw (redact=0) export (proves the token really is in
    # the rendered surface, so the mask above is meaningful — not a false pass).
    assert FAKE_SECRET in raw, f"{kind}: secret missing even with redact OFF"


# --------------------------------------------------------------------------- #
# Store-method parity — MemoryStore vs PgStore
# --------------------------------------------------------------------------- #
def test_adapter_store_methods_exist_on_both_stores_with_same_signature():
    """The adapter touches ONLY list_findings / list_engagements /
    operator_audit_for. Both MemoryStore (in-memory) and PgStore (Postgres-backed)
    must expose them with the same call signature, or the report routes would pass
    tests on MemoryStore and 500 in prod. A LIVE PgStore needs a Postgres backend
    that can't be stood up in this stdlib suite, so we assert method + signature
    parity statically instead of exercising a real connection."""
    pytest.importorskip("fastapi")
    from command_post.app import MemoryStore
    from command_post.db import PgStore

    for name in ("list_findings", "list_engagements", "operator_audit_for"):
        assert hasattr(MemoryStore, name), f"MemoryStore missing {name}"
        assert hasattr(PgStore, name), f"PgStore missing {name}"
        mem_sig = inspect.signature(getattr(MemoryStore, name))
        pg_sig = inspect.signature(getattr(PgStore, name))
        assert list(mem_sig.parameters) == list(pg_sig.parameters), (
            f"{name}: MemoryStore{mem_sig} != PgStore{pg_sig}")


def test_adapter_only_uses_shared_store_methods():
    """Guard the store contract: the adapter source must not reference a store
    method that isn't on BOTH stores."""
    src = inspect.getsource(adapter)
    for forbidden in ("store.get_finding", "store.set_promoted", "store.aggregates",
                      "store.write_aggregates", "store.events"):
        assert forbidden not in src, forbidden

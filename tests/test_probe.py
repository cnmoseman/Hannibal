"""Batched httpx probe — JSON parsing, TLS-signal derivation, best-effort subprocess."""
from __future__ import annotations

import asyncio
import json

from src.osint.active_funnel import probe


def _line(**kw):
    return json.dumps(kw)


def test_response_header_flag_detected_from_help():
    probe._RESP_HEADER_FLAG.clear()
    help_text = lambda: "  -irh, -include-response-header  include response headers in JSON"
    assert probe._response_header_flag("httpx-A", help_text=help_text) == "-include-response-header"


def test_response_header_flag_absent_when_unsupported():
    probe._RESP_HEADER_FLAG.clear()
    # An older binary whose help never mentions the flag → "" (so it's never added blind).
    assert probe._response_header_flag("httpx-B", help_text=lambda: "-json  -title  -tls-grab") == ""


def test_response_header_flag_is_cached():
    probe._RESP_HEADER_FLAG.clear()
    calls = []
    def help_once():
        calls.append(1)
        return "-include-response-header"
    probe._response_header_flag("httpx-C", help_text=help_once)
    probe._response_header_flag("httpx-C", help_text=help_once)   # cached — no second probe
    assert len(calls) == 1


def test_parse_probe_json_captures_header_and_cookie_signals():
    # When httpx emits a response-header map, cookie NAMES + non-cookie headers are captured
    # for product fingerprinting (values only, no token secrets kept beyond a cap).
    text = _line(input="https://vpn.acme.com", scheme="https", status_code=200,
                 header={"Server": "nginx", "X-Jenkins": "2.4",
                         "Set-Cookie": "SVPNCOOKIE=deadbeef; Path=/; Secure, extra=1"})
    r = probe.parse_probe_json(text)["vpn.acme.com"]
    assert "SVPNCOOKIE" in r["cookie_names"] and "extra" in r["cookie_names"]
    assert r["resp_headers"].get("x-jenkins") == "2.4"
    assert "set-cookie" not in r["resp_headers"]      # secret cookie values never persisted


def test_parse_probe_json_maps_core_fields():
    text = _line(input="https://web.acme.com", url="https://web.acme.com/home",
                 host="1.2.3.4", scheme="https", status_code=200, title="Acme Login",
                 webserver="nginx", tech=["nginx", "React"], a=["1.2.3.4", "1.2.3.5"],
                 cdn=True, cdn_name="cloudflare", jarm="abc", location="https://web.acme.com/home",
                 favicon="-12345")
    r = probe.parse_probe_json(text)["web.acme.com"]
    assert r["http_status"] == 200 and r["scheme"] == "https"
    assert r["title"] == "Acme Login" and r["server"] == "nginx"
    assert r["technologies"] == ["nginx", "React"]
    assert r["ip"] == "1.2.3.4" and r["cdn_name"] == "cloudflare"
    assert r["favicon_hash"] == "-12345" and r["jarm"] == "abc"
    assert r["final_url"] == "https://web.acme.com/home"
    assert r["_probed"] is True


def test_parse_probe_json_derives_tls_weakness():
    text = _line(input="https://old.acme.com", scheme="https", status_code=200,
                 tls={"tls_version": "tls10", "not_after": "2020-01-01T00:00:00Z",
                      "subject_cn": "old.acme.com", "issuer_cn": "old.acme.com"})
    tls = probe.parse_probe_json(text)["old.acme.com"]["tls"]
    assert tls["protocol"] == "TLSv1"        # weak protocol flagged for the scorer
    assert tls["expired"] is True            # not_after in the past
    assert tls["self_signed"] is True        # subject == issuer


def test_parse_probe_json_tolerates_junk_and_dict_tech():
    text = "not json\n" + _line(input="https://a.com", status_code=200,
                                 tech=[{"value": "WordPress"}, {"name": "PHP"}])
    r = probe.parse_probe_json(text)
    assert list(r) == ["a.com"]
    assert r["a.com"]["technologies"] == ["WordPress", "PHP"]


def test_probe_hosts_empty_when_binary_missing(monkeypatch):
    monkeypatch.setattr(probe, "_resolve_binary", lambda: None)
    assert asyncio.run(probe.probe_hosts(["https://x.com"])) == {}


def test_probe_hosts_parses_subprocess_output(monkeypatch):
    monkeypatch.setattr(probe, "_resolve_binary", lambda: "/usr/bin/httpx-toolkit")

    class _FakeProc:
        returncode = 0

        async def communicate(self, input=None):
            return (_line(input="https://x.com", status_code=200, webserver="nginx").encode(), b"")

    async def _fake_exec(*cmd, **kw):
        return _FakeProc()

    monkeypatch.setattr(probe.asyncio, "create_subprocess_exec", _fake_exec)
    r = asyncio.run(probe.probe_hosts(["https://x.com"]))
    assert r["x.com"]["server"] == "nginx" and r["x.com"]["http_status"] == 200


def _capture_cmd(monkeypatch, coro_factory):
    """Run a probe coroutine with the subprocess stubbed; return the argv it would have exec'd."""
    captured = {}

    class _FakeProc:
        returncode = 0

        async def communicate(self, input=None):
            return (b"", b"")

    async def _fake_exec(*cmd, **kw):
        captured["cmd"] = list(cmd)
        return _FakeProc()

    monkeypatch.setattr(probe, "_resolve_binary", lambda: "/usr/bin/httpx-toolkit")
    monkeypatch.setattr(probe.audit_exec, "create_subprocess_exec", _fake_exec)
    probe._RESP_HEADER_FLAG["/usr/bin/httpx-toolkit"] = ""   # skip the live `-h` capability probe
    asyncio.run(coro_factory())
    return captured["cmd"]


def test_liveness_probe_uses_minimal_flags_not_enrichment(monkeypatch):
    # The liveness pass must stay a cheap one-round-trip check — none of the heavy sub-ops that
    # amplified per-host work and blew the batch timeout.
    cmd = _capture_cmd(monkeypatch, lambda: probe.probe_hosts_result(["https://x.com"], timeout=1.0))
    for heavy in ("-jarm", "-favicon", "-tls-grab", "-tech-detect"):
        assert heavy not in cmd
    # …but the reliability flags research flagged as missing ARE present.
    assert "-no-fallback" in cmd
    assert "-retries" in cmd and cmd[cmd.index("-retries") + 1] == "1"
    assert "-timeout" in cmd and cmd[cmd.index("-timeout") + 1] == "7"   # bounds dead-host cost


def test_enrich_probe_includes_identity_signals(monkeypatch):
    # The enrichment pass carries the heavy TLS/identity/tech flags (now off the liveness path).
    cmd = _capture_cmd(monkeypatch, lambda: probe.enrich_hosts_result(["https://x.com"], timeout=1.0))
    for heavy in ("-jarm", "-favicon", "-tls-grab", "-tech-detect"):
        assert heavy in cmd


def test_parse_probe_json_prefers_https_when_no_fallback_emits_both():
    # `-no-fallback` emits an http AND an https line for one host; the node model keeps a single
    # row, and https (the canonical web surface) wins regardless of line order.
    both = (_line(input="http://x.com", scheme="http", status_code=200, title="plain") + "\n"
            + _line(input="https://x.com", scheme="https", status_code=200, title="secure"))
    r = probe.parse_probe_json(both)
    assert list(r) == ["x.com"]
    assert r["x.com"]["scheme"] == "https" and r["x.com"]["title"] == "secure"
    # Reversed order → still https.
    rev = probe.parse_probe_json("\n".join(both.splitlines()[::-1]))
    assert rev["x.com"]["scheme"] == "https"


def test_parse_probe_json_keeps_http_only_host():
    # An http-only host (no https line) is kept as-is — not dropped for lacking https.
    r = probe.parse_probe_json(_line(input="http://only.com", scheme="http", status_code=200))
    assert r["only.com"]["scheme"] == "http" and r["only.com"]["http_status"] == 200


# ── wide-port liveness: host-node + port-children grouping ─────────────────────

def test_parse_probe_json_groups_all_responding_ports():
    # The wide `-ports` liveness set emits one line per host:port. They group under the host, the
    # PRIMARY (https:443) drives the top-level fields, and every responder is kept in `ports`.
    lines = "\n".join([
        _line(input="app.com", url="https://app.com:8443", scheme="https", port=8443,
              status_code=200, title="alt-tls"),
        _line(input="app.com", url="http://app.com:8080", scheme="http", port=8080,
              status_code=200, title="proxy"),
        _line(input="app.com", url="https://app.com", scheme="https", port=443,
              status_code=200, title="main"),
    ])
    r = probe.parse_probe_json(lines)["app.com"]
    assert r["scheme"] == "https" and r["port"] == 443 and r["title"] == "main"   # primary = https:443
    ports = {p["port"] for p in r["ports"]}
    assert ports == {443, 8080, 8443}                     # every responding port kept
    p8080 = next(p for p in r["ports"] if p["port"] == 8080)
    assert p8080["scheme"] == "http" and p8080["title"] == "proxy"


def test_parse_probe_json_primary_prefers_default_then_lowest():
    # No 443/80: primary prefers https over http, then the default/lowest — here https:8443.
    lines = "\n".join([
        _line(input="h.com", url="http://h.com:8080", scheme="http", port=8080, status_code=200),
        _line(input="h.com", url="https://h.com:8443", scheme="https", port=8443, status_code=200),
    ])
    r = probe.parse_probe_json(lines)["h.com"]
    assert r["scheme"] == "https" and r["port"] == 8443


def test_port_of_falls_back_to_url_then_scheme_default():
    assert probe._port_of({"port": 8080}) == 8080
    assert probe._port_of({"url": "https://x:9443/"}) == 9443
    assert probe._port_of({"scheme": "https"}) == 443
    assert probe._port_of({"scheme": "http"}) == 80


def test_liveness_ports_narrows_on_stealthy_profiles():
    from src.osint.active_funnel.governor import get_profile
    wide = probe.liveness_ports(get_profile("normal"))
    narrow = probe.liveness_ports(get_profile("sneaky"))
    assert "8080" in wide and wide.count(",") >= 8            # normal → wide set
    assert narrow == "http:80,https:443"                     # stealthy → 80/443 only
    assert probe.liveness_ports(get_profile("paranoid")) == narrow

"""Team Server CLIENT: wire-format parity with the Command Post, local→wire mapping,
and the connection-config route. This Hannibal pushes its own findings up to a remote
Command Post; the Idempotency-Key it sends must match what the CP recomputes, so the
wire functions are pinned exactly."""
import hashlib
import json

from fastapi import HTTPException
from fastapi.testclient import TestClient

from src.findings_store import _fp
from src.main import create_app
from src.team_server import sync
from src.team_server.wire import idempotency_key


# ── wire parity with the Command Post ────────────────────────────────────────

def _key_reference(operator_id, engagement_id, findings):
    """Independent restatement of the CP's idempotency formula (field order + compact
    separators). If wire.idempotency_key drifts from this, replay breaks."""
    items = sorted(
        (f["fingerprint"], f["source"], f["severity"], f["title"], f["asset"],
         f["last_seen"], bool(f.get("withdrawn", False)), f.get("status_updated_at", ""),
         json.dumps(f["data"], sort_keys=True, separators=(",", ":")))
        for f in findings
    )
    canonical = json.dumps({"operator": operator_id, "engagement": engagement_id,
                            "items": items}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _f(**kw):
    base = {"fingerprint": "fp1", "source": "nuclei", "severity": "high",
            "title": "t", "asset": "a", "last_seen": "2026-08-10T00:00:00Z", "data": {}}
    base.update(kw)
    return base


def test_finding_to_wire_attaches_asset_tech():
    row = {"fingerprint": "fp1", "source": "nuclei", "severity": "high",
           "title": "wp login", "asset": "10.0.0.5", "last_seen": "2026-08-10T00:00:00Z"}
    techmap = {"10.0.0.5": ["WordPress", "PHP"]}
    assert sync._finding_to_wire(row, "eng", "alice", techmap)["data"]["tech"] == \
        ["WordPress", "PHP"]
    # host not in the map -> no tech key, no crash
    assert "tech" not in sync._finding_to_wire(
        {**row, "asset": "10.0.0.9"}, "eng", "alice", techmap)["data"]
    # match is case-insensitive on the host (map is lower-cased by _tech_by_asset)
    assert sync._finding_to_wire(
        {**row, "asset": "Web-01"}, "eng", "alice", {"web-01": ["Drupal"]})["data"]["tech"] == \
        ["Drupal"]
    # no map at all (legacy call) -> data unchanged
    assert "tech" not in sync._finding_to_wire(row, "eng", "alice")["data"]


# ── per-asset host blob (data["host"] — the CP Tactical Bento view) ──────────

def test_finding_to_wire_attaches_asset_host_blob():
    row = {"fingerprint": "fp1", "source": "nuclei", "severity": "high",
           "title": "wp login", "asset": "10.0.0.5", "last_seen": "2026-08-10T00:00:00Z"}
    hostmap = {"10.0.0.5": {"scheme": "https", "http_status": 200, "server": "nginx",
                            "ports": [{"port": 443, "service": "https"}], "screenshot": True}}
    techmap = {"10.0.0.5": ["WordPress"]}
    w = sync._finding_to_wire(row, "eng", "alice", techmap, hostmap)
    # host blob folds under data["host"]; tech STAYS a top-level data key (asset grid reads it)
    assert w["data"]["host"] == hostmap["10.0.0.5"]
    assert w["data"]["tech"] == ["WordPress"]
    # host not in the map -> no host key, no crash
    assert "host" not in sync._finding_to_wire(
        {**row, "asset": "10.0.0.9"}, "eng", "alice", techmap, hostmap)["data"]
    # case-insensitive host match (map is lower-cased by _host_by_asset)
    assert sync._finding_to_wire(
        {**row, "asset": "Web-01"}, "eng", "alice", None,
        {"web-01": {"scheme": "http"}})["data"]["host"] == {"scheme": "http"}
    # no host map at all (legacy call) -> no host key
    assert "host" not in sync._finding_to_wire(row, "eng", "alice", techmap)["data"]


def test_finding_to_wire_host_only_on_carrier_fingerprint():
    # The per-asset host blob rides ONE carrier finding (given via carrier_fps), not every
    # finding of the asset — so the wire/CP storage isn't N-fold duplicated.
    hostmap = {"h1": {"scheme": "https"}}
    base = {"source": "s", "asset": "h1", "title": "t"}
    carrier = {"aaa"}
    assert sync._finding_to_wire({**base, "fingerprint": "aaa"}, "e", "op", None,
                                 hostmap, carrier)["data"]["host"] == {"scheme": "https"}
    assert "host" not in sync._finding_to_wire({**base, "fingerprint": "bbb"}, "e", "op", None,
                                               hostmap, carrier)["data"]
    # carrier_fps=None (direct/legacy call) still attaches to every match
    assert sync._finding_to_wire({**base, "fingerprint": "bbb"}, "e", "op", None,
                                 hostmap)["data"]["host"] == {"scheme": "https"}


def test_host_blob_whitelists_and_shapes_fields():
    data = {
        "scheme": "https", "http_status": "200", "title": "Home", "server": "nginx",
        "ip": "10.0.0.5", "ptr": "web.example", "net_asn": "AS13335",
        "net_org": "Cloudflare", "hosting": "cloud", "os": "Linux 5.x",
        "open_ports": [{"port": "443", "proto": "tcp", "service": "https",
                        "product": "nginx", "version": "1.25", "scripts": []},
                       {"port": 22, "service": "ssh"}, {"no_port": True}, "junk"],
        "tls": {"protocol": "TLSv1.2", "expired": False},
        "headers": {"server": "nginx", "x-frame-options": "DENY"},
        "fingerprints": [{"product": "nginx", "role": "webserver"},
                         {"name": "cloudflare", "role": "cdn"},
                         {"product": "nginx"},          # dup label -> collapsed
                         "junk"],
        "shodan": {"org": "Cloudflare", "hostnames": ["a", "b"], "ports": [80, 443],
                   "vulns": [f"CVE-2021-{i}" for i in range(50)],
                   "cvss": {"CVE-2021-1": 9.8}, "secret_internal": "x"},
        "version_cves": [{"product": "nginx", "version": "1.25",
                          "cves": [{"cve_id": "CVE-2024-0001"}, {"cve_id": "cve-2024-0002"}]},
                         {"product": "openssl", "version": "3.0", "cves": [{"cve_id": "CVE-2024-0001"}]}],
        # security posture: keep grade + missing/weak/cors, DROP the bulky `present` map + empties
        "security": {"present": {"HSTS": "max-age=1"}, "missing": ["CSP", "X-Frame-Options"],
                     "weak": ["HSTS max-age is low (1s)"], "cookie_issues": [], "cors": "*",
                     "grade": "D"},
        "login_panel": True,
        "waf": "cloudflare",
        # a local screenshot PATH on the HC — MUST become a bool, never the path
        "screenshot": "/home/op/.hannibal/shots/web.png",
    }
    b = sync._host_blob(data)
    assert b["scheme"] == "https" and b["http_status"] == 200   # coerced to int
    assert b["server"] == "nginx" and b["os"] == "Linux 5.x"
    assert b["net_asn"] == "AS13335" and b["hosting"] == "cloud" and b["ptr"] == "web.example"
    # ports normalized to {port:int, service?, version?}; unparseable rows dropped
    assert b["ports"] == [{"port": 443, "service": "https", "version": "1.25"},
                          {"port": 22, "service": "ssh"}]
    assert b["tls"] == {"protocol": "TLSv1.2", "expired": False}
    assert b["headers"] == {"server": "nginx", "x-frame-options": "DENY"}
    # fingerprints reduced to deduped flat product/name LABELS (never the raw provenance dicts)
    assert b["fingerprints"] == ["nginx", "cloudflare"]
    # shodan whitelisted: org/hostnames/ports/vulns only (vulns hard-capped at 30); cvss + secret dropped
    assert set(b["shodan"]) == {"org", "hostnames", "ports", "vulns"}
    assert len(b["shodan"]["vulns"]) == 30
    # version_cves reduced to a flat, deduped, sorted, upper-cased list of CVE-id STRINGS
    assert b["version_cves"] == ["CVE-2024-0001", "CVE-2024-0002"]
    # security: grade + missing/weak/cors kept; the bulky `present` map + empty cookie_issues dropped
    assert b["security"] == {"grade": "D", "missing": ["CSP", "X-Frame-Options"],
                             "weak": ["HSTS max-age is low (1s)"], "cors": "*"}
    assert b["login_panel"] is True and b["waf"] == "cloudflare"
    assert b["screenshot"] is True and "/home/op" not in json.dumps(b)


def test_host_blob_reads_resp_headers_alias():
    # the funnel writer stores response headers under `resp_headers`; the blob accepts either
    b = sync._host_blob({"resp_headers": {"server": "apache"}})
    assert b["headers"] == {"server": "apache"}


def test_host_blob_empty_when_no_signals():
    assert sync._host_blob({}) == {}
    # internal / transient / heavy-image keys are dropped entirely — they never reach the CP
    assert sync._host_blob({"_probed": True, "_hdr_capture_done": True,
                            "overrides": {"scheme": "http"}, "fuzz_shots": ["/tmp/a.png"]}) == {}


def test_host_blob_extra_carries_raw_funnel_parity():
    # Everything the funnel knows that ISN'T a curated field rides `extra`, so the CP has literal
    # parity: ai_type/operator_type/score/final_url/jarm/web-ports + the loud per-host scan blobs.
    data = {
        "scheme": "https",                       # curated -> must NOT be duplicated in extra
        "technologies": ["nginx"],               # rides data["tech"] -> excluded from extra
        "ai_type": "corporate site", "operator_type": "web",
        "score": 82, "score_breakdown": {"admin": 10},
        "final_url": "https://web/redirected", "jarm": "29d3fd00029d",
        "ports": [{"port": 443, "scheme": "https", "http_status": 200}],   # web-port summary
        "nuclei": [{"template": "cve", "info": {"name": "x"}}],
        "_probed": True, "overrides": {"scheme": "x"}, "fuzz_shots": ["/tmp/a.png"],
    }
    ex = sync._host_blob(data)["extra"]
    assert ex["ai_type"] == "corporate site" and ex["operator_type"] == "web"
    assert ex["score"] == 82 and ex["final_url"].startswith("https://")
    assert ex["jarm"] and ex["nuclei"] and ex["ports"]           # loud scan blobs reach the CP
    assert "scheme" not in ex and "technologies" not in ex       # curated / tech excluded
    assert not ({"_probed", "overrides", "fuzz_shots"} & set(ex))  # internals/images dropped


def test_host_blob_sheds_giant_extra_before_curated_identity():
    big = "x" * 2000
    data = {"scheme": "https", "server": "nginx",
            "scans": {f"k{i}": big for i in range(400)}}   # ~200KB in `extra` after per-value caps
    b = sync._host_blob(data)
    assert b["scheme"] == "https" and b["server"] == "nginx"   # curated identity always survives
    assert "scans" not in b.get("extra", {})                   # the giant extra sub-key is shed
    assert len(json.dumps(b, separators=(",", ":"))) <= sync._HOST_BLOB_MAX


def test_host_blob_normalizes_waf_to_a_single_label():
    # match_signatures returns a list (kept for scoring); the CP wants a clean label, not "['x']".
    assert sync._host_blob({"waf": ["cloudflare", "akamai"]})["waf"] == "cloudflare, akamai"
    assert sync._host_blob({"waf": "imperva"})["waf"] == "imperva"
    assert sync._host_blob({"cdn_name": "fastly"})["waf"] == "fastly"   # cdn_name fallback


def test_host_blob_size_cap_drops_heavy_fields():
    # A blob whose tls blows past the ~160KB ceiling must shed the curated heavy fields in order
    # (shot, then tls…) while the light identity fields survive.
    big = "x" * 1000
    data = {
        "scheme": "https", "server": "nginx", "ip": "10.0.0.5",
        "tls": {f"k{i}": big for i in range(200)},         # ~200KB raw -> over the ceiling
        "headers": {f"h{i}": big for i in range(40)},
        "shodan": {"org": "o", "hostnames": [big] * 30},
    }
    b = sync._host_blob(data)
    assert "tls" not in b                                   # heaviest, dropped first
    assert b["scheme"] == "https" and b["server"] == "nginx"   # light fields kept
    assert len(json.dumps(b, separators=(",", ":"))) <= sync._HOST_BLOB_MAX


def test_host_by_asset_swallows_db_error(monkeypatch):
    # A DB failure must yield {} and let the sync proceed — enrichment never breaks the push.
    def boom():
        raise RuntimeError("db locked")
    monkeypatch.setattr(sync, "get_conn", boom)
    assert sync._host_by_asset("eng") == {}


def test_host_by_asset_skips_bad_json_row(monkeypatch):
    # One row with corrupt JSON is skipped; a sibling good row still maps. Proves per-row
    # best-effort (the whole map isn't lost to one bad node).
    class _Row(dict):
        def __getitem__(self, k):  # sqlite3.Row-style access used by the function
            return dict.__getitem__(self, k)

    rows = [_Row(value="web01", data_json="{not json"),
            _Row(value="WEB02", data_json=json.dumps({"scheme": "https", "server": "nginx"})),
            _Row(value="", data_json="{}")]

    class _Conn:
        def execute(self, *a):
            return type("C", (), {"fetchall": lambda self: rows})()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(sync, "get_conn", lambda: _Conn())
    out = sync._host_by_asset("eng")
    assert out == {"web02": {"scheme": "https", "server": "nginx"}}   # lower-cased, bad rows skipped


def test_idempotency_key_matches_reference_formula():
    batch = [_f(fingerprint="fp1"), _f(fingerprint="fp2", data={"cvss": 9.8})]
    assert idempotency_key("alice", "eng", batch) == _key_reference("alice", "eng", batch)


def test_idempotency_key_is_order_invariant():
    a, b = _f(fingerprint="fp1"), _f(fingerprint="fp2")
    assert idempotency_key("alice", "eng", [a, b]) == idempotency_key("alice", "eng", [b, a])


def test_idempotency_key_is_content_sensitive():
    base = [_f(severity="high")]
    changed = [_f(severity="critical")]  # a real re-scan update → different key → not a replay
    assert idempotency_key("alice", "eng", base) != idempotency_key("alice", "eng", changed)


def test_idempotency_key_distinguishes_withdraw_and_reactivate():
    # active -> withdrawn -> re-active must be THREE distinct keys, so none is swallowed as a
    # replay. `withdrawn` alone can't tell active from re-active (both False) — the monotonic
    # status_updated_at forces k3 != k1.
    active = _f(fingerprint="fp", withdrawn=False, status_updated_at="")
    withdrawn = _f(fingerprint="fp", withdrawn=True, status_updated_at="2026-08-30T01:00:00Z")
    reactivated = _f(fingerprint="fp", withdrawn=False, status_updated_at="2026-08-30T02:00:00Z")
    k1 = idempotency_key("alice", "eng", [active])
    k2 = idempotency_key("alice", "eng", [withdrawn])
    k3 = idempotency_key("alice", "eng", [reactivated])
    assert len({k1, k2, k3}) == 3


def test_finding_to_wire_marks_withdrawn():
    base = {"fingerprint": "fp", "source": "s", "severity": "high", "title": "t", "asset": "a"}
    clean = sync._finding_to_wire({**base, "active": 1}, "eng", "alice")
    assert clean["withdrawn"] is False and clean["withdrawn_reason"] == ""
    assert sync._finding_to_wire({**base, "active": 1, "false_positive": 1}, "eng", "alice")["withdrawn_reason"] == "false_positive"
    assert sync._finding_to_wire({**base, "active": 1, "out_of_scope": 1}, "eng", "alice")["withdrawn_reason"] == "out_of_scope"
    inactive = sync._finding_to_wire({**base, "active": 0}, "eng", "alice")
    assert inactive["withdrawn"] is True and inactive["withdrawn_reason"] == "inactive"


# ── local Hannibal row → CP wire form ────────────────────────────────────────

def test_finding_to_wire_maps_and_folds_data():
    row = {"fingerprint": "abc", "source": "funnel-nuclei", "severity": "critical",
           "title": "SQLi", "asset": "web01", "last_seen": "2026-08-10T10:00:00Z",
           "cve_ids": ["CVE-2021-1"], "cvss": 9.8, "exploitable": True,
           "endpoint": "/login", "id": 7}
    w = sync._finding_to_wire(row, "eng-1", "alice")
    assert w["engagement_id"] == "eng-1"
    assert w["fingerprint"] == "abc"
    assert w["operator_id"] == "alice"
    assert w["severity"] == "critical" and w["asset"] == "web01"
    # enrichment folds into data; identity/top-level fields do not leak in
    assert w["data"]["cvss"] == 9.8 and w["data"]["cve_ids"] == ["CVE-2021-1"]
    assert w["data"]["exploitable"] is True and w["data"]["endpoint"] == "/login"
    assert "id" not in w["data"] and "fingerprint" not in w["data"]


def test_finding_to_wire_synthesizes_missing_fingerprint_with_app_fp():
    row = {"fingerprint": None, "source": "OSINT", "severity": "low",
           "title": "Leak", "asset": " Corp.example ", "last_seen": "2026-08-10T00:00:00Z"}
    w = sync._finding_to_wire(row, "Eng-1", "alice")
    # A NULL-fp row is synthesized with the app's OWN _fp (strip + lower), so it matches
    # what every operator's Hannibal computes → the Command Post dedup holds.
    assert w["fingerprint"] == _fp("Eng-1", "OSINT", " Corp.example ", "Leak")


def test_finding_to_wire_defaults_severity():
    w = sync._finding_to_wire({"title": "t", "source": "s", "fingerprint": "f"}, "e", "alice")
    assert w["severity"] == "info"


def test_finding_to_wire_stable_key_for_timestampless_row():
    # A row with NO last_seen and NO created_at must NOT be stamped with a per-sync now():
    # last_seen is folded into the CP idempotency key, so a volatile fallback would mint a
    # fresh key every push and the CP would re-merge (delta[updated]++, new event row) an
    # unchanged finding forever. Two consecutive syncs of the SAME row → SAME key = replay.
    row = {"fingerprint": "fp-nots", "source": "nuclei", "severity": "high",
           "title": "t", "asset": "web01"}  # no last_seen, no created_at
    w1 = sync._finding_to_wire(row, "eng", "alice")
    w2 = sync._finding_to_wire(dict(row), "eng", "alice")  # a later, unchanged sync
    assert w1["last_seen"] == "" and w2["last_seen"] == ""   # synthesized, not now()
    assert (idempotency_key("alice", "eng", [w1])
            == idempotency_key("alice", "eng", [w2]))


def test_finding_to_wire_genuine_change_still_gets_new_key():
    # Idempotency must not be weakened for findings that actually change: a re-scan that
    # bumps severity (last_seen still absent) must produce a DIFFERENT key so the CP merges.
    base = {"fingerprint": "fp-x", "source": "nuclei", "severity": "high",
            "title": "t", "asset": "web01"}
    w_before = sync._finding_to_wire(base, "eng", "alice")
    w_after = sync._finding_to_wire({**base, "severity": "critical"}, "eng", "alice")
    assert (idempotency_key("alice", "eng", [w_before])
            != idempotency_key("alice", "eng", [w_after]))


def test_command_to_wire_shapes_activity():
    row = {"timestamp": "2026-08-10T09:00:00Z", "agent_name": "operator",
           "command": "nmap -sV web01", "target": "web01", "target_host": "web01",
           "target_ip": "192.0.2.5", "target_url": "", "exit_code": 0,
           "event_type": "executed"}
    c = sync._command_to_wire(row)
    assert c == {"ts": "2026-08-10T09:00:00Z", "agent_name": "operator",
                 "command": "nmap -sV web01", "target": "web01", "target_host": "web01",
                 "target_ip": "192.0.2.5", "target_url": "", "exit_code": 0,
                 "blocked": False, "output": "", "output_full_len": 0}
    # Resolution fields are optional on the wire: a row missing them (an older client, or a
    # command with no extractable target) shapes to empty strings, never a KeyError.
    legacy = sync._command_to_wire({"timestamp": "2026-08-10T09:00:00Z", "agent_name": "operator",
                                    "command": "whoami", "event_type": "executed"})
    assert legacy["target_host"] == "" and legacy["target_ip"] == "" and legacy["target_url"] == ""
    blocked = sync._command_to_wire({**row, "event_type": "blocked"})
    assert blocked["blocked"] is True


def test_command_to_wire_carries_capped_output():
    row = {"timestamp": "2026-08-10T09:00:00Z", "agent_name": "operator",
           "command": "nmap -sV web01", "target": "web01", "exit_code": 0,
           "event_type": "executed", "output": "22/tcp open ssh"}
    assert sync._command_to_wire(row)["output"] == "22/tcp open ssh"
    assert sync._command_to_wire(row)["output_full_len"] == len("22/tcp open ssh")
    # A huge stdout (nmap -p-) is capped on the wire; the full length travels so the CP can say so.
    big = sync._command_to_wire({**row, "output": "x" * (sync.CMD_OUTPUT_WIRE_CAP + 500)})
    assert len(big["output"]) == sync.CMD_OUTPUT_WIRE_CAP
    assert big["output_full_len"] == sync.CMD_OUTPUT_WIRE_CAP + 500
    # NULL output (a spawn-time row) is an empty string, not None.
    assert sync._command_to_wire({**row, "output": None})["output"] == ""


# ── config-problem / TLS guard ───────────────────────────────────────────────

def _cfg(**kw):
    from src.config import CommandPostConfig
    base = {"base_url": "https://cp:8443", "operator_id": "alice",
            "client_cert": "/c.crt", "client_key": "/c.key", "ca_cert": "/ca.crt",
            "verify_tls": True}
    base.update(kw)
    return CommandPostConfig(**base)


def test_config_problem_flags_missing_fields():
    assert sync._config_problem(_cfg(operator_id="")) and "operator id" in sync._config_problem(_cfg(operator_id=""))
    assert sync._config_problem(_cfg(base_url="")) is not None


def test_config_problem_requires_ca_when_verifying():
    # verify_tls on + no CA path → clear message (system trust never has the team CA)
    assert "Team CA" in (sync._config_problem(_cfg(ca_cert="")) or "")
    # verify off (lab) → CA not required
    assert sync._config_problem(_cfg(ca_cert="", verify_tls=False)) is None


# ── loopback gate on the client routes (config holds cert paths; push exfiltrates) ──

def test_client_routes_reject_remote_peer():
    # TestClient's default host is non-loopback ("testclient") → 403 on every route.
    client = TestClient(create_app())
    assert client.get("/api/team-server/config").status_code == 403
    assert client.patch("/api/team-server/config", json={"base_url": "x"}).status_code == 403
    assert client.post("/api/team-server/test").status_code == 403
    assert client.post("/api/team-server/push", json={"engagement_id": "e"}).status_code == 403


def test_local_gate_helper():
    from src.api.routes.team_server import _require_local

    class _Req:
        def __init__(self, host): self.client = type("C", (), {"host": host})()
    assert _require_local(_Req("127.0.0.1")) is None
    for host in ("172.26.1.9", "::ffff:10.0.0.1", "not-an-ip"):
        try:
            _require_local(_Req(host)); assert False, host
        except HTTPException as e:
            assert e.status_code == 403


# ── connection-config route (loopback client) ────────────────────────────────

def test_get_config_returns_defaults():
    client = TestClient(create_app(), client=("127.0.0.1", 5))
    r = client.get("/api/team-server/config")
    assert r.status_code == 200
    body = r.json()
    assert set(body) >= {"enabled", "base_url", "operator_id", "client_cert",
                         "client_key", "ca_cert", "verify_tls"}


def test_patch_config_only_persists_enabled_and_verify(tmp_path, monkeypatch):
    import src.api.routes.team_server as ts_routes
    cfg = tmp_path / "config.yaml"
    cfg.write_text("operator:\n  name: tester\n", encoding="utf-8")
    monkeypatch.setattr(ts_routes, "_CONFIG_PATH", cfg)

    client = TestClient(create_app(), client=("127.0.0.1", 5))
    # Post-enrol, PATCH accepts ONLY enabled + verify_tls. Identity/cert fields change
    # via /join or /config/ca, so even if a local caller sends them here they are dropped
    # (the narrowed model can't repoint client_cert to an arbitrary path).
    r = client.patch("/api/team-server/config", json={
        "enabled": True, "verify_tls": False,
        "base_url": "https://evil.example:8443", "operator_id": "attacker",
        "client_cert": "/etc/shadow"})
    assert r.status_code == 200
    import yaml
    written = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert written["command_post"]["enabled"] is True
    assert written["command_post"]["verify_tls"] is False
    # The narrowed model dropped the identity/cert fields entirely.
    assert "base_url" not in written["command_post"]
    assert "operator_id" not in written["command_post"]
    assert "client_cert" not in written["command_post"]
    # untouched sections survive the atomic rewrite
    assert written["operator"]["name"] == "tester"

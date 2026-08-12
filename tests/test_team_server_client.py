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
         f["last_seen"], json.dumps(f["data"], sort_keys=True, separators=(",", ":")))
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
           "command": "nmap -sV web01", "target": "web01", "exit_code": 0,
           "event_type": "executed"}
    c = sync._command_to_wire(row)
    assert c == {"ts": "2026-08-10T09:00:00Z", "agent_name": "operator",
                 "command": "nmap -sV web01", "target": "web01", "exit_code": 0,
                 "blocked": False}
    blocked = sync._command_to_wire({**row, "event_type": "blocked"})
    assert blocked["blocked"] is True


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


def test_patch_config_roundtrips_to_yaml(tmp_path, monkeypatch):
    import src.api.routes.team_server as ts_routes
    cfg = tmp_path / "config.yaml"
    cfg.write_text("operator:\n  name: tester\n", encoding="utf-8")
    monkeypatch.setattr(ts_routes, "_CONFIG_PATH", cfg)

    client = TestClient(create_app(), client=("127.0.0.1", 5))
    r = client.patch("/api/team-server/config", json={
        "base_url": "https://cp.team:8443", "operator_id": "alice", "enabled": True})
    assert r.status_code == 200
    import yaml
    written = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert written["command_post"]["base_url"] == "https://cp.team:8443"
    assert written["command_post"]["operator_id"] == "alice"
    assert written["command_post"]["enabled"] is True
    # untouched sections survive the atomic rewrite
    assert written["operator"]["name"] == "tester"

"""Per-asset triage aggregation behind the Command Post asset grid (core.assets)."""

from __future__ import annotations

from core import assets as A


def _f(asset, severity="info", *, tech=None, cve_ids=None, kev=False):
    data = {}
    if tech is not None:
        data["tech"] = tech
    if cve_ids is not None:
        data["cve_ids"] = cve_ids
    if kev:
        data["kev"] = True
    return {"asset": asset, "severity": severity, "data": data}


def test_collapses_findings_into_one_row_per_asset():
    rows = A.asset_grid([_f("10.0.0.1", "high"), _f("10.0.0.1", "low"),
                         _f("10.0.0.2", "medium")])
    by = {r["asset"]: r for r in rows}
    assert by["10.0.0.1"]["count"] == 2 and by["10.0.0.1"]["worst"] == "high"
    assert by["10.0.0.2"]["count"] == 1


def test_unions_tech_and_cves_and_flags_kev():
    rows = A.asset_grid([
        _f("web-01", "critical", tech=["WordPress"], cve_ids=["CVE-2021-26855"], kev=True),
        _f("web-01", "high", tech="apache", cve_ids=["cve-2021-26855", "CVE-2020-0001"]),
    ])
    r = rows[0]
    assert r["asset"] == "web-01"
    assert r["tech"] == ["apache", "wordpress"]          # lower-cased, unioned, sorted
    assert r["cves"] == ["CVE-2020-0001", "CVE-2021-26855"]  # upper-cased, deduped
    assert r["kev"] is True


def test_priority_orders_kev_and_blast_radius_up():
    # A KEV critical outranks a lone non-KEV critical; volume lifts a high.
    rows = A.asset_grid([
        _f("kev-crit", "critical", kev=True),
        _f("lone-crit", "critical"),
        *[_f("busy-high", "high") for _ in range(6)],
    ])
    order = [r["asset"] for r in rows]
    assert order[0] == "kev-crit"                 # KEV surcharge wins
    assert order.index("busy-high") < len(order)  # present, lifted by volume
    assert rows[0]["priority"] > rows[order.index("lone-crit")]["priority"]


def test_badges_assigned_operators_by_name_and_cve():
    findings = [_f("1.1.1.1", "high", cve_ids=["CVE-2021-1"]),
                _f("2.2.2.2", "high")]
    asgs = [{"operator_id": "alice", "target_type": "ip", "target_value": "2.2.2.2"},
            {"operator_id": "bob", "target_type": "cve", "target_value": "cve-2021-1"}]
    by = {r["asset"]: r for r in A.asset_grid(findings, asgs)}
    assert by["2.2.2.2"]["operators"] == ["alice"]   # name match
    assert by["1.1.1.1"]["operators"] == ["bob"]     # cve match lands on the asset


def test_skips_blank_asset_and_tolerates_non_dict_data():
    rows = A.asset_grid([{"asset": "", "severity": "high", "data": {}},
                         {"asset": "x", "severity": "high", "data": None}])
    assert [r["asset"] for r in rows] == ["x"]        # blank dropped, None data safe
    assert rows[0]["tech"] == [] and rows[0]["cves"] == []


def test_asset_detail_gathers_all_findings_and_enrichment():
    findings = [
        _f("web-01", "critical", tech=["WordPress"], cve_ids=["CVE-1"], kev=True),
        {"asset": "web-01", "severity": "low", "source": "nuclei", "title": "info leak",
         "reported_by": ["bob", "alice"],
         "data": {"endpoint": "https://web-01/wp-login.php", "description": "exposed",
                  "remediation": "restrict", "cvss": 4.3}},
        _f("other", "high"),   # different asset, must not bleed in
    ]
    d = A.asset_detail(findings, "WEB-01")     # case-insensitive
    assert d["asset"] == "web-01" and d["count"] == 2 and d["kev"] is True
    assert len(d["findings"]) == 2
    top = d["findings"][0]                      # most-severe first
    assert top["severity"] == "critical" and top["cve_ids"] == ["CVE-1"]
    leak = d["findings"][1]
    assert leak["endpoint"] == "https://web-01/wp-login.php"
    assert leak["remediation"] == "restrict" and leak["cvss"] == 4.3
    assert leak["reported_by"] == ["alice", "bob"]


def test_asset_detail_none_for_unknown_asset():
    assert A.asset_detail([_f("a", "high")], "nope") is None
    assert A.asset_detail([_f("a", "high")], "") is None


def test_asset_detail_merges_host_blob_first_non_empty_per_field():
    findings = [
        {"asset": "web-01", "severity": "critical", "data": {
            "tech": ["WordPress"],
            "host": {"scheme": "https", "http_status": 200, "server": "",
                     "ports": [{"port": 443, "service": "https"}], "screenshot": True}}},
        {"asset": "web-01", "severity": "low", "data": {
            "host": {"scheme": "http", "server": "nginx", "os": "linux",
                     "ports": []}}},  # scheme already set -> first wins; server fills in
    ]
    d = A.asset_detail(findings, "web-01")
    h = d["host"]
    assert h["scheme"] == "https"          # first non-empty wins across findings
    assert h["http_status"] == 200
    assert h["server"] == "nginx"          # blank on the first finding, filled by the second
    assert h["os"] == "linux"
    assert h["ports"] == [{"port": 443, "service": "https"}]  # empty list skipped
    assert h["screenshot"] is True


def test_asset_detail_omits_host_when_no_host_data():
    d = A.asset_detail([_f("web-01", "high", tech=["apache"])], "web-01")
    assert "host" not in d


def test_admin_assets_endpoint_is_lead_gated_and_reflects_pushed_tech(monkeypatch):
    import importlib
    import pytest

    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())

    alice = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
    push = {"engagement_id": "eng-1", "findings": [{
        "fingerprint": "f1", "source": "nuclei", "severity": "critical",
        "title": "wp login exposed", "asset": "web-01",
        "data": {"tech": ["WordPress"], "cve_ids": ["CVE-2021-26855"], "kev": True}}]}
    assert c.post("/v1/push", json=push, headers=alice).status_code == 200

    assert c.get("/admin/assets").status_code == 401                 # lead-gated
    r = c.get("/admin/assets", params={"engagement_id": "eng-1"}, auth=("lead-user", "lead-pw"))
    assert r.status_code == 200
    row = r.json()["assets"][0]
    assert row["asset"] == "web-01"
    assert "wordpress" in row["tech"] and row["kev"] is True
    assert row["cves"] == ["CVE-2021-26855"]


# ── command attribution + command-only cards (core.assets) ───────────────────

def _c(command, *, target="", host="", ip="", url="", agent="operator", exit_code=0,
       reported_by=("alice",)):
    return {"command": command, "target": target, "target_host": host, "target_ip": ip,
            "target_url": url, "agent_name": agent, "exit_code": exit_code,
            "reported_by": list(reported_by), "ts": "2026-08-10T09:00:00Z", "blocked": False}


def test_commands_none_is_byte_for_byte_the_finding_only_grid():
    # The backward-compat gate: omitting commands must not add keys or synthetic rows.
    rows = A.asset_grid([_f("web-01", "high")])
    assert rows == [{"asset": "web-01", "tech": [], "cves": [], "kev": False, "worst": "high",
                     "count": 1, "priority": A._priority("high", 1, False), "operators": []}]
    assert "commands" not in rows[0] and "command_only" not in rows[0]


def test_command_attributed_to_asset_by_resolved_ip():
    # Asset keyed by hostname, enriched with its IP; a command run against that IP matches it.
    findings = [{"asset": "jenkins.example", "severity": "high",
                 "data": {"host": {"ip": "192.0.2.31"}}}]
    cmds = [_c("nmap -sV 192.0.2.31", target="192.0.2.31", host="192.0.2.31", ip="192.0.2.31")]
    detail = A.asset_detail(findings, "jenkins.example", commands=cmds)
    assert [c["command"] for c in detail["commands"]] == ["nmap -sV 192.0.2.31"]
    # and the grid row carries the count, no synthetic card is created
    grid = A.asset_grid(findings, None, cmds)
    assert len(grid) == 1 and grid[0]["command_count"] == 1 and grid[0]["command_only"] is False


def test_command_against_url_matches_asset_by_resolved_ip():
    # `curl https://dns.google` resolved to 8.8.8.8 on the operator box -> matches the 8.8.8.8 asset.
    findings = [{"asset": "8.8.8.8", "severity": "medium", "data": {}}]
    cmds = [_c("curl https://dns.google", target="https://dns.google",
               host="dns.google", ip="8.8.8.8", url="https://dns.google")]
    detail = A.asset_detail(findings, "8.8.8.8", commands=cmds)
    assert detail["commands"][0]["command"] == "curl https://dns.google"


def test_command_only_target_gets_a_synthetic_card_keyed_by_ip():
    # No finding names 8.8.8.8; a hostname-command and an IP-command sharing that IP collapse to one.
    cmds = [_c("curl https://dns.google", host="dns.google", ip="8.8.8.8", url="https://dns.google"),
            _c("nmap 8.8.8.8", target="8.8.8.8", host="8.8.8.8", ip="8.8.8.8")]
    grid = A.asset_grid([_f("web-01", "high")], None, cmds)
    by = {r["asset"]: r for r in grid}
    assert "8.8.8.8" in by                                   # synthesized card exists
    assert by["8.8.8.8"]["command_only"] is True and by["8.8.8.8"]["command_count"] == 2
    assert by["8.8.8.8"]["count"] == 0 and by["8.8.8.8"]["worst"] == "unknown"
    assert by["web-01"]["command_only"] is False             # the real asset is untouched


def test_command_only_asset_detail_returns_card_not_none():
    cmds = [_c("nmap 8.8.8.8", target="8.8.8.8", host="8.8.8.8", ip="8.8.8.8")]
    # No findings for 8.8.8.8, but a command hit it -> a minimal card, not a 404/None.
    detail = A.asset_detail([], "8.8.8.8", commands=cmds)
    assert detail is not None and detail["command_only"] is True
    assert detail["commands"][0]["command"] == "nmap 8.8.8.8"
    # Without commands supplied, the same lookup is still None (unchanged behavior).
    assert A.asset_detail([], "8.8.8.8") is None


def test_unrelated_command_is_not_attributed():
    findings = [{"asset": "8.8.8.8", "severity": "low", "data": {}}]
    cmds = [_c("nmap 1.1.1.1", target="1.1.1.1", host="1.1.1.1", ip="1.1.1.1")]
    detail = A.asset_detail(findings, "8.8.8.8", commands=cmds)
    assert detail["commands"] == []                          # different IP -> no match


def test_activity_push_surfaces_command_on_matching_asset_and_card(monkeypatch):
    """End to end: a command pushed to /v1/activity with its resolution is attributed to the
    matching asset's detail, and a command-only target gets its own card in the grid."""
    import importlib

    import pytest

    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())
    alice = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}

    # A finding keyed by hostname, enriched with its IP, so a command against the IP matches it.
    push = {"engagement_id": "eng-1", "findings": [{
        "fingerprint": "f1", "source": "nuclei", "severity": "high", "title": "x",
        "asset": "jenkins.example", "data": {"host": {"ip": "192.0.2.31"}}}]}
    assert c.post("/v1/push", json=push, headers=alice).status_code == 200

    activity = {"engagement_id": "eng-1", "commands": [
        {"ts": "2026-08-10T09:00:00Z", "agent_name": "operator", "command": "nmap -sV 192.0.2.31",
         "target": "192.0.2.31", "target_host": "192.0.2.31", "target_ip": "192.0.2.31",
         "exit_code": 0},
        {"ts": "2026-08-10T09:05:00Z", "agent_name": "operator", "command": "curl https://dns.google",
         "target": "https://dns.google", "target_host": "dns.google", "target_ip": "8.8.8.8",
         "target_url": "https://dns.google", "exit_code": 0}]}
    assert c.post("/v1/activity", json=activity, headers=alice).status_code == 200

    lead = ("lead-user", "lead-pw")
    # The IP-targeted command shows on the hostname asset's detail.
    d = c.get("/admin/assets/detail", params={"asset": "jenkins.example", "engagement_id": "eng-1"},
              auth=lead).json()
    assert [x["command"] for x in d["commands"]] == ["nmap -sV 192.0.2.31"]

    # The command-only target (dns.google -> 8.8.8.8) is reachable as its own card...
    grid = c.get("/admin/assets", params={"engagement_id": "eng-1"}, auth=lead).json()["assets"]
    by = {r["asset"]: r for r in grid}
    assert by["8.8.8.8"]["command_only"] is True
    # ...and its detail carries the command even though no finding names it.
    d2 = c.get("/admin/assets/detail", params={"asset": "8.8.8.8", "engagement_id": "eng-1"},
               auth=lead).json()
    assert d2["commands"][0]["command"] == "curl https://dns.google"


# ── command OUTPUT on the asset card (detail only) ───────────────────────────

def _cp_client(monkeypatch):
    import importlib

    import pytest

    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    app_mod = importlib.import_module("command_post.app")
    c = TestClient(app_mod.create_app())
    alice = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
    return c, alice, ("lead-user", "lead-pw"), app_mod


def _cmd(output=None, full_len=None, **kw):
    c = {"ts": "2026-08-10T09:00:00Z", "agent_name": "operator", "command": "nmap -sV 192.0.2.31",
         "target": "192.0.2.31", "target_host": "192.0.2.31", "target_ip": "192.0.2.31",
         "exit_code": 0}
    if output is not None:
        c["output"] = output
    if full_len is not None:
        c["output_full_len"] = full_len
    c.update(kw)
    return c


def _detail_cmds(c, lead):
    return c.get("/admin/assets/detail", params={"asset": "192.0.2.31", "engagement_id": "eng-1"},
                 auth=lead).json()["commands"]


def test_command_output_shows_on_asset_detail_only(monkeypatch):
    c, alice, lead, _ = _cp_client(monkeypatch)
    body = {"engagement_id": "eng-1", "commands": [_cmd("22/tcp open ssh", 15)]}
    assert c.post("/v1/activity", json=body, headers=alice).status_code == 200

    cmds = _detail_cmds(c, lead)
    assert cmds[0]["output"] == "22/tcp open ssh"
    assert cmds[0]["output_full_len"] == 15

    # The grid (and the 8s metrics poll) never carry output: it is loaded per asset on open.
    grid = c.get("/admin/assets", params={"engagement_id": "eng-1"}, auth=lead).json()["assets"]
    assert "output" not in str(grid)


def test_command_output_is_capped_on_ingest(monkeypatch):
    c, alice, lead, app_mod = _cp_client(monkeypatch)
    cap = app_mod._AUDIT_OUTPUT_DISPLAY_CAP
    body = {"engagement_id": "eng-1", "commands": [_cmd("y" * (cap + 50))]}
    assert c.post("/v1/activity", json=body, headers=alice).status_code == 200
    cmd = _detail_cmds(c, lead)[0]
    assert len(cmd["output"]) == cap
    # No output_full_len on the wire -> the CP falls back to the length it received.
    assert cmd["output_full_len"] == cap + 50


def test_output_backfills_an_existing_row_and_never_overwrites(monkeypatch):
    c, alice, lead, _ = _cp_client(monkeypatch)
    # An older client pushed the command with no output...
    assert c.post("/v1/activity", json={"engagement_id": "eng-1", "commands": [_cmd()]},
                  headers=alice).status_code == 200
    assert _detail_cmds(c, lead)[0]["output"] == ""
    # ...the upgraded client's resync fills it in (same fingerprint: output is not part of it)...
    c.post("/v1/activity", json={"engagement_id": "eng-1", "commands": [_cmd("first", 5)]},
           headers=alice)
    cmds = _detail_cmds(c, lead)
    assert len(cmds) == 1 and cmds[0]["output"] == "first"
    # ...and a later push never replaces output already held.
    c.post("/v1/activity", json={"engagement_id": "eng-1", "commands": [_cmd("second", 6)]},
           headers=alice)
    assert _detail_cmds(c, lead)[0]["output"] == "first"


def test_bad_output_types_degrade_not_500(monkeypatch):
    c, alice, lead, _ = _cp_client(monkeypatch)
    body = {"engagement_id": "eng-1", "commands": [_cmd(12345, "lots")]}
    assert c.post("/v1/activity", json=body, headers=alice).status_code == 200
    cmd = _detail_cmds(c, lead)[0]
    assert cmd["output"] == "12345" and cmd["output_full_len"] == 5


def test_operator_agent_read_commands_carries_capped_output(tmp_path):
    import sqlite3

    from operator_agent import sync as agent_sync

    db = tmp_path / "h.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE audit_log (engagement_id TEXT, event_type TEXT, agent_name TEXT, "
                 "command TEXT, target TEXT, exit_code INTEGER, output TEXT, timestamp TEXT)")
    big = "z" * (agent_sync.CMD_OUTPUT_WIRE_CAP + 10)
    conn.execute("INSERT INTO audit_log VALUES ('e','executed','op','ls','h',0,?, 't1')", (big,))
    conn.execute("INSERT INTO audit_log VALUES ('e','executed','op','id','h',0,NULL,'t2')")
    conn.commit()
    conn.close()
    rows = agent_sync.read_commands(str(db), "e")
    assert len(rows[0]["output"]) == agent_sync.CMD_OUTPUT_WIRE_CAP
    assert rows[0]["output_full_len"] == agent_sync.CMD_OUTPUT_WIRE_CAP + 10
    assert rows[1]["output"] == "" and rows[1]["output_full_len"] == 0


def test_huge_output_full_len_is_clamped(monkeypatch):
    c, alice, lead, _ = _cp_client(monkeypatch)
    body = {"engagement_id": "eng-1", "commands": [_cmd("ok", 10**12)]}
    assert c.post("/v1/activity", json=body, headers=alice).status_code == 200
    assert _detail_cmds(c, lead)[0]["output_full_len"] == 2**31 - 1

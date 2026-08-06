"""Phase 3: fold a Scan-panel run's raw output into the host row (findings + server)."""
from __future__ import annotations

import asyncio
import json

import src.database as db
from src.osint.active_funnel.model import Funnel, Node, NodeType
from src.osint.active_funnel.store import load_funnel, save_funnel
from src.osint.active_funnel.scan_enrich import (
    enrich_from_scan, fold_terminal_scan, fuzz_hit_urls, parse_feroxbuster, parse_ffuf,
    parse_nikto, parse_nmap_text, parse_nuclei,
)

_FFUF = """admin                   [Status: 200, Size: 1234, Words: 10, Lines: 5]
login                   [Status: 302, Size: 0, Words: 1, Lines: 1]
admin                   [Status: 200, Size: 1234, Words: 10, Lines: 5]"""

_FEROX = """200      GET       10l       20w      300c http://shop.example/admin
403      GET        5l       10w      120c http://shop.example/private"""

_NUCLEI = """[wordpress-detect] [http] [info] https://shop.example
[CVE-2021-1234] [http] [high] https://shop.example/x
some banner line that is not a finding"""

_NIKTO = """+ Server: nginx/1.18.0
+ Target IP: 1.2.3.4
+ /admin/: Admin login page found.
+ OSVDB-3092: /manager/: This might be interesting."""


def _node():
    return Node("shop.example", NodeType.HOST, data={})


# ── parsers ────────────────────────────────────────────────────────────────────

def test_parse_ffuf_dedups_and_reads_status():
    hits = parse_ffuf(_FFUF)
    assert {h["path"] for h in hits} == {"/admin", "/login"}          # dup dropped
    assert next(h for h in hits if h["path"] == "/login")["status"] == 302


def test_parse_feroxbuster_derives_path_from_url():
    hits = parse_feroxbuster(_FEROX)
    assert {h["path"] for h in hits} == {"/admin", "/private"}
    assert all(isinstance(h["status"], int) for h in hits)


def test_fuzz_hit_urls_filters_by_status_and_rebuilds_absolute_urls():
    data = {
        "scheme": "https", "port": 8443,
        "fuzz": [
            {"path": "/admin", "status": 200},
            {"path": "/login", "status": 302},
            {"path": "/private", "status": 403},
            {"path": "/dup", "status": 200}, {"path": "/dup", "status": 200},
        ],
    }
    # Only the selected codes, rebuilt as absolute URLs on the node's scheme + non-standard port.
    urls = fuzz_hit_urls("shop.example", data, "ffuf", {200, 302})
    assert urls == [
        "https://shop.example:8443/admin",
        "https://shop.example:8443/login",
        "https://shop.example:8443/dup",   # de-duped
    ]
    assert "https://shop.example:8443/private" not in urls   # 403 excluded


def test_fuzz_hit_urls_defaults_and_empty():
    # Standard port omitted; ferox reads the 'ferox' key; no matches → empty.
    data = {"scheme": "http", "port": 80, "ferox": [{"path": "/x", "status": 200}]}
    assert fuzz_hit_urls("h.example", data, "feroxbuster", {200}) == ["http://h.example/x"]
    assert fuzz_hit_urls("h.example", data, "feroxbuster", {301}) == []
    assert fuzz_hit_urls("h.example", {}, "ffuf", {200}) == []


def test_parse_nuclei_reads_severity_skips_non_findings():
    res = parse_nuclei(_NUCLEI)
    assert res["count"] == 2
    sevs = {f["name"]: f["severity"] for f in res["findings"]}
    assert sevs["CVE-2021-1234"] == "high" and sevs["wordpress-detect"] == "info"


_NIKTO_NOISY = """- Nikto v2.5.0
+ Target IP:          10.0.0.5
+ Target Hostname:    shop.example
+ Target Port:        443
+ Nikto install is out of date, current version is 2.5.1
+ Start Time:         2026-08-05 10:00:00
+ Server: Apache/2.4.6
+ /admin/: Admin login page found.
+ OSVDB-3092: /manager/: This might be interesting.
+ Apache/2.4.6 appears to be outdated (current is at least 2.4.54).
+ 8725 requests: 0 error(s) and 3 item(s) reported on remote host
+ End Time:           2026-08-05 10:00:12 (12 seconds)
+ 1 host(s) tested"""


def test_parse_nikto_drops_banner_noise_keeps_findings():
    res = parse_nikto(_NIKTO_NOISY)
    names = [f["name"] for f in res["findings"]]
    assert res["count"] == 3                                   # only the 3 real findings
    assert res["server"] == "Apache/2.4.6"
    assert any("Admin login page found" in n for n in names)
    assert any(n.startswith("OSVDB-3092") for n in names)
    assert any("appears to be outdated" in n for n in names)   # server-outdated is a real finding
    # the server-outdated finding grades medium; the OSVDB one grades high
    sev = {f["name"][:10]: f["severity"] for f in res["findings"]}
    assert next(f["severity"] for f in res["findings"] if "OSVDB-3092" in f["name"]) == "high"
    assert next(f["severity"] for f in res["findings"] if "appears to be outdated" in f["name"]) == "medium"
    joined = " ".join(names).lower()
    for noise in ("host(s) tested", "item(s) reported", "error(s)", "start time",
                  "end time", "target ip", "install is out of date"):
        assert noise not in joined


def test_parse_nikto_grades_and_grabs_server():
    res = parse_nikto(_NIKTO)
    assert res["server"] == "nginx/1.18.0"
    assert res["count"] == 2                                          # banner/target lines skipped
    sevs = [f["severity"] for f in res["findings"]]
    assert "high" in sevs                                             # OSVDB line -> high


# ── enrich_from_scan folds into the right node.data keys ────────────────────────

def test_enrich_nuclei_into_nuclei_key():
    n = _node()
    asyncio.run(enrich_from_scan(n, "nuclei", _NUCLEI))
    assert n.data["nuclei"]["count"] == 2


def test_enrich_ffuf_into_fuzz_and_ferox_into_ferox():
    n = _node()
    asyncio.run(enrich_from_scan(n, "ffuf", _FFUF))
    assert len(n.data["fuzz"]) == 2
    n2 = _node()
    asyncio.run(enrich_from_scan(n2, "feroxbuster", _FEROX))
    assert len(n2.data["ferox"]) == 2


def test_enrich_nikto_sets_server_unless_overridden():
    n = _node()
    asyncio.run(enrich_from_scan(n, "nikto", _NIKTO))
    assert n.data["nikto"]["count"] == 2 and n.data["server"] == "nginx/1.18.0"
    # operator override wins
    n2 = Node("shop.example", NodeType.HOST, data={"server": "Apache", "overrides": {"server": "Apache"}})
    asyncio.run(enrich_from_scan(n2, "nikto", _NIKTO))
    assert n2.data["server"] == "Apache"


# ── hybrid / AI fallback ────────────────────────────────────────────────────────

def test_ai_fallback_for_unknown_tool():
    n = _node()
    rows = {"findings": [{"name": "Vulnerable plugin: contact-form", "severity": "high"}],
            "paths": ["/wp-content/plugins/x"], "server": "Apache", "ports": []}

    async def fake(prompt: str) -> str:
        assert "wpscan" in prompt
        return "sure:\n" + json.dumps(rows)

    out = asyncio.run(enrich_from_scan(n, "wpscan", "WordPress 6.1\n[+] contact-form outdated\n" * 3,
                                       invoke=fake))
    assert out["findings_added"] >= 1
    names = {f["name"] for f in n.data["nuclei"]["findings"]}
    assert "Vulnerable plugin: contact-form" in names
    assert any(p["path"] == "/wp-content/plugins/x" for p in n.data.get("fuzz", []))


def test_known_tool_zero_findings_skips_ai():
    # A known tool that parses zero findings is a CLEAN scan, not a parse failure — we trust the
    # deterministic parser and never pay the LLM latency (a nuclei banner with no matches would
    # otherwise block every clean scan on the ~90s model timeout).
    n = _node()
    called = {"n": 0}

    async def fake(prompt: str) -> str:
        called["n"] += 1
        return json.dumps({"findings": [{"name": "odd finding", "severity": "info"}]})

    asyncio.run(enrich_from_scan(n, "nuclei", "weird unstructured nuclei output " * 5, invoke=fake))
    assert called["n"] == 0 and "nuclei" not in n.data       # AI not called; nothing invented


# ── robustness ──────────────────────────────────────────────────────────────────

def test_empty_output_enriches_nothing_and_never_raises():
    n = _node()
    out = asyncio.run(enrich_from_scan(n, "nuclei", ""))
    assert out["findings_added"] == 0 and "nuclei" not in n.data


def test_ai_failure_is_swallowed():
    n = _node()

    async def boom(prompt: str) -> str:
        raise RuntimeError("model down")

    out = asyncio.run(enrich_from_scan(n, "wpscan", "x" * 60, invoke=boom))
    assert out["findings_added"] == 0                                # no crash, no enrichment


# ── _node_dict now counts ferox + nikto ─────────────────────────────────────────

# ── terminal-scan bridge: nmap text parser + fold into the matching funnel host ──

_NMAP_TEXT = """Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.56.10
Host is up (0.00042s latency).
Not shown: 997 closed tcp ports (reset)
PORT     STATE    SERVICE     VERSION
22/tcp   open     ssh         OpenSSH 8.9p1 Ubuntu
80/tcp   open     http        nginx 1.18.0
443/tcp  open     https
139/tcp  filtered netbios-ssn
Nmap done: 1 IP address (1 host up) scanned in 12.3s"""


def test_parse_nmap_text_reads_open_ports_and_skips_filtered():
    ports = parse_nmap_text(_NMAP_TEXT)
    assert [p["port"] for p in ports] == [22, 80, 443]          # 139/filtered skipped
    ssh = next(p for p in ports if p["port"] == 22)
    assert ssh["service"] == "ssh" and "OpenSSH 8.9p1" in ssh["product"]
    assert next(p for p in ports if p["port"] == 80)["product"].startswith("nginx")


def test_parse_nmap_text_dedups_per_port_proto():
    dup = "22/tcp open ssh\n22/tcp open ssh\n53/udp open domain"
    ports = parse_nmap_text(dup)
    assert [(p["port"], p["proto"]) for p in ports] == [(22, "tcp"), (53, "udp")]


def _seed_funnel(tmp_path, host="192.168.56.10", data=None):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")
    funnel = Funnel("e1")
    funnel.nodes[host] = Node(host, NodeType.HOST, data=data or {})
    save_funnel(funnel)


def test_fold_terminal_scan_updates_matching_host_ports(tmp_path):
    _seed_funnel(tmp_path)
    note = asyncio.run(fold_terminal_scan("e1", "nmap -sV 192.168.56.10", _NMAP_TEXT, exit_code=0))
    assert note and "3 open port(s)" in note and "192.168.56.10" in note
    node = load_funnel("e1").nodes["192.168.56.10"]
    assert [p["port"] for p in node.data["open_ports"]] == [22, 80, 443]
    assert node.data["scans"]["nmap"]["command"] == "nmap -sV 192.168.56.10"   # tagged on the row


def test_fold_terminal_scan_skips_host_not_in_funnel(tmp_path):
    _seed_funnel(tmp_path)
    # Command targets a host the funnel has never seen → nothing to update, no guessing.
    note = asyncio.run(fold_terminal_scan("e1", "nmap -sV 10.9.9.9", _NMAP_TEXT))
    assert note is None
    assert "open_ports" not in load_funnel("e1").nodes["192.168.56.10"].data


def test_fold_terminal_scan_ignores_non_fold_tool(tmp_path):
    _seed_funnel(tmp_path)
    # curl is not a fold tool — the bridge must no-op even against a known host.
    assert asyncio.run(fold_terminal_scan("e1", "curl http://192.168.56.10", "HTTP/1.1 200")) is None


def test_node_dict_counts_ferox_and_nikto():
    from src.api.routes.active_funnel import _node_dict
    n = Node("shop.example", NodeType.HOST, data={
        "ferox": [{"path": "/a", "status": 200}, {"path": "/b", "status": 403}],
        "nikto": {"count": 3, "findings": [{"name": "x", "severity": "high"}]},
        "fuzz": [{"path": "/c", "status": 200}],
    })
    d = _node_dict(n)
    assert d["findings"] == 2 + 3 + 1                                  # ferox + nikto + fuzz
    assert any("content: /a" in x for x in d["findings_list"])
    assert any("[high] x" in x for x in d["findings_list"])

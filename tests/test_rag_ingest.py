"""Engagement Intel RAG slice 1 — chunk model + ingestion from all four sources."""
import json

from src import database
from src.rag import ingest
from src.rag.ingest import Chunk, ingest_engagement


def _setup_db(tmp_path):
    database.init_db(str(tmp_path / "h.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "Test", "{}", "active", "2026-07-02T00:00:00", "2026-07-02T00:00:00"),
        )
        conn.execute(
            "INSERT INTO osint_findings (engagement_id,source,finding_type,title,data_json,created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "shodan", "open_ports", "Open ports on host",
             json.dumps({"host": "Web01.Example.com", "ports": [80, 443, 3389],
                         "tech": {"server": "nginx"}}), "2026-07-02T00:00:00"),
        )
        conn.execute(
            "INSERT INTO audit_log (engagement_id,event_type,command,target,output,exit_code,timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            ("eng1", "executed", "nmap -sV example.com", "example.com",
             "PORT   STATE SERVICE\n" + ("22/tcp open ssh\n" * 300), 0, "2026-07-02T00:01:00"),
        )
        # A run's findings_json holds the rich per-check scan detail.
        conn.execute(
            "INSERT INTO osint_runs (engagement_id,target,mode,status,findings_json,started_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "example.com", "passive", "complete",
             json.dumps([
                 {"type": "finding", "source": "passive", "check": "subdomains", "status": "ok",
                  "data": {"subdomains": [{"host": "dev.example.com"}, {"host": "vpn.example.com"}]}},
                 {"type": "finding", "source": "passive", "check": "http_probe", "status": "ok",
                  "data": {"host": "example.com", "best": {"status": 200, "title": "Home"}}},
             ]), "2026-07-02T00:00:45"),
        )
        # A pure event row with no command must be ignored.
        conn.execute(
            "INSERT INTO audit_log (engagement_id,event_type,command,target,output,exit_code,timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            ("eng1", "scan_started", None, "example.com", "", None, "2026-07-02T00:00:30"),
        )
        conn.execute(
            "INSERT INTO findings (engagement_id,attack_technique_id,title,description,severity,created_at,target) "
            "VALUES (?,?,?,?,?,?,?)",
            ("eng1", "T1190", "Exposed admin panel", "The /admin panel is reachable unauthenticated.",
             "high", "2026-07-02T00:02:00", "example.com"),
        )


# ── helpers ──────────────────────────────────────────────────────────────────

def test_window_short_and_long():
    assert ingest._window("") == []
    assert ingest._window("short") == ["short"]
    long = "x" * 5000
    wins = ingest._window(long, size=1200, overlap=150)
    assert len(wins) > 1
    assert all(len(w) <= 1200 for w in wins)


def test_host_from_prefers_host_keys():
    assert ingest._host_from({"host": "A.EXAMPLE.com"}) == "a.example.com"
    assert ingest._host_from({"ip": "10.0.0.1"}) == "10.0.0.1"
    assert ingest._host_from({"nothing": 1}) == ""


# ── per-source ──────────────────────────────────────────────────────────────

def test_osint_findings_ingest(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        chunks = ingest.chunks_from_osint_findings(conn, "eng1")
    assert len(chunks) == 1
    c = chunks[0]
    assert c.source == "osint"
    assert c.host == "web01.example.com"          # extracted + lowercased
    assert c.kind == "open_ports"
    assert "Open ports on host" in c.text
    assert "ports.0: 80" in c.text                 # nested list flattened
    assert "tech.server: nginx" in c.text          # nested dict flattened
    assert c.ref == "osint_findings:1"


def test_audit_log_windows_output_and_skips_empty(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        chunks = ingest.chunks_from_audit_log(conn, "eng1")
    # Only the row WITH a command produces chunks; long output is windowed → >1.
    assert len(chunks) > 1
    assert all(c.source == "command" and c.host == "example.com" for c in chunks)
    assert all(c.text.startswith("$ nmap -sV example.com") for c in chunks)
    assert "exit 0" in chunks[0].text


def test_osint_runs_ingest_per_check_findings(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        chunks = ingest.chunks_from_osint_runs(conn, "eng1")
    kinds = {c.kind for c in chunks}
    assert "subdomains" in kinds and "http_probe" in kinds
    subs = next(c for c in chunks if c.kind == "subdomains")
    assert "dev.example.com" in subs.text and "vpn.example.com" in subs.text
    assert subs.source == "osint"
    assert subs.ref.startswith("osint_run:")
    # http_probe finding carries the host it's about.
    probe = next(c for c in chunks if c.kind == "http_probe")
    assert probe.host == "example.com"


def test_audit_log_only_indexes_executed(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (engagement_id,event_type,command,target,output,exit_code,timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            ("eng1", "blocked", "rm -rf /", "example.com", "", 1, "2026-07-02T00:03:00"),
        )
        chunks = ingest.chunks_from_audit_log(conn, "eng1")
    # The blocked command must not be indexed; only the executed nmap is.
    assert all("rm -rf" not in c.text for c in chunks)
    assert any("nmap -sV" in c.text for c in chunks)


def test_curated_findings_ingest(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        chunks = ingest.chunks_from_findings(conn, "eng1")
    assert len(chunks) == 1
    c = chunks[0]
    assert c.source == "finding"
    assert c.kind == "high"
    assert "Exposed admin panel" in c.text
    assert "unauthenticated" in c.text
    assert "T1190" in c.text
    assert c.host == "example.com"


def test_engagement_files_ingest(tmp_path):
    eng_dir = tmp_path / "eng1"
    eng_dir.mkdir()
    (eng_dir / "parser_context.md").write_text("# Parsed BloodHound\nDomain admins: 3", encoding="utf-8")
    (eng_dir / "notes.txt").write_text("raw uploaded note", encoding="utf-8")
    (eng_dir / "memory.md").write_text("should be skipped", encoding="utf-8")
    (eng_dir / "screenshot.png").write_bytes(b"\x89PNG binary")

    chunks = ingest.chunks_from_engagement_files("eng1", base_dir=str(tmp_path))
    by_source = {c.source for c in chunks}
    assert "parser" in by_source
    assert "file" in by_source
    # memory.md is skipped (already in chat context); binary is skipped (not text).
    assert all("should be skipped" not in c.text for c in chunks)
    assert all(c.kind != "screenshot.png" for c in chunks)
    parser = next(c for c in chunks if c.source == "parser")
    assert "BloodHound" in parser.text and parser.kind == "parser"


def test_missing_engagement_dir_is_empty(tmp_path):
    assert ingest.chunks_from_engagement_files("nope", base_dir=str(tmp_path)) == []


# ── active funnel ─────────────────────────────────────────────────────────────

def _add_funnel_node(conn, value, *, ntype="host", stage="fingerprint", selected=0,
                     eliminated_stage=None, eliminated_reason=None, data=None):
    conn.execute(
        "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
        "eliminated_stage,eliminated_reason,data_json,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("eng1", value, ntype, stage, selected, eliminated_stage, eliminated_reason,
         json.dumps(data or {}), "2026-07-02T00:00:00"),
    )


def test_funnel_nodes_ingest(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        _add_funnel_node(conn, "web01.example.com", stage="ports", selected=1,
                         data={"http_status": 200, "title": "Admin Panel", "server": "nginx",
                               "technologies": ["php"], "ports": [80, 443, 3389]})
        chunks = ingest.chunks_from_funnel_nodes(conn, "eng1")
    assert len(chunks) == 1
    c = chunks[0]
    assert c.source == "funnel"
    assert c.host == "web01.example.com"           # host IS the node value
    assert c.ref == "funnel_node:web01.example.com"
    assert c.kind == "ports"                        # kind = furthest stage passed
    # enrichment from data_json is flattened into the searchable text
    assert "nginx" in c.text and "Admin Panel" in c.text
    assert "443" in c.text


def test_funnel_node_surfaces_visual_evidence(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        # A visited node: gowitness shot + page title + browser-detected tech, answering on two
        # web ports that each captured their own screenshot.
        _add_funnel_node(
            conn, "portal.example.com", stage="fingerprint", selected=1,
            data={"http_status": 200, "title": "Customer Portal", "server": "nginx",
                  "technologies": ["Django", "React"], "screenshot": "portal-example-com.png",
                  "ports": [
                      {"port": 443, "scheme": "https", "http_status": 200,
                       "title": "Customer Portal", "screenshot": "portal-example-com-443.png"},
                      {"port": 8080, "scheme": "http", "http_status": 200,
                       "title": "Customer Portal", "screenshot": "portal-example-com-8080.png"},
                  ]})
        chunks = ingest.chunks_from_funnel_nodes(conn, "eng1")
    c = chunks[0]
    # A labeled, human-readable visual-evidence line — not just a bare filename buried in the body.
    assert "visual: screenshot captured" in c.text
    assert "title: Customer Portal" in c.text
    assert "detected tech: Django, React" in c.text
    # Multiple responding ports with their own screenshots are noted (with the port numbers).
    assert "responding ports with screenshots" in c.text
    assert "443" in c.text and "8080" in c.text


def test_funnel_node_without_screenshot_makes_no_visual_claim(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        # Eliminated before Visual — only a resolved IP, no page evidence. Must not claim a shot.
        _add_funnel_node(conn, "dns-only.example.com", stage="resolve",
                         eliminated_stage="liveness", eliminated_reason="no response",
                         data={"ip": "10.0.0.9"})
        chunks = ingest.chunks_from_funnel_nodes(conn, "eng1")
    assert "screenshot captured" not in chunks[0].text
    assert "visual:" not in chunks[0].text


def test_funnel_node_eliminated_status_and_empty_data(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        # Eliminated node with a reason, and an empty data blob (must not crash).
        _add_funnel_node(conn, "dead.example.com", stage="resolve",
                         eliminated_stage="resolve", eliminated_reason="no DNS resolution",
                         data={})
        chunks = ingest.chunks_from_funnel_nodes(conn, "eng1")
    c = chunks[0]
    assert "eliminated at resolve" in c.text
    assert "no DNS resolution" in c.text          # the why is retrievable
    assert c.ref == "funnel_node:dead.example.com"
    assert c.kind == "resolve"


def test_funnel_node_malformed_data_does_not_crash(tmp_path):
    _setup_db(tmp_path)
    with database.get_conn() as conn:
        # data_json that isn't valid JSON — defensive: header-only chunk, no error.
        conn.execute(
            "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
            "data_json,updated_at) VALUES (?,?,?,?,?,?,?)",
            ("eng1", "weird.example.com", "host", "liveness", 0, "{not valid json", "2026-07-02"),
        )
        chunks = ingest.chunks_from_funnel_nodes(conn, "eng1")
    assert len(chunks) == 1
    assert "weird.example.com" in chunks[0].text
    assert chunks[0].host == "weird.example.com"


# ── aggregate ─────────────────────────────────────────────────────────────────

def test_ingest_engagement_aggregates_all_sources(tmp_path):
    _setup_db(tmp_path)
    eng_dir = tmp_path / "engdir" / "eng1"
    eng_dir.mkdir(parents=True)
    (eng_dir / "parser_context.md").write_text("parsed data here", encoding="utf-8")

    with database.get_conn() as conn:
        _add_funnel_node(conn, "app.example.com", stage="ports",
                         data={"ports": [22, 443], "server": "nginx"})
        chunks = ingest_engagement("eng1", conn=conn, base_dir=str(tmp_path / "engdir"))

    sources = {c.source for c in chunks}
    assert {"osint", "command", "finding", "parser", "funnel"} <= sources
    assert all(c.engagement_id == "eng1" for c in chunks)


def test_ingest_engagement_opens_own_conn(tmp_path):
    _setup_db(tmp_path)
    # No conn passed → uses get_conn() against the init_db global path.
    chunks = ingest_engagement("eng1", base_dir=str(tmp_path / "noexist"))
    assert any(c.source == "osint" for c in chunks)
    assert isinstance(chunks[0], Chunk)

"""Engagement digest (ADR 0007 Layer 1) — deterministic, zero-embedding situational
summary assembled from live SQL. Pure over a seeded DB; no model, no embedder."""
import json

from src import database
from src.agents.digest import build_digest


def _db(tmp_path):
    database.init_db(str(tmp_path / "d.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"),
        )
    return database


def _node(conn, value, *, stage="fingerprint", selected=0, eliminated_stage=None, data=None):
    conn.execute(
        "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
        "eliminated_stage,eliminated_reason,data_json,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("e1", value, "host", stage, selected, eliminated_stage, None,
         json.dumps(data or {}), "2026-07-02"),
    )


# ── funnel assets ─────────────────────────────────────────────────────────────

def test_digest_reports_asset_counts(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", selected=1)
        _node(conn, "b.example.com")
        _node(conn, "c.example.com")
        _node(conn, "dead.example.com", stage="resolve", eliminated_stage="resolve")
        text = build_digest("e1", conn=conn)
    # discovered = all nodes; alive = not eliminated; selected = operator-promoted
    assert "4 discovered" in text
    assert "3 alive" in text
    assert "1 selected" in text


def _finding(conn, title, severity, target="example.com"):
    conn.execute(
        "INSERT INTO findings (engagement_id,title,description,severity,created_at,target) "
        "VALUES (?,?,?,?,?,?)",
        ("e1", title, "d", severity, "2026-07-02", target),
    )


# ── findings rollup ───────────────────────────────────────────────────────────

def test_digest_reports_findings_rollup_and_top_criticals(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _finding(conn, "SQLi on /login", "critical")
        _finding(conn, "Exposed .git", "critical")
        _finding(conn, "Missing security headers", "high")
        _finding(conn, "Verbose banner", "low")
        text = build_digest("e1", conn=conn)
    assert "2 crit" in text or "2 critical" in text
    assert "1 high" in text
    # the loudest findings are named so the model can speak to them
    assert "SQLi on /login" in text
    assert "Exposed .git" in text
    # a low-sev finding is NOT named (bounded to the top band)
    assert "Verbose banner" not in text


def _finding_flagged(conn, title, severity, *, active=1, false_positive=0, out_of_scope=0):
    conn.execute(
        "INSERT INTO findings (engagement_id,title,description,severity,created_at,target,"
        "active,false_positive,out_of_scope) VALUES (?,?,?,?,?,?,?,?,?)",
        ("e1", title, "d", severity, "2026-07-02", "example.com",
         active, false_positive, out_of_scope),
    )


def test_digest_finding_count_reconciles_with_findings_tab(tmp_path):
    """The count Hannibal states in chat must match the Findings tab: dismissed
    (false-positive), out-of-scope, and inactive rows are excluded from both."""
    from src import findings_store
    _db(tmp_path)
    with database.get_conn() as conn:
        _finding_flagged(conn, "SQLi on /login", "critical")           # counted
        _finding_flagged(conn, "Exposed .git", "critical")             # counted
        _finding_flagged(conn, "Missing headers", "high")              # counted
        _finding_flagged(conn, "Old inactive", "critical", active=0)   # excluded
        _finding_flagged(conn, "Dismissed dup", "critical", false_positive=1)  # excluded
        _finding_flagged(conn, "Third-party host", "critical", out_of_scope=1)  # excluded
        text = build_digest("e1", conn=conn)
        tab_count = len(findings_store.list_findings("e1", conn=conn))
    # Findings tab shows 3 active/in-scope rows; the digest must state the same total.
    assert tab_count == 3
    assert "(3 total)" in text
    assert "2 crit" in text and "1 high" in text
    # An out-of-scope / dismissed row must not be named as a top finding either.
    assert "Third-party host" not in text
    assert "Dismissed dup" not in text


# ── high-value ports (defensive over 3 real data_json shapes) ─────────────────

def test_digest_aggregates_ports_across_all_shapes_alive_only(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        # nmap shape: open_ports = list of ints
        _node(conn, "a.example.com", data={"open_ports": [22, 443, 445]})
        # web-probe shape: ports = list of dicts with .port
        _node(conn, "b.example.com", data={"ports": [{"port": 443}, {"port": 8080}]})
        # shodan shape: nested shodan.ports = ints
        _node(conn, "c.example.com", data={"shodan": {"ports": [22, 3389]}})
        # eliminated node's ports must NOT be counted
        _node(conn, "dead.example.com", stage="ports", eliminated_stage="liveness",
              data={"open_ports": [9999]})
        text = build_digest("e1", conn=conn)
    assert "ports" in text.lower()
    assert "22" in text and "443" in text and "3389" in text
    assert "9999" not in text                 # eliminated node excluded
    # 22 appears on two alive nodes (a + c) → its count is surfaced
    assert "22×2" in text or "22 ×2" in text or "22 (2)" in text


# ── OSINT rollup + empty-safety ───────────────────────────────────────────────

def test_digest_reports_osint_presence(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        for t in ("subdomains", "subdomains", "emails"):
            conn.execute(
                "INSERT INTO osint_findings (engagement_id,source,finding_type,title,data_json,created_at) "
                "VALUES (?,?,?,?,?,?)", ("e1", "amass", t, t, "{}", "2026-07-02"))
        conn.execute(
            "INSERT INTO osint_runs (engagement_id,target,mode,status,started_at) "
            "VALUES (?,?,?,?,?)", ("e1", "example.com", "passive", "complete", "2026-07-02"))
        text = build_digest("e1", conn=conn)
    assert "OSINT" in text
    assert "3" in text                        # three osint findings recorded


def test_digest_names_parser_import(tmp_path):
    _db(tmp_path)
    eng_dir = tmp_path / "engdir" / "e1"
    eng_dir.mkdir(parents=True)
    (eng_dir / "parser_context.md").write_text(
        "# BloodHound import\n1203 nodes, 14 attack paths\nTop target: Domain Admin via ...",
        encoding="utf-8")
    with database.get_conn() as conn:
        text = build_digest("e1", conn=conn, base_dir=str(tmp_path / "engdir"))
    # Even though parser_context is demoted from always-on, the digest must NAME the import so
    # the model knows it exists and can ask for detail (ADR 0008).
    assert "Parser" in text or "parser" in text
    assert "BloodHound import" in text


def test_digest_empty_engagement_is_blank(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        text = build_digest("e1", conn=conn)
    assert text == ""                          # nothing gathered → no digest, no noise


# ── integration: the digest reaches base context on every route ───────────────

def test_build_context_block_includes_digest(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", selected=1, data={"open_ports": [443]})
        _finding(conn, "SQLi on /login", "critical")
    from src.agents import graph
    block = graph._build_context_block({"engagement_id": "e1", "scope": {}, "target_list": []})
    assert "ENGAGEMENT DIGEST" in block
    assert "1 discovered" in block             # funnel posture present
    assert "SQLi on /login" in block           # findings surfaced on every turn
    # The dead prior_findings slot must NOT contradict the digest with "None recorded yet."
    assert "None recorded yet" not in block

"""Structured-query path (ADR 0007 Layer 2a) — exact, unbounded answers to countable/
enumerable questions, resolved against live SQL, never embeddings. The exact count is
rendered deterministically (the model echoes it, never recomputes) — ADR 0007 rule (c)."""
import json

from src import database
from src.agents import structured


def _db(tmp_path):
    database.init_db(str(tmp_path / "s.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"))
    return database


def _node(conn, value, *, selected=0, eliminated_stage=None, data=None):
    conn.execute(
        "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
        "eliminated_stage,eliminated_reason,data_json,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("e1", value, "host", "fingerprint", selected, eliminated_stage, None,
         json.dumps(data or {}), "2026-07-02"))


# ── alive host count ──────────────────────────────────────────────────────────

def test_how_many_alive_hosts_is_exact(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com")
        _node(conn, "b.example.com")
        _node(conn, "c.example.com")
        _node(conn, "dead.example.com", eliminated_stage="resolve")
        answer = structured.answer("e1", "how many alive hosts do we have?", conn=conn)
    assert answer is not None
    assert "3" in answer                       # exact, not a top-k guess
    assert "4" not in answer                    # eliminated host not counted


# ── hosts by port (defensive over data shapes) ────────────────────────────────

def test_which_hosts_have_port_open_is_exact_and_alive_only(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "h1.example.com", data={"open_ports": [8080, 443]})
        _node(conn, "h2.example.com", data={"ports": [{"port": 8080}]})
        _node(conn, "h3.example.com", data={"open_ports": [22]})           # no 8080
        _node(conn, "dead.example.com", eliminated_stage="liveness", data={"open_ports": [8080]})
        answer = structured.answer("e1", "which hosts have port 8080 open?", conn=conn)
    assert answer is not None
    assert "h1.example.com" in answer and "h2.example.com" in answer
    assert "h3.example.com" not in answer      # 8080 not open there
    assert "dead.example.com" not in answer    # eliminated excluded
    assert "2" in answer                        # exact count of matching alive hosts


# ── truncation honesty (ADR 0007 rule c — the false-completeness guard) ───────

def test_large_match_states_true_total_and_flags_sample(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        for i in range(30):
            _node(conn, f"h{i:02d}.example.com", data={"open_ports": [8080]})
        answer = structured.answer("e1", "which hosts have port 8080 open?", conn=conn)
    # The TRUE total must be stated — never the size of the shown sample.
    assert "30" in answer
    # And it must be explicit that only a subset is named (no false completeness).
    assert "showing" in answer.lower() and "full list" in answer.lower()
    # It names a bounded sample, not all 30.
    assert answer.count("example.com") <= structured._SAMPLE_CAP


# ── findings by severity ──────────────────────────────────────────────────────

def _finding(conn, title, severity):
    conn.execute(
        "INSERT INTO findings (engagement_id,title,description,severity,created_at,target) "
        "VALUES (?,?,?,?,?,?)", ("e1", title, "d", severity, "2026-07-02", "x"))


def test_how_many_critical_findings_filters_by_band(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _finding(conn, "SQLi", "critical")
        _finding(conn, "RCE", "critical")
        _finding(conn, "Missing headers", "high")
        answer = structured.answer("e1", "how many critical findings do we have?", conn=conn)
    assert answer is not None
    assert "2" in answer                        # only the two criticals
    assert "SQLi" in answer and "RCE" in answer
    assert "Missing headers" not in answer      # high is a different band


# ── graph wiring: router + node (exact answer, no LLM laundering) ─────────────

def test_router_sends_count_questions_to_structured():
    from src.agents import graph
    assert graph._deterministic_route("how many alive hosts do we have?") == "structured"
    assert graph._deterministic_route("which hosts have port 445 open?") == "structured"
    # a definitional question is NOT a structured lookup
    assert graph._deterministic_route("what is an open port?") != "structured"


def test_structured_node_returns_exact_answer_verbatim(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com")
        _node(conn, "b.example.com")
    from src.agents import graph
    from langchain_core.messages import HumanMessage
    out = graph.structured_node({
        "engagement_id": "e1",
        "messages": [HumanMessage(content="how many alive hosts?")],
    })
    # The deterministic answer becomes the reply verbatim (compose passes it through, no LLM).
    assert "2" in out["specialist_output"]
    assert out["next_agent"] == "compose"

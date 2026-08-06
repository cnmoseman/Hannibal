"""Discover (leebaird/discover) people-OSINT import — emails.txt routes to the
OSINT findings store, not the host/target-ranking parser."""
import json

from src import database
from src.parsers import classify_upload, discover

_EMAILS = "\n".join([
    "alice@barca-logistics.example",
    "bob@barca-logistics.example",
    "carol@vendor.example",
    "# comments allowed",
    "",
])


def test_is_email_list_accepts_a_clean_email_list():
    assert discover.is_email_list(_EMAILS.encode()) is True


def test_is_email_list_rejects_a_host_list_and_prose():
    assert discover.is_email_list(b"app.example.com\napi.example.com\ndev.example.com") is False
    assert discover.is_email_list(b"just some notes\nnot an email\nat all") is False


def test_parse_emails_dedups_and_lowercases_in_order():
    raw = b"Alice@Corp.com\nbob@corp.com\nALICE@corp.com\n"
    assert discover.parse_emails(raw) == ["alice@corp.com", "bob@corp.com"]


def test_classify_upload_routes_email_list_to_osint_people():
    assert classify_upload("emails.txt", _EMAILS.encode()) == "osint_people"
    # a subdomain list still routes to the target parser, not OSINT
    assert classify_upload("subs.txt", b"a.example.com\nb.example.com\nc.example.com") == "parser"


def _seed_engagement(tmp_path):
    database.init_db(str(tmp_path / "d.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("e1", "T", "{}", "active", "2026-08-03", "2026-08-03"),
        )


def test_store_discover_emails_writes_osint_findings_and_dedups(tmp_path):
    _seed_engagement(tmp_path)
    emails = ["alice@corp.com", "bob@corp.com"]
    assert discover.store_discover_emails("e1", emails) == 2
    # Re-storing the same list plus one new address adds only the new one.
    assert discover.store_discover_emails("e1", emails + ["carol@corp.com"]) == 1

    with database.get_conn() as conn:
        rows = conn.execute(
            "SELECT source, finding_type, title, data_json FROM osint_findings "
            "WHERE engagement_id=? ORDER BY title", ("e1",),
        ).fetchall()
    assert [r["title"] for r in rows] == ["alice@corp.com", "bob@corp.com", "carol@corp.com"]
    assert all(r["source"] == "discover" and r["finding_type"] == "email" for r in rows)
    # data carries the email + its domain as the OSINT target
    d = json.loads(rows[0]["data_json"])
    assert d["email"] == "alice@corp.com" and d["target"] == "corp.com"


def test_store_discover_emails_is_a_noop_for_empty_input(tmp_path):
    _seed_engagement(tmp_path)
    assert discover.store_discover_emails("e1", []) == 0

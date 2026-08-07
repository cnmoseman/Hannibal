"""Audit theme #4 — untrusted-upload DoS/crash hardening.

  M9   zip members are decompressed with a bounded read (no zip-bomb OOM).
  M15  XML with internal entity declarations is refused (no billion-laughs / XXE).
  M10  a bad JSON value in an uploaded roadrecon DB skips, not crashes the parse.
"""
import io
import sqlite3
import zipfile

import src.parsers as parsers
from src.parsers import roadrecon_posture


def test_zip_member_over_cap_is_skipped(monkeypatch):
    # Bomb surrogate: 1 MB of zeros compresses tiny but exceeds a small test cap.
    monkeypatch.setattr(parsers, "_ZIP_MEMBER_MAX", 4096)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.json", b"\x00" * (1024 * 1024))
    res = parsers.analyze_uploads([("bomb.zip", buf.getvalue())])
    assert any("exceeds" in w for w in res["warnings"])


def test_normal_zip_member_still_parsed(monkeypatch):
    # A small legit member under the cap is still ingested (no false skip).
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.json", b"{}")
    res = parsers.analyze_uploads([("ok.zip", buf.getvalue())])
    assert not any("exceeds" in w for w in res["warnings"])


def test_xml_entity_declaration_rejected():
    bomb = (b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE lolz [<!ENTITY a "AAAAAAAAAA">'
            b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>\n'
            b'<lolz>&b;</lolz>')
    res = parsers.analyze_uploads([("bomb.xml", bomb)])
    assert any("entity declarations" in w for w in res["warnings"])


def test_nmap_doctype_not_flagged_as_entity():
    # nmap ships a benign <!DOCTYPE nmaprun> (no <!ENTITY) — must not be rejected.
    xml = (b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n'
           b'<nmaprun scanner="nmap"><host><address addr="10.0.0.1" addrtype="ipv4"/>'
           b'<ports><port protocol="tcp" portid="80"><state state="open"/>'
           b'<service name="http"/></port></ports></host></nmaprun>')
    res = parsers.analyze_uploads([("scan.xml", xml)])
    assert not any("entity declarations" in w for w in res["warnings"])


def test_roadrecon_bad_policy_json_skips_not_crashes():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE Policys (policyType INT, displayName TEXT, policyDetail TEXT)")
    # policyDetail is a valid JSON list whose element is a non-JSON string.
    conn.execute("INSERT INTO Policys VALUES (18, 'CA1', ?)", ('["not-json"]',))
    conn.commit()
    out = roadrecon_posture._parse_ca_policies(conn, {"Policys"}, {})
    assert isinstance(out, dict)   # no uncaught JSONDecodeError

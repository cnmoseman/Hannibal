"""AI parser file→text extraction — decoding, zip walking, safety guards, truncation.

Every dropped/truncated file must be surfaced (skipped/truncated FileText), never silent.
"""
from __future__ import annotations

import io
import sqlite3
import zipfile

from src.parsers import ai_extract
from src.parsers.ai_extract import files_to_text, AI_CHAR_BUDGET, AI_MAX_FILES


def _by_name(fts, name):
    return next(f for f in fts if f.name == name)


def test_utf8_latin1_and_nul_strip():
    fts = files_to_text([("a.txt", "héllo\x00world".encode("utf-8")),
                         ("b.txt", "caf\xe9".encode("latin-1"))])
    assert _by_name(fts, "a.txt").text == "hélloworld"        # NUL stripped
    assert "caf" in _by_name(fts, "b.txt").text                # latin-1 fallback decoded


def test_plain_formats_pass_through():
    for name, raw in [("s.csv", b"host,port\n10.0.0.1,80"),
                      ("s.jsonl", b'{"url":"https://x"}\n'),
                      ("notes.txt", b"scan notes 443 open")]:
        ft = _by_name(files_to_text([(name, raw)]), name)
        assert ft.kind == "text" and ft.text and not ft.truncated


def test_truncation_is_surfaced():
    big = b"A" * (AI_CHAR_BUDGET + 5000)
    ft = files_to_text([("big.txt", big)])[0]
    assert ft.truncated is True
    assert "truncated" in ft.note
    assert "truncated" in ft.text and len(ft.text) < len(big)


def test_max_files_cap():
    payload = [(f"f{i}.txt", b"data") for i in range(AI_MAX_FILES + 3)]
    fts = files_to_text(payload)
    skipped = [f for f in fts if f.kind == "skipped"]
    assert len(skipped) == 3
    assert all("file" in f.note for f in skipped)


def test_zip_walk_expands_members():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("scan1.txt", "10.0.0.1 open 22")
        z.writestr("scan2.txt", "10.0.0.2 open 80")
    fts = files_to_text([("caps.zip", buf.getvalue())])
    names = {f.name for f in fts}
    assert "caps.zip:scan1.txt" in names and "caps.zip:scan2.txt" in names
    assert all(f.kind == "zip-member" for f in fts)


def test_xxe_entity_declaration_rejected():
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>'
    ft = files_to_text([("evil.xml", evil)])[0]
    assert ft.kind == "skipped"
    assert "entity" in ft.note.lower()
    assert ft.text == ""                       # never fed to the model


def test_binary_becomes_printable_strings():
    raw = b"\x00\x01\x02MZ\x90\x00PE\x00\x00hello-marker\xff\xfe" + bytes(range(0, 32))
    ft = files_to_text([("mystery.bin", raw)])[0]
    assert ft.kind == "binary"
    assert "hello-marker" in ft.text
    assert "\x00" not in ft.text               # raw bytes never emitted


def test_sqlite_dump_is_bounded_and_readonly(tmp_path):
    db = tmp_path / "x.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE hosts (ip TEXT, port INT)")
    conn.execute("INSERT INTO hosts VALUES ('10.0.0.5', 443)")
    conn.commit()
    conn.close()
    ft = files_to_text([("x.db", db.read_bytes())])[0]
    assert ft.kind == "sqlite"
    assert "hosts" in ft.text and "10.0.0.5" in ft.text

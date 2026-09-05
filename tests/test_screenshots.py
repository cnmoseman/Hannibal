"""gowitness screenshot capture — behavior-level tests with the subprocess mocked
(no real gowitness/Chrome needed). Verifies the data contract, new-shot detection,
scratch-file cleanup, and URL reconstruction."""
import asyncio
import json
from pathlib import Path

from src.osint import screenshots


class _FakeProc:
    """Stands in for the gowitness process; on communicate() it drops a PNG into
    the --screenshot-path dir, mimicking a successful capture. `returncode`/`wait`
    satisfy audit_exec.run_with_timeout's finally-block teardown (which reaps the
    child), so the capture completes and its PNG-glob runs."""
    def __init__(self, screenshot_path: str, produce: str | None):
        self._sp = screenshot_path
        self._produce = produce
        self.returncode = None

    async def communicate(self):
        if self._produce:
            (Path(self._sp) / self._produce).write_bytes(b"\x89PNG\r\n\x1a\n")
        self.returncode = 0                 # process "exited" — no kill/reap in the finally
        return (b"gowitness: done", b"")

    def kill(self):
        pass

    async def wait(self):
        return self.returncode


def _fake_exec_factory(produce: str | None):
    async def _exec(*cmd, **kwargs):
        sp = cmd[cmd.index("--screenshot-path") + 1]
        return _FakeProc(sp, produce)
    return _exec


def test_not_installed(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: None)
    r = asyncio.run(screenshots.capture_screenshots("eng1", ["https://example.com"]))
    assert r == {"installed": False, "shots": [], "count": 0}


def test_no_urls_short_circuits(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    r = asyncio.run(screenshots.capture_screenshots("eng1", []))
    assert r == {"installed": True, "shots": [], "count": 0}


def test_capture_returns_new_shot_and_cleans_scratch(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec",
                        _fake_exec_factory("https---example.com.png"))
    r = asyncio.run(screenshots.capture_screenshots("eng1", ["https://example.com"]))
    assert r["installed"] is True
    assert r["count"] == 1
    assert r["shots"][0]["file"] == "https---example.com.png"
    assert r["shots"][0]["url"] == "https://example.com"
    assert (tmp_path / "eng1" / "https---example.com.png").exists()
    assert not (tmp_path / "eng1" / "_targets.txt").exists()   # scratch removed


def test_no_screenshots_reports_error_hint(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec",
                        _fake_exec_factory(None))   # produce no PNG
    r = asyncio.run(screenshots.capture_screenshots("eng1", ["https://example.com"]))
    assert r["installed"] is True and r["count"] == 0
    assert "gowitness produced no screenshots" in r["error"]


def test_only_new_pngs_counted(monkeypatch, tmp_path):
    # A pre-existing PNG from an earlier run must not be reported as a new shot.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    eng = tmp_path / "eng1"
    eng.mkdir(parents=True)
    (eng / "old.png").write_bytes(b"\x89PNG")
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec",
                        _fake_exec_factory("https---new.example.com.png"))
    r = asyncio.run(screenshots.capture_screenshots("eng1", ["https://new.example.com"]))
    files = {s["file"] for s in r["shots"]}
    assert files == {"https---new.example.com.png"}   # old.png excluded


def test_url_from_name():
    assert screenshots._url_from_name("https---example.com.png") == "https://example.com"
    assert screenshots._url_from_name("http---10.0.0.5.png") == "http://10.0.0.5"
    assert screenshots._url_from_name("randomfile.png") == ""


# ── capture_web_intel (screenshot + metadata for initial-access ranking) ─────

class _FakeIntelProc:
    def __init__(self):
        self.returncode = None

    async def communicate(self):
        self.returncode = 0                 # process "exited" — run_with_timeout's finally reaps nothing
        return (b"gowitness done", b"")

    def kill(self):
        pass

    async def wait(self):
        return self.returncode


def _fake_intel_exec_factory(png_name, jsonl_line):
    async def _exec(*cmd, **kwargs):
        sp = Path(cmd[cmd.index("--screenshot-path") + 1])
        sp.mkdir(parents=True, exist_ok=True)
        if png_name:
            (sp / png_name).write_bytes(b"\x89PNG\r\n\x1a\n")
        if jsonl_line:
            cwd = Path(kwargs.get("cwd") or sp)
            (cwd / "gowitness.jsonl").write_text(jsonl_line + "\n", encoding="utf-8")
        return _FakeIntelProc()
    return _exec


def test_capture_web_intel_uses_thread_count(monkeypatch, tmp_path):
    # The stealth profile sets gowitness concurrency via the threads arg.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    seen = {}

    async def _exec(*cmd, **kwargs):
        seen["cmd"] = list(cmd)
        return _FakeIntelProc()

    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec", _exec)
    asyncio.run(screenshots.capture_web_intel("eng1", ["https://x"], threads=3))
    cmd = seen["cmd"]
    assert cmd[cmd.index("--threads") + 1] == "3"


def test_capture_web_intel_not_installed(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: None)
    r = asyncio.run(screenshots.capture_web_intel("eng1", ["https://x"]))
    assert r == {"installed": False, "results": [], "count": 0}


def test_capture_web_intel_maps_metadata_and_screenshot(monkeypatch, tmp_path):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    jline = json.dumps({
        "url": "https://example.com", "final_url": "https://example.com/",
        "response_code": 200, "title": "Example Portal",
        "file_name": "https---example.com.png",
        "headers": [{"key": "Server", "value": "nginx/1.25"}],
        "technologies": [{"value": "nginx"}]})
    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec",
                        _fake_intel_exec_factory("https---example.com.png", jline))
    r = asyncio.run(screenshots.capture_web_intel("eng1", ["https://example.com"]))
    assert r["installed"] is True and r["count"] == 1
    rec = r["results"][0]
    assert rec["url"] == "https://example.com"
    assert rec["status"] == 200
    assert rec["title"] == "Example Portal"
    assert rec["server"] == "nginx/1.25"
    assert rec["technologies"] == ["nginx"]
    assert rec["file"] == "https---example.com.png"
    assert (tmp_path / "eng1" / "https---example.com.png").exists()
    assert not (tmp_path / "eng1" / "gowitness.jsonl").exists()    # scratch cleaned
    assert not (tmp_path / "eng1" / "_intel_targets.txt").exists()


def test_capture_web_intel_png_without_jsonl_still_returned(monkeypatch, tmp_path):
    # JSONL missing/unparseable → the PNG still comes back as a thin record.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")
    monkeypatch.setattr(screenshots.asyncio, "create_subprocess_exec",
                        _fake_intel_exec_factory("http---10.0.0.5.png", None))
    r = asyncio.run(screenshots.capture_web_intel("eng1", ["http://10.0.0.5"]))
    assert r["count"] == 1
    assert r["results"][0]["file"] == "http---10.0.0.5.png"
    assert r["results"][0]["url"] == "http://10.0.0.5"     # filename fallback


def _make_zip(files: dict) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data if isinstance(data, (bytes, bytearray)) else data.encode())
    return buf.getvalue()


def test_ingest_zip_jsonl(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    jl = json.dumps({"url": "https://a.com", "response_code": 200, "title": "A",
                     "file_name": "a.png", "technologies": [{"value": "nginx"}]})
    z = _make_zip({"gowitness.jsonl": jl + "\n", "screenshots/a.png": b"\x89PNG"})
    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r["installed"] and r["count"] == 1
    rec = r["results"][0]
    assert rec["url"] == "https://a.com" and rec["status"] == 200 and rec["file"] == "a.png"
    assert rec["technologies"] == ["nginx"]
    assert (tmp_path / "e1" / "a.png").exists()


def test_ingest_zip_csv_camelcase_headers(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    csv_text = "URL,ResponseCode,Title,Filename\nhttps://b.com,403,Forbidden,b.png\n"
    z = _make_zip({"results.csv": csv_text, "b.png": b"\x89PNG"})
    r = screenshots.ingest_gowitness_zip("e1", z)
    rec = {x["file"]: x for x in r["results"]}["b.png"]
    assert rec["url"] == "https://b.com" and rec["title"] == "Forbidden"
    assert str(rec["status"]) == "403"


def test_ingest_zip_sqlite(tmp_path, monkeypatch):
    import sqlite3
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    dbp = tmp_path / "g.sqlite3"
    con = sqlite3.connect(dbp)
    con.execute("CREATE TABLE results (url TEXT, response_code INT, title TEXT, file_name TEXT)")
    con.execute("INSERT INTO results VALUES ('https://c.com',200,'C','c.png')")
    con.commit(); con.close()
    z = _make_zip({"gowitness.sqlite3": dbp.read_bytes(), "c.png": b"\x89PNG"})
    r = screenshots.ingest_gowitness_zip("e1", z)
    rec = {x["file"]: x for x in r["results"]}.get("c.png")
    assert rec and rec["url"] == "https://c.com" and rec["status"] == 200


def test_ingest_zip_png_only(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    z = _make_zip({"https---d.com.png": b"\x89PNG"})
    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r["count"] == 1
    assert r["results"][0]["file"] == "https---d.com.png"
    assert r["results"][0]["url"] == "https://d.com"


def test_ingest_zip_accepts_jpeg(tmp_path, monkeypatch):
    # Real gowitness zips default to JPEG — ingest must accept .jpeg, not just .png.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    jl = json.dumps({"url": "https://j.com", "response_code": 200, "title": "J", "file_name": "j.jpeg"})
    z = _make_zip({"gowitness.jsonl": jl + "\n", "screenshots/j.jpeg": b"\xff\xd8\xff"})
    r = screenshots.ingest_gowitness_zip("e1", z)
    rec = {x["file"]: x for x in r["results"]}.get("j.jpeg")
    assert rec and rec["url"] == "https://j.com"
    assert (tmp_path / "e1" / "j.jpeg").exists()
    # and the file is serveable (screenshot_path allows jpeg)
    assert screenshots.screenshot_path("e1", "j.jpeg") is not None


def test_ingest_zip_rejects_bad_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    r = screenshots.ingest_gowitness_zip("e1", b"not a zip at all")
    assert r["count"] == 0 and "not a valid" in r.get("error", "")


def test_ingest_zip_no_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    z = _make_zip({"../../evil.png": b"\x89PNG"})
    screenshots.ingest_gowitness_zip("e1", z)
    assert (tmp_path / "e1" / "evil.png").exists()             # basename only
    assert not (tmp_path.parent / "evil.png").exists()         # never escapes the dir


# ── zip-bomb decompressed-size cap (S10) ─────────────────────────────────────

def _deflated_zip(files: dict) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data if isinstance(data, (bytes, bytearray)) else data.encode())
    return buf.getvalue()


def test_ingest_zip_bomb_refused_and_extracts_nothing(tmp_path, monkeypatch):
    # A .zip whose member declares a huge decompressed size (highly compressible, so the
    # archive itself is tiny) is refused with the error result and NOTHING is written.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots, "_ZIP_MAX_TOTAL_BYTES", 1 * 1024 * 1024)  # 1 MB cap
    bomb = b"\x00" * (4 * 1024 * 1024)   # 4 MB of zeros -> declared file_size 4 MB > 1 MB
    z = _deflated_zip({"bomb.png": bomb, "gowitness.jsonl": "{}\n"})
    assert len(z) < 64 * 1024            # deflated archive on disk is tiny (well under cap)

    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r == {"installed": True, "results": [], "count": 0, "error": "archive too large"}
    # Guard fires before extraction: no image bytes land on disk.
    eng = tmp_path / "e1"
    assert not any(p.suffix.lower() in screenshots._IMG_EXTS for p in eng.glob("*"))


def test_ingest_zip_per_member_cap_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots, "_ZIP_MAX_FILE_BYTES", 1 * 1024 * 1024)  # 1 MB / member
    z = _make_zip({"big.png": b"\x00" * (2 * 1024 * 1024)})   # 2 MB member > 1 MB cap
    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r["count"] == 0 and r.get("error") == "archive too large"
    assert not (tmp_path / "e1" / "big.png").exists()


def test_ingest_zip_entry_count_cap_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots, "_ZIP_MAX_ENTRIES", 5)
    z = _make_zip({f"s{i}.png": b"\x89PNG" for i in range(6)})   # 6 members > 5 cap
    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r["count"] == 0 and r.get("error") == "archive too large"


def test_ingest_zip_normal_small_zip_still_ingests(tmp_path, monkeypatch):
    # A benign small capture is unaffected by the caps.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    z = _make_zip({"screenshots/ok.png": b"\x89PNG" * 100})
    r = screenshots.ingest_gowitness_zip("e1", z)
    assert r["count"] == 1 and r["results"][0]["file"] == "ok.png"
    assert (tmp_path / "e1" / "ok.png").exists()


# ── engagement_id path-traversal containment (S3) ────────────────────────────

import pytest


@pytest.mark.parametrize("bad", ["../../etc", "a/../../b", "", ".", "..", "../evil",
                                 "a/b", "a\\b", "eng/../..", "   "])
def test_engagement_data_dir_rejects_traversal_ids(tmp_path, monkeypatch, bad):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    with pytest.raises(ValueError):
        screenshots.engagement_data_dir(bad)


def test_engagement_data_dir_accepts_normal_id_and_stays_contained(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    d = screenshots.engagement_data_dir("cannae")
    assert d == (tmp_path / "cannae").resolve()
    assert tmp_path.resolve() in d.parents        # contained under the data root


def test_delete_screenshots_traversal_id_no_rmtree(tmp_path, monkeypatch):
    # A malicious id must not rmtree a sibling tree outside the screenshot root.
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(screenshots, "SHOT_ROOT", root)
    outside = tmp_path / "precious"
    outside.mkdir()
    (outside / "keep.txt").write_text("do not delete", encoding="utf-8")
    screenshots.delete_screenshots("../precious")   # swallowed, not executed
    assert (outside / "keep.txt").exists()          # untouched


def test_read_helpers_reject_traversal_ids(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    assert screenshots.list_screenshots("../../etc") == []
    assert screenshots.screenshot_path("../../etc", "a.png") is None


def test_write_paths_degrade_on_bad_id_instead_of_raising(tmp_path, monkeypatch):
    # Review finding #5: write paths must not turn a malformed id into an unhandled 500 while
    # the read paths swallow it — they degrade consistently, returning an error result.
    monkeypatch.setattr(screenshots, "SHOT_ROOT", tmp_path)
    monkeypatch.setattr(screenshots.shutil, "which", lambda n: "/usr/bin/gowitness")

    r_zip = screenshots.ingest_gowitness_zip("../evil", b"whatever")
    assert r_zip["count"] == 0 and r_zip.get("error") == "invalid engagement_id"

    r_shot = asyncio.run(screenshots.capture_screenshots("../evil", ["http://x.example.com"]))
    assert r_shot["count"] == 0 and r_shot.get("error") == "invalid engagement_id"

    r_intel = asyncio.run(screenshots.capture_web_intel("a/../../b", ["http://x.example.com"]))
    assert r_intel["count"] == 0 and r_intel.get("error") == "invalid engagement_id"

    # A bad id must not create anything under the screenshot root.
    assert list(tmp_path.iterdir()) == []


def test_parse_gowitness_jsonl_tolerates_alt_field_names(tmp_path):
    p = tmp_path / "g.jsonl"
    p.write_text(json.dumps({
        "url": "https://a.com", "status_code": 403, "page_title": "Forbidden",
        "filename": "a.png", "headers": {"Server": "Apache"},
        "technology": ["php"]}) + "\n", encoding="utf-8")
    m = screenshots._parse_gowitness_jsonl(p)
    rec = m["a.png"]
    assert rec["status"] == 403 and rec["title"] == "Forbidden"
    assert rec["server"] == "Apache" and rec["technologies"] == ["php"]

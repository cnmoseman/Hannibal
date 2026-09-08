"""Web-service screenshot capture via gowitness — visual recon of discovered
hosts. Best-effort: if gowitness isn't installed it returns a status note.

gowitness is a single Go binary that drives headless Chrome/Chromium directly
(no Selenium/Firefox/geckodriver/xvfb, and nothing to reconcile with our Python
virtualenv), so this is far simpler than the previous EyeWitness integration.

PNGs are stored flat under data/screenshots/<engagement_id>/ and served back
through the /api/osint/screenshot/<engagement_id>/<file> route.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from pathlib import Path

from src.osint import audit_exec

log = logging.getLogger(__name__)

SHOT_ROOT = Path("data/screenshots")

# A caller-supplied engagement_id is used to build filesystem paths (screenshot
# storage, listing, and rmtree-on-delete), so it MUST NOT be able to traverse out
# of SHOT_ROOT. Allow only a conservative slug charset — no '/', '\', or NUL can
# appear — and reject the empty string and the '.'/'..' path elements outright.
_ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def engagement_data_dir(engagement_id: str) -> Path:
    """Resolve the screenshot storage dir for one engagement, validating the id so a
    caller-supplied value can't traverse out of SHOT_ROOT (e.g. '../../etc' → an
    arbitrary rmtree/read). Rejects empty / '.' / '..' and anything outside
    ^[A-Za-z0-9._-]+$, then asserts the resolved path stays contained under the
    resolved screenshot root. Raises ValueError on a bad id."""
    eid = (engagement_id or "").strip()
    if not eid or eid in (".", "..") or not _ENGAGEMENT_ID_RE.match(eid):
        raise ValueError(f"invalid engagement_id: {engagement_id!r}")
    root = SHOT_ROOT.resolve()
    d = (root / eid).resolve()
    if root not in d.parents:
        raise ValueError(f"engagement_id escapes data root: {engagement_id!r}")
    return d

# Seconds gowitness waits after navigation before screenshotting. The default (~1s) fires
# before JS single-page apps (Kibana, Grafana, most React consoles) have rendered their
# login form, yielding a blank shot AND empty tech/title — so the app never becomes a find.
# 10s lets even slow SPAs paint. Costs wall-time, not requests.
_SHOT_DELAY_SEC = 10

# We force PNG for our own captures, but an uploaded gowitness zip may hold JPEGs
# (gowitness's default), so ingest/serving/listing accept either.
_IMG_EXTS = (".png", ".jpg", ".jpeg")
# Zip-bomb guardrails (S10): an attacker-controlled .zip can decompress to gigabytes.
_ZIP_MAX_TOTAL_BYTES = 512 * 1024 * 1024   # 512 MB decompressed across the whole archive
_ZIP_MAX_FILE_BYTES = 128 * 1024 * 1024    # 128 MB for any single member
_ZIP_MAX_ENTRIES = 10_000                  # member-count cap


def _host_of(target: str) -> str:
    return target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()


def _url_from_name(name: str) -> str:
    """Best-effort reconstruct a URL from a screenshot filename. gowitness slugifies
    the URL (e.g. 'https---example.com.png'); tolerate '.'/'-' separators so this
    also handles legacy EyeWitness-style names. The URL is cosmetic (caption/alt);
    return '' when we can't tell rather than guessing wrong."""
    stem = name[:-4] if name.lower().endswith(".png") else name
    m = re.match(r"(https?)[.\-_]+(.+)", stem)
    if not m:
        return ""
    scheme, rest = m.group(1), m.group(2).strip("-._")
    # Collapse the slug's separators back toward a host: gowitness uses '-' where
    # the URL had '://', '/' or ':'. Keep it simple — host up to the first path sep.
    host = re.split(r"[\-]{2,}|/", rest, maxsplit=1)[0].strip("-._")
    return f"{scheme}://{host}" if host else ""


async def capture_screenshots(engagement_id: str, urls: list[str], *, threads: int = 6) -> dict:
    """Screenshot each URL with gowitness. Returns {installed, shots:[{url,file}]}.
    `threads` (gowitness concurrency) is set from the stealth profile by the caller."""
    binary = shutil.which("gowitness")
    if not binary:
        return {"installed": False, "shots": [], "count": 0}

    urls = [u for u in dict.fromkeys(urls) if u][:30]   # dedupe + cap
    if not urls:
        return {"installed": True, "shots": [], "count": 0}

    try:
        eng_dir = engagement_data_dir(engagement_id)
    except ValueError as exc:
        log.warning("screenshot capture rejected invalid engagement_id: %s", exc)
        return {"installed": True, "shots": [], "count": 0, "error": "invalid engagement_id"}
    eng_dir.mkdir(parents=True, exist_ok=True)
    urlfile = eng_dir / "_targets.txt"
    urlfile.write_text("\n".join(urls), encoding="utf-8")
    # Snapshot existing PNGs so we can report just THIS run's new shots; gowitness
    # writes screenshots straight into --screenshot-path (flat), no report tree to
    # lift out of and no overwrite prompt.
    before = {p.name for p in eng_dir.glob("*.png")}

    # gowitness v3 CLI: `scan file -f <targets> --screenshot-path <dir> --threads N`.
    # Force PNG: gowitness defaults to JPEG, but our glob/serving/vision all assume .png.
    # --driver gorod (over the chromedp default): go-rod still captures pages that return
    # 200 but never satisfy chromedp's body-ready wait — i.e. JS/anti-bot interstitials
    # (Cloudflare/DataDome), the exact hosts our `challenged` verdict routes to the browser
    # path. (Adopted from leebaird/discover a119ad2.)
    cmd = [
        binary, "scan", "file", "-f", str(urlfile),
        "--driver", "gorod",
        "--screenshot-path", str(eng_dir), "--screenshot-format", "png",
        "--threads", str(max(1, threads)),
        "--delay", str(_SHOT_DELAY_SEC),   # let JS SPAs (Kibana/Grafana/…) render first
    ]

    err_tail = ""
    try:
        out_bytes = await audit_exec.run_with_timeout(
            *cmd, timeout=360,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        if out_bytes:
            err_tail = out_bytes.decode("utf-8", "replace")[-400:]
    except asyncio.TimeoutError:
        return {"installed": True, "shots": [], "count": 0, "error": "gowitness timed out"}
    except Exception as exc:
        return {"installed": True, "shots": [], "count": 0, "error": str(exc)[:160]}

    from src.safeguards import artifact_store
    shots: list[dict] = []
    for png in sorted(eng_dir.glob("*.png")):
        # gowitness wrote PNGs as a subprocess (Python never saw the bytes), so encrypt in place
        # now. Encrypt EVERY shot on disk, not just new ones: gowitness slugifies filenames
        # deterministically, so a re-capture OVERWRITES an existing <slug>.png with fresh PLAINTEXT
        # — a name already in `before` can be plaintext again. encrypt_file_in_place is idempotent
        # (no-ops on an already-encrypted file). Filename + .png extension are preserved so the
        # serve/glob paths keep working. No-op when encryption isn't armed.
        artifact_store.encrypt_file_in_place(png)
        if png.name in before:
            continue
        shots.append({"url": _url_from_name(png.name), "file": png.name})

    try:
        urlfile.unlink()
    except Exception:
        pass

    err = None
    if not shots:
        hint = ("gowitness produced no screenshots — it needs a Chrome/Chromium install "
                "and reachable endpoints (running as root may require a no-sandbox Chrome).")
        err = f"{hint} Last output: {err_tail}" if err_tail else hint
    return {"installed": True, "shots": shots, "count": len(shots), **({"error": err} if err else {})}


def _gowitness_record(rec: dict) -> tuple[str, dict]:
    """Normalize one gowitness result (from JSONL/CSV/SQLite) into an intel-record,
    keyed by screenshot filename (or URL if none). Keys are lower-cased first so the
    same code tolerates snake_case JSONL, CamelCase CSV, and DB column names — field
    names drift across gowitness releases."""
    # Compact keys to alphanumeric-lowercase so file_name / FileName / "File Name" all
    # match, across gowitness's JSONL (snake), CSV (Camel), and DB column spellings.
    rec = {re.sub(r"[^a-z0-9]", "", str(k).lower()): v for k, v in rec.items()}
    fname = Path(str(rec.get("filename") or rec.get("screenshot") or rec.get("file") or "")).name
    final_url = str(rec.get("finalurl") or rec.get("url") or "")
    url = str(rec.get("url") or final_url)
    status = rec.get("responsecode") or rec.get("statuscode") or rec.get("status") or rec.get("code")
    title = str(rec.get("title") or rec.get("pagetitle") or "")

    server = ""
    headers = rec.get("headers") or rec.get("responseheaders") or []
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and str(h.get("key") or h.get("name") or "").lower() == "server":
                server = str(h.get("value") or "")
                break
    elif isinstance(headers, dict):
        server = str(headers.get("Server") or headers.get("server") or "")
    if not server:
        server = str(rec.get("server") or "")

    techs = rec.get("technologies") or rec.get("technology") or []
    tech_names: list[str] = []
    if isinstance(techs, list):
        for t in techs:
            if isinstance(t, dict):
                tech_names.append(str(t.get("value") or t.get("name") or ""))
            elif t:
                tech_names.append(str(t))
    elif isinstance(techs, str) and techs:
        tech_names = [x.strip() for x in techs.split(",") if x.strip()]

    out = {"url": url, "final_url": final_url, "status": status, "title": title,
           "server": server, "technologies": [t for t in tech_names if t], "file": fname}
    return (fname or url), out


def _parse_gowitness_jsonl_text(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            key, norm = _gowitness_record(rec)
            if key:
                out[key] = norm
    return out


def _parse_gowitness_jsonl(path: Path) -> dict[str, dict]:
    """Parse a gowitness JSONL results file → {screenshot_filename: intel-record}."""
    try:
        return _parse_gowitness_jsonl_text(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return {}


def _parse_gowitness_csv(text: str) -> dict[str, dict]:
    """Parse a gowitness --write-csv results file → {screenshot_filename: intel-record}."""
    import csv
    import io
    out: dict[str, dict] = {}
    try:
        for rec in csv.DictReader(io.StringIO(text)):
            key, norm = _gowitness_record(dict(rec))
            if key:
                out[key] = norm
    except Exception:
        pass
    return out


def _parse_gowitness_sqlite(path: Path) -> dict[str, dict]:
    """Parse a gowitness --write-db SQLite file → {screenshot_filename: intel-record}.
    Reads the results-ish table's flat columns; headers/tech live in child tables in
    some releases and are left empty (best-effort — the screenshot still pairs)."""
    import sqlite3
    out: dict[str, dict] = {}
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        tbl = "results" if "results" in tables else (tables[0] if tables else None)
        if tbl:
            for row in conn.execute(f"SELECT * FROM {tbl}"):
                key, norm = _gowitness_record(dict(row))
                if key:
                    out[key] = norm
        conn.close()
    except Exception:
        pass
    return out


def ingest_gowitness_zip(engagement_id: str, zip_bytes: bytes) -> dict:
    """Ingest an uploaded gowitness capture .zip: extract the PNGs into the engagement's
    screenshot dir and parse whatever metadata file is present (SQLite/JSONL/CSV, auto-
    detected). Returns the same {installed, results, count} shape as capture_web_intel so
    the ranking engine consumes it identically. PNGs with no metadata still come back."""
    import io
    import os
    import tempfile
    import zipfile

    try:
        eng_dir = engagement_data_dir(engagement_id)
    except ValueError as exc:
        log.warning("gowitness zip ingest rejected invalid engagement_id: %s", exc)
        return {"installed": True, "results": [], "count": 0, "error": "invalid engagement_id"}
    eng_dir.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        return {"installed": True, "results": [], "count": 0, "error": "not a valid .zip file"}

    names = zf.namelist()
    # Zip-bomb guard (S10): reject BEFORE extracting on member count, per-member size, or
    # decompressed total. zipfile never returns more than a member's declared uncompressed
    # size, so bounding the declared sizes bounds what we buffer/write; nothing on disk yet.
    infos = zf.infolist()
    if (len(infos) > _ZIP_MAX_ENTRIES
            or any(i.file_size > _ZIP_MAX_FILE_BYTES for i in infos)
            or sum(i.file_size for i in infos) > _ZIP_MAX_TOTAL_BYTES):
        return {"installed": True, "results": [], "count": 0, "error": "archive too large"}

    meta: dict[str, dict] = {}
    for n in names:
        low = n.lower()
        try:
            if low.endswith((".sqlite3", ".sqlite", ".db")):
                fd, tmp = tempfile.mkstemp(suffix=".db")
                os.write(fd, zf.read(n))
                os.close(fd)
                try:
                    meta.update(_parse_gowitness_sqlite(Path(tmp)))
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
            elif low.endswith(".jsonl"):
                meta.update(_parse_gowitness_jsonl_text(zf.read(n).decode("utf-8", "replace")))
            elif low.endswith(".csv"):
                meta.update(_parse_gowitness_csv(zf.read(n).decode("utf-8", "replace")))
        except Exception:
            continue

    # Extract images (basename only — no path traversal out of the engagement dir).
    png_names: list[str] = []
    for n in names:
        if not n.lower().endswith(_IMG_EXTS):
            continue
        safe = Path(n).name
        if not safe or safe.startswith("."):
            continue
        try:
            from src.safeguards import artifact_store
            artifact_store.write_bytes(eng_dir / safe, zf.read(n))
            png_names.append(safe)
        except Exception:
            continue

    results: list[dict] = []
    used: set[str] = set()
    for rec in meta.values():
        fname = Path(rec.get("file") or "").name
        if fname and (eng_dir / fname).exists():
            rec["file"] = fname
            used.add(fname)
        else:
            rec["file"] = ""
        results.append(rec)
    for f in sorted(png_names):
        if f in used:
            continue
        results.append({"url": _url_from_name(f), "final_url": "", "status": None,
                        "title": "", "server": "", "technologies": [], "file": f})

    return {"installed": True, "results": results, "count": len(results)}


def _host_from_url(url: str) -> str:
    """Bare hostname from a URL — scheme, path, port stripped. '' if none."""
    u = (url or "").strip().lower().rstrip(".")
    if u.startswith("http"):
        u = u.split("//", 1)[-1]
    return u.split("/")[0].split("?")[0].split(":")[0]


def hosts_from_web_intel(intel: dict) -> list[str]:
    """Every distinct host a gowitness capture 'looked at' — both the probed URL and its
    post-redirect final URL. Used to fold newly-discovered domains (e.g. a redirect that
    lands on a sibling subdomain) into the engagement's subdomain list. Order-preserving."""
    hosts: list[str] = []
    seen: set[str] = set()
    for rec in intel.get("results", []) or []:
        for key in ("url", "final_url"):
            h = _host_from_url(rec.get(key) or "")
            if h and h not in seen:
                seen.add(h)
                hosts.append(h)
    return hosts


async def capture_web_intel(engagement_id: str, urls: list[str], *, cap: int = 50,
                            threads: int = 6) -> dict:
    """gowitness capture WITH metadata for the initial-access ranking: screenshot
    plus status/title/server/tech, and a RELIABLE url↔screenshot pairing from the
    JSONL results (filename reconstruction is too fragile to pair vision images).

    Returns {installed, results:[{url, final_url, status, title, server,
    technologies, file}], count, error?}. Best-effort: screenshots still come back
    even if the JSONL is missing/unparseable (metadata just empty)."""
    binary = shutil.which("gowitness")
    if not binary:
        return {"installed": False, "results": [], "count": 0}

    urls = [u for u in dict.fromkeys(urls) if u][:max(1, cap)]
    if not urls:
        return {"installed": True, "results": [], "count": 0}

    try:
        eng_dir = engagement_data_dir(engagement_id)
    except ValueError as exc:
        log.warning("web-intel capture rejected invalid engagement_id: %s", exc)
        return {"installed": True, "results": [], "count": 0, "error": "invalid engagement_id"}
    eng_dir.mkdir(parents=True, exist_ok=True)
    urlfile = eng_dir / "_intel_targets.txt"
    urlfile.write_text("\n".join(urls), encoding="utf-8")
    jsonl = eng_dir / "gowitness.jsonl"
    try:
        jsonl.unlink()
    except OSError:
        pass
    before = {p.name for p in eng_dir.glob("*.png")}

    # cwd=eng_dir so gowitness's default gowitness.jsonl lands there (contained).
    # Force PNG (gowitness defaults to JPEG; our glob/serving/vision assume .png).
    cmd = [
        binary, "scan", "file", "-f", str(urlfile),
        "--screenshot-path", str(eng_dir), "--screenshot-format", "png",
        "--write-jsonl", "--threads", str(max(1, threads)),
        "--delay", str(_SHOT_DELAY_SEC),   # let JS SPAs (Kibana/Grafana/…) render first
    ]
    err_tail = ""
    try:
        # Scale the timeout with the batch: --threads bounds concurrency, so a large
        # cohort just takes longer. Floor at the old 600s, cap at 1h.
        out_bytes = await audit_exec.run_with_timeout(
            *cmd, cwd=str(eng_dir),
            timeout=min(3600, max(600, len(urls) * 4)),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        if out_bytes:
            err_tail = out_bytes.decode("utf-8", "replace")[-400:]
    except asyncio.TimeoutError:
        return {"installed": True, "results": [], "count": 0, "error": "gowitness timed out"}
    except Exception as exc:
        return {"installed": True, "results": [], "count": 0, "error": str(exc)[:160]}

    # gowitness wrote PNGs as a subprocess; encrypt every shot on disk in place before it is
    # resolved/served. Encrypt ALL of them, not just new names: a re-capture overwrites an existing
    # <slug>.png with fresh PLAINTEXT, so a name in `before` can be plaintext again.
    # encrypt_file_in_place is idempotent (no-ops on already-encrypted). No-op when not armed.
    from src.safeguards import artifact_store
    for png in sorted(eng_dir.glob("*.png")):
        artifact_store.encrypt_file_in_place(png)

    meta = _parse_gowitness_jsonl(jsonl)
    results: list[dict] = []
    used_files: set[str] = set()
    for rec in meta.values():
        fname = rec.get("file") or ""
        if fname and (eng_dir / fname).exists():
            used_files.add(fname)
        else:
            rec["file"] = ""   # metadata without a resolved screenshot
        results.append(rec)
    # Defensive: any new PNG the JSONL didn't account for still gets a (thin) record.
    for png in sorted(eng_dir.glob("*.png")):
        if png.name in before or png.name in used_files:
            continue
        results.append({"url": _url_from_name(png.name), "final_url": "", "status": None,
                        "title": "", "server": "", "technologies": [], "file": png.name})

    for scratch in (urlfile, jsonl):
        try:
            scratch.unlink()
        except OSError:
            pass

    err = None
    if not results:
        hint = ("gowitness collected no web intel — it needs a Chrome/Chromium install and "
                "reachable endpoints (running as root may require a no-sandbox Chrome).")
        err = f"{hint} Last output: {err_tail}" if err_tail else hint
    return {"installed": True, "results": results, "count": len(results),
            **({"error": err} if err else {})}


def list_screenshots(engagement_id: str) -> list[dict]:
    """Existing screenshots for an engagement (filenames only)."""
    try:
        d = engagement_data_dir(engagement_id)
    except ValueError:
        return []
    if not d.exists():
        return []
    imgs = sorted(p for p in d.glob("*") if p.suffix.lower() in _IMG_EXTS)
    return [{"url": "", "file": p.name} for p in imgs]


def delete_screenshots(engagement_id: str) -> None:
    """Remove an engagement's screenshot directory and all captured PNGs."""
    try:
        d = engagement_data_dir(engagement_id)
    except ValueError:
        return
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)


def screenshot_path(engagement_id: str, filename: str) -> Path | None:
    """Resolve a stored screenshot path, guarding against traversal."""
    safe = Path(filename).name              # strip any directory components
    if not safe.lower().endswith(_IMG_EXTS):
        return None
    try:
        d = engagement_data_dir(engagement_id)
    except ValueError:
        return None
    p = (d / safe).resolve()
    if d in p.parents and p.exists():
        return p
    return None

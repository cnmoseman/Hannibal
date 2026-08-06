"""Offline CVE grading from a LOCAL mirror of the NVD dataset.

Live per-CVE NVD API polling proved unreliable: rate limits, no bulk endpoint, and — on
boxes with no working IPv6 route — the API host (Cloudflare, IPv6-first) is unreachable while
`curl -4` works. Rather than fight the network at grade-time, we mirror the whole NVD dataset
ONCE into a compact local SQLite and grade with instant, deterministic, OFFLINE lookups.

Source: fkie-cad/nvd-json-data-feeds — a community project that reconstructs NVD as per-year
JSON and ships them as GitHub release archives (`CVE-<YEAR>.json.xz`). Crucially it's on
GitHub, reachable where NVD's own endpoint isn't, so the build works on the same box that
couldn't reach NVD. Records are the bare NVD 2.0 `cve` object (metrics / weaknesses /
cisaExploitAdd), so we reuse the exact parsers the live path used — CVSS + CWE→category, plus
CISA-KEV inline. NVD data is public domain (no licensing constraint on paid engagements).

Grade-time is a single SQLite read: no network, no rate limits, no retries/pacing/IPv4 hacks,
works air-gapped, identical result on every box. Build/refresh is a deliberate, streamed step.
"""
from __future__ import annotations

import logging
import lzma
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Optional

import httpx

from src.osint import audit_exec, http_client
from src.osint.cve_lookup import _categorize, _CVE_ID_RE, _nvd_cvss, _nvd_cwes

log = logging.getLogger(__name__)

DB_PATH = Path("data/cve_grades.sqlite")
_FEED_TMPL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{y}.json.xz"
_MODIFIED_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-Modified.json.xz"
_MIN_YEAR = 1999
_DOWNLOAD_TIMEOUT = httpx.Timeout(180.0)

# Lazy per-CVE fetch — the fkie-cad repo also stores every CVE as an individual JSON at a
# deterministic path, so a single CVE can be graded on demand WITHOUT pre-building the whole
# mirror. Files live under CVE-<YEAR>/CVE-<YEAR>-<BUCKET>/<id>.json where BUCKET is the
# sequence number (zero-padded to >=4) with its last two digits replaced by "xx".
_RAW_TMPL = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{y}/CVE-{y}-{bucket}/{cid}.json"
_LAZY_TIMEOUT = httpx.Timeout(15.0)
# In-memory negative cache: CVE ids the mirror 404s on, so one scan never refetches a miss.
_MISSING: set[str] = set()

# ijson prefixes to try, in order — handles a top-level array OR a single-key wrapper, since
# the feed's envelope isn't documented. First prefix that yields an item wins.
_STREAM_PREFIXES = ("item", "cve_items.item", "CVE_Items.item", "cves.item",
                    "vulnerabilities.item", "data.item")


def _connect(path: Optional[Path] = None) -> sqlite3.Connection:
    p = path or DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.execute("CREATE TABLE IF NOT EXISTS cve (id TEXT PRIMARY KEY, cvss REAL, "
                 "severity TEXT, cwe TEXT, category TEXT, kev INTEGER)")
    # EPSS (FIRST.org exploit-probability) was added after the table shipped — migrate in
    # place so an existing mirror keeps working. Populated separately via set_epss/fetch_epss.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(cve)").fetchall()}
    if "epss" not in cols:
        conn.execute("ALTER TABLE cve ADD COLUMN epss REAL")
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    return conn


def status(path: Optional[Path] = None) -> dict:
    """Is the local CVE DB built, how many CVEs, and when was it last refreshed?"""
    p = path or DB_PATH
    if not p.exists():
        return {"built": False, "count": 0, "built_at": "", "years": ""}
    try:
        with _connect(p) as c:
            count = c.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
            meta = dict(c.execute("SELECT key, value FROM meta").fetchall())
    except sqlite3.Error:
        return {"built": False, "count": 0, "built_at": "", "years": ""}
    return {"built": count > 0, "count": count,
            "built_at": meta.get("built_at", ""), "years": meta.get("years", "")}


def grade(cve_id: str, path: Optional[Path] = None) -> Optional[dict]:
    """Local lookup for one CVE → {cvss, severity, cwe[], category, kev, epss}, or None if the
    DB isn't built / the id is malformed / the CVE isn't in the mirror. epss is None until it
    has been enriched (fetch_epss/set_epss). Pure, offline, instant."""
    cid = (cve_id or "").strip().upper()
    p = path or DB_PATH
    if not _CVE_ID_RE.match(cid) or not p.exists():
        return None
    try:
        with _connect(p) as c:
            row = c.execute("SELECT cvss, severity, cwe, category, kev, epss FROM cve WHERE id=?",
                            (cid,)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    return {"cvss": row[0], "severity": row[1],
            "cwe": row[2].split(",") if row[2] else [],
            "category": row[3], "kev": bool(row[4]), "epss": row[5]}


def set_epss(cve_id: str, epss: Optional[float], path: Optional[Path] = None) -> bool:
    """Persist an EPSS probability onto an EXISTING mirror row. Returns True if a row was
    updated. Only touches the epss column — never creates a CVE row (grade/_record own that),
    so an EPSS hit for an un-mirrored CVE is simply dropped. Never raises."""
    cid = (cve_id or "").strip().upper()
    p = path or DB_PATH
    if not _CVE_ID_RE.match(cid) or epss is None or not p.exists():
        return False
    try:
        with _connect(p) as c:
            cur = c.execute("UPDATE cve SET epss=? WHERE id=?", (float(epss), cid))
            return cur.rowcount > 0
    except (sqlite3.Error, ValueError, TypeError):
        return False


_EPSS_URL = "https://api.first.org/data/v1/epss"
_EPSS_TIMEOUT = httpx.Timeout(10.0)
_EPSS_BATCH = 100        # FIRST.org accepts a comma-separated batch; keep the URL sane


async def fetch_epss(cve_ids, *, client=None) -> dict:
    """Batch-fetch EPSS exploit-probabilities from FIRST.org for `cve_ids`.

    Returns {CVE-ID: probability} (0.0–1.0); ids FIRST doesn't score are simply absent.
    Never raises — any network/parse failure yields the partial map gathered so far, since
    EPSS is additive enrichment (a scan/report must never break because FIRST is down)."""
    ids = [c for c in (str(x).strip().upper() for x in (cve_ids or [])) if _CVE_ID_RE.match(c)]
    if not ids:
        return {}
    own = client is None
    if own:
        client = http_client.async_client(headers={"Accept": "application/json"},
                                           follow_redirects=True, ipv4=True)
    out: dict = {}
    try:
        for i in range(0, len(ids), _EPSS_BATCH):
            chunk = ids[i:i + _EPSS_BATCH]
            await audit_exec.record_api_call("first-epss", _EPSS_URL, target=chunk[0])
            r = await client.get(_EPSS_URL, params={"cve": ",".join(chunk)}, timeout=_EPSS_TIMEOUT)
            if r.status_code != 200:
                continue
            for row in (r.json().get("data") or []):
                cid = str(row.get("cve", "")).upper()
                raw = row.get("epss")
                if not cid or raw is None:
                    continue
                try:
                    out[cid] = float(raw)
                except (TypeError, ValueError):
                    pass
    except Exception as exc:                     # additive — return whatever we got
        log.info("EPSS fetch failed: %s", exc)
    finally:
        if own:
            await client.aclose()
    return out


def _raw_cve_url(cve_id: str) -> str:
    """Build the fkie-cad raw-JSON URL for one CVE id. Pure. Assumes a valid id
    (CVE-<year>-<seq>); the caller validates with _CVE_ID_RE first."""
    cid = cve_id.strip().upper()
    _, year, seq = cid.split("-", 2)
    bucket = seq.zfill(4)[:-2] + "xx"        # last two digits → xx; e.g. 44228→442xx, 0160→01xx
    return _RAW_TMPL.format(y=year, bucket=bucket, cid=cid)


def _upsert(conn: sqlite3.Connection, row: tuple) -> None:
    conn.execute(
        "INSERT INTO cve (id, cvss, severity, cwe, category, kev) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET cvss=excluded.cvss, severity=excluded.severity, "
        "cwe=excluded.cwe, category=excluded.category, kev=excluded.kev", row)
    conn.commit()


async def fetch_grade(cve_id: str, *, client=None, path: Optional[Path] = None) -> Optional[dict]:
    """Grade one CVE, fetching it lazily from the GitHub mirror if it isn't local yet.

    Offline hit first (grade()); on a miss, GET the single per-CVE JSON from fkie-cad over
    IPv4 (works on the no-IPv6 box, like build_or_update), parse with the shared NVD parsers,
    UPSERT it into the same SQLite table so the next lookup is instant/offline, and return the
    grade dict in the SAME shape grade() returns. A 404 is remembered in a negative cache so a
    scan never refetches it. Never raises — any network/parse failure yields None."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return None
    local = grade(cid, path=path)
    if local is not None:
        return local
    if cid in _MISSING:
        return None

    url = _raw_cve_url(cid)
    own = client is None
    if own:
        client = http_client.async_client(headers={"Accept": "application/json"},
                                           follow_redirects=True, ipv4=True)
    try:
        await audit_exec.record_api_call("nvd-github", url, target=cid)
        r = await client.get(url, timeout=_LAZY_TIMEOUT)
        if r.status_code == 404:
            _MISSING.add(cid)
            return None
        if r.status_code != 200:
            log.info("lazy CVE fetch %s: HTTP %s", cid, r.status_code)
            return None
        row = _record(r.json())
        if row is None:
            return None
    except Exception as exc:                     # timeout / connect / parse — treat as a miss
        log.info("lazy CVE fetch %s failed: %s", cid, exc)
        return None
    finally:
        if own:
            await client.aclose()

    p = path or DB_PATH
    try:
        with _connect(p) as c:
            _upsert(c, row)
    except sqlite3.Error as exc:
        log.info("lazy CVE upsert %s failed: %s", cid, exc)
    return grade(cid, path=path)


def _record(cve: dict) -> Optional[tuple]:
    """One NVD 2.0 `cve` object → the compact row we store. None for a malformed id."""
    cid = str(cve.get("id", "")).upper()
    if not _CVE_ID_RE.match(cid):
        return None
    score, sev = _nvd_cvss(cve.get("metrics") or {})
    cwes = _nvd_cwes(cve)
    return (cid, score, sev, ",".join(cwes) or None, _categorize(cwes),
            1 if cve.get("cisaExploitAdd") else 0)


def _stream_cve_objects(xz_path: Path):
    """Yield each NVD `cve` object from a `.xz` year feed, streaming (constant memory) so a
    big year can't OOM the box. Robust to the feed being a bare array or a single-key wrapper;
    each item may itself be the `cve` object or an NVD-API `{"cve": {...}}` envelope."""
    import ijson
    for prefix in _STREAM_PREFIXES:
        with lzma.open(xz_path, "rb") as f:
            gen = ijson.items(f, prefix)
            try:
                first = next(gen)
            except StopIteration:
                continue                      # this prefix matched nothing — try the next
            except ijson.JSONError:
                break
            for obj in (first, *gen):
                cve = obj.get("cve") if isinstance(obj, dict) and isinstance(obj.get("cve"), dict) else obj
                if isinstance(cve, dict) and cve.get("id"):
                    yield cve
            return


async def _download_feed(client, url: str, dest: Path) -> None:
    """Stream a release asset to `dest` (chunked, low memory). Raises on non-200."""
    async with client.stream("GET", url, timeout=_DOWNLOAD_TIMEOUT) as r:
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        with open(dest, "wb") as fh:
            async for chunk in r.aiter_bytes(65536):
                fh.write(chunk)


async def build_or_update(*, years: Optional[list[int]] = None, incremental: bool = False,
                          client=None, path: Optional[Path] = None) -> AsyncIterator[dict]:
    """Build/refresh the local CVE DB from the fkie-cad GitHub mirror, streaming a progress
    event per feed. `years` limits the build (default: 1999..this year); `incremental=True`
    pulls only the CVE-Modified feed (last ~8 days) to top up an existing DB. IPv4-pinned +
    GitHub-hosted, so it works on the no-IPv6 box. Never raises — a failed feed is reported
    and skipped so one bad year doesn't sink the build."""
    p = path or DB_PATH
    own = client is None
    if own:
        client = http_client.async_client(headers={"Accept": "application/octet-stream"},
                                          follow_redirects=True, ipv4=True)
    conn = _connect(p)
    total = 0
    try:
        if incremental:
            feeds = [("modified", _MODIFIED_URL)]
        else:
            yrs = years or list(range(_MIN_YEAR, datetime.now(timezone.utc).year + 1))
            feeds = [(str(y), _FEED_TMPL.format(y=y)) for y in yrs]

        with tempfile.TemporaryDirectory() as td:
            for label, url in feeds:
                dest = Path(td) / f"{label}.json.xz"
                try:
                    await _download_feed(client, url, dest)
                    rows = [rec for cve in _stream_cve_objects(dest) if (rec := _record(cve))]
                    conn.executemany(
                        "INSERT INTO cve (id, cvss, severity, cwe, category, kev) "
                        "VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                        "cvss=excluded.cvss, severity=excluded.severity, cwe=excluded.cwe, "
                        "category=excluded.category, kev=excluded.kev", rows)
                    conn.commit()
                    total += len(rows)
                    yield {"feed": label, "count": len(rows), "total": total}
                except Exception as exc:
                    log.info("CVE DB feed %s failed: %s", label, exc)
                    yield {"feed": label, "error": str(exc)[:120], "total": total}
                finally:
                    dest.unlink(missing_ok=True)

        now = datetime.now(timezone.utc).isoformat()
        conn.execute("INSERT INTO meta (key, value) VALUES ('built_at', ?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (now,))
        if not incremental and feeds:
            span = f"{feeds[0][0]}-{feeds[-1][0]}"
            conn.execute("INSERT INTO meta (key, value) VALUES ('years', ?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (span,))
        conn.commit()
        db_count = conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
        yield {"done": True, "added_or_updated": total, "count": db_count}
    finally:
        conn.close()
        if own:
            await client.aclose()

"""Data breach lookups via Dehashed and HIBP APIs."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import stat
from pathlib import Path

import httpx

from src.config import get_config
from src.osint import audit_exec
from src.safeguards import secrets

log = logging.getLogger(__name__)

_CREDS_FILE = Path("./data/credentials.json")        # legacy plaintext
_CREDS_ENC = Path("./data/credentials.json.enc")     # encrypted-at-rest


def _migrate_plaintext(creds: dict) -> None:
    """Encrypt a legacy plaintext credentials.json in place, then remove it.

    Best-effort: on any failure the plaintext is left untouched so we never
    lose the keys. Only runs when HANNIBAL_SECRET is set."""
    try:
        _CREDS_ENC.parent.mkdir(parents=True, exist_ok=True)
        _CREDS_ENC.write_bytes(secrets.encrypt(creds))
        _CREDS_ENC.chmod(stat.S_IRUSR | stat.S_IWUSR)
        # Overwrite the plaintext bytes before unlinking to reduce on-disk residue.
        size = _CREDS_FILE.stat().st_size
        _CREDS_FILE.write_bytes(b"\0" * size)
        _CREDS_FILE.unlink()
        log.info("Migrated plaintext credentials.json to encrypted store.")
    except Exception:
        log.exception("Failed to migrate plaintext credentials to encrypted store.")


def _load_creds() -> dict:
    """Read stored credentials, falling back to env vars.

    Prefers the encrypted store; transparently migrates a legacy plaintext
    file to encrypted form when HANNIBAL_SECRET is available."""
    if _CREDS_ENC.exists():
        try:
            return secrets.decrypt(_CREDS_ENC.read_bytes())
        except secrets.SecretsError as exc:
            log.error("Could not read encrypted credentials: %s", exc)
            return {}
    if _CREDS_FILE.exists():
        try:
            creds = json.loads(_CREDS_FILE.read_text())
        except Exception:
            return {}
        if secrets.secret_available():
            _migrate_plaintext(creds)
        else:
            log.warning(
                "credentials.json is stored in PLAINTEXT. Set HANNIBAL_SECRET "
                "to encrypt it at rest."
            )
        return creds
    return {}

MANUAL_LINKS = {
    "dehashed": "https://dehashed.com/search?query={query}",
    "hibp": "https://haveibeenpwned.com/account/{query}",
    "intelx": "https://intelx.io/?s={query}",
    "breachdirectory": "https://breachdirectory.org/",
}


async def search_dehashed(query: str, query_type: str) -> dict:
    """Returns {results: [...], error: str|None, configured: bool, manual_link: str}

    Uses the Dehashed v2 API: POST https://api.dehashed.com/v2/search with the
    API key in the `Dehashed-Api-Key` header. The legacy v1 GET /search endpoint
    (basic auth with email:api_key) was sunset and now returns 404.
    """
    cfg = get_config().osint
    creds = _load_creds()
    api_key = creds.get("dehashed_api_key") or os.environ.get(cfg.dehashed_api_key_env, "")
    manual_link = MANUAL_LINKS["dehashed"].format(query=query)

    # v2 authenticates with the API key only; email is no longer required.
    if not api_key:
        return {"results": [], "error": None, "configured": False, "manual_link": manual_link}

    field_map = {"email": "email", "username": "username", "domain": "domain", "name": "name", "phone": "phone"}
    field = field_map.get(query_type, "email")

    try:
        await audit_exec.record_api_call("dehashed", "https://api.dehashed.com/v2/search", target=query)
        async with httpx.AsyncClient() as client:
            r = await client.post(
                "https://api.dehashed.com/v2/search",
                json={"query": f"{field}:{query}", "page": 1, "size": 100},
                headers={
                    "Dehashed-Api-Key": api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                timeout=15.0,
            )
        if r.status_code == 200:
            data = r.json()
            return {
                "results": data.get("entries", []) or [],
                "error": None,
                "configured": True,
                "manual_link": manual_link,
                "total": data.get("total", 0),
            }
        elif r.status_code in (401, 403):
            return {"results": [], "error": "Invalid Dehashed API key", "configured": True, "manual_link": manual_link}
        else:
            return {"results": [], "error": f"Dehashed API error: {r.status_code}", "configured": True, "manual_link": manual_link}
    except Exception as exc:
        return {"results": [], "error": str(exc), "configured": True, "manual_link": manual_link}


_YEAR_RE = re.compile(r"\b(19[89]\d|20[0-2]\d)\b")  # plausible breach year in a DB label


async def breach_check_emails(emails: list[str], sources: list[str], match: str = "exact",
                              max_emails: int = 50) -> dict:
    """Look up selected emails against Dehashed and/or HIBP and aggregate per-query results.

    `match` controls the query shape:
      - "exact" → the full address (`test.test1@gmail.com`); HIBP and Dehashed.
      - "name"  → the local-part across any domain (`test.test1@*`); Dehashed only
                  (HIBP needs a full address, so it is skipped in name mode).

    Targeted at the chosen shortlist (capped at `max_emails`), so it's credit-frugal.
    Returns {sources, match, queried, matched, plaintext, results:[...], errors}.
    """
    wanted = [s for s in (sources or []) if s in ("dehashed", "hibp")]
    use_dh = "dehashed" in wanted
    use_hibp = "hibp" in wanted and match != "name"      # HIBP can't wildcard a local-part
    clean = [e.strip().lower() for e in emails if e and "@" in e and "." in e.split("@")[-1]]

    # Build the query targets: (display, dehashed-query, hibp-address|None), de-duped.
    targets: list[tuple[str, str, str | None]] = []
    seen: set[str] = set()
    for e in clean:
        if match == "name":
            lp = e.split("@")[0]
            key = f"{lp}@*"
            if key in seen:
                continue
            seen.add(key)
            targets.append((key, f"{lp}@*", None))
        else:
            if e in seen:
                continue
            seen.add(e)
            targets.append((e, e, e))
    targets = targets[:max_emails]

    errors: list[str] = []
    sem = asyncio.Semaphore(4)

    async def _one(display: str, dq: str, hibp_addr: str | None) -> dict:
        entry = {"email": display, "match": match, "dehashed": [], "hibp": [],
                 "has_password": False, "databases": [], "years": []}
        async with sem:
            if use_dh:
                dh = await search_dehashed(dq, "email")
                if dh.get("error"):
                    errors.append(f"dehashed {display}: {dh['error']}")
                for r in (dh.get("results") or [])[:50]:
                    if not isinstance(r, dict):
                        continue
                    pw = r.get("password") or ""
                    hsh = r.get("hashed_password") or r.get("hash") or ""
                    db = str(r.get("database_name") or r.get("database") or "")
                    ym = _YEAR_RE.search(db)
                    year = ym.group(0) if ym else ""
                    entry["dehashed"].append({
                        "email": str(r.get("email") or display), "username": r.get("username") or "",
                        "password": pw, "hash": hsh, "database": db, "year": year,
                    })
                    if pw:
                        entry["has_password"] = True
                    if db:
                        entry["databases"].append(db)
                    if year:
                        entry["years"].append(year)
            if use_hibp and hibp_addr:
                hb = await search_hibp(hibp_addr)
                if hb.get("error"):
                    errors.append(f"hibp {display}: {hb['error']}")
                for b in (hb.get("breaches") or []):
                    if isinstance(b, dict):
                        name = b.get("Name") or b.get("Title") or ""
                        year = str(b.get("BreachDate") or b.get("AddedDate") or "")[:4]
                    else:
                        name, year = str(b), ""
                    if name:
                        entry["hibp"].append({"name": str(name), "year": year})
                        if year:
                            entry["years"].append(year)
        return entry

    gathered = await asyncio.gather(*[_one(d, q, h) for d, q, h in targets]) if targets else []
    results, matched, plaintext = [], 0, 0
    for e in gathered:
        if e["dehashed"] or e["hibp"]:
            matched += 1
            if e["has_password"]:
                plaintext += 1
            e["databases"] = sorted(set(e["databases"]))
            e["years"] = sorted(set(e["years"]))
            results.append(e)
    results.sort(key=lambda x: (x["has_password"], len(x["dehashed"]) + len(x["hibp"])), reverse=True)
    return {
        "sources": wanted, "match": match, "queried": len(targets),
        "matched": matched, "plaintext": plaintext, "results": results, "errors": errors[:10],
    }


async def dehashed_domain_entries(domain: str, max_pages: int = 5) -> dict:
    """Paginate the Dehashed v2 `domain:` search to collect breached entries for a
    whole domain. Returns {entries, total, configured, error}. Used to correlate a
    parsed target list against breach data in one bulk lookup per domain."""
    cfg = get_config().osint
    creds = _load_creds()
    api_key = creds.get("dehashed_api_key") or os.environ.get(cfg.dehashed_api_key_env, "")
    if not api_key:
        return {"entries": [], "total": 0, "configured": False, "error": None}

    entries: list[dict] = []
    total = 0
    headers = {"Dehashed-Api-Key": api_key, "Content-Type": "application/json", "Accept": "application/json"}
    try:
        await audit_exec.record_api_call("dehashed", "https://api.dehashed.com/v2/search", target=domain)
        async with httpx.AsyncClient() as client:
            for page in range(1, max_pages + 1):
                r = await client.post(
                    "https://api.dehashed.com/v2/search",
                    json={"query": f"domain:{domain}", "page": page, "size": 100},
                    headers=headers, timeout=25.0,
                )
                if r.status_code != 200:
                    if page == 1:
                        msg = "Invalid Dehashed API key" if r.status_code in (401, 403) else f"Dehashed error {r.status_code}"
                        return {"entries": [], "total": 0, "configured": True, "error": msg}
                    break
                data = r.json()
                batch = data.get("entries", []) or []
                entries.extend(batch)
                total = data.get("total", total) or total
                if len(batch) < 100:
                    break
    except Exception as exc:
        return {"entries": entries, "total": total, "configured": True, "error": str(exc)}
    return {"entries": entries, "total": total, "configured": True, "error": None}


async def search_hibp(query: str) -> dict:
    """Returns {breaches: [...], error: str|None, configured: bool, manual_link: str}"""
    cfg = get_config().osint
    creds = _load_creds()
    api_key = creds.get("hibp_api_key") or os.environ.get(cfg.hibp_api_key_env, "")
    manual_link = MANUAL_LINKS["hibp"].format(query=query)

    if not api_key:
        return {"breaches": [], "error": None, "configured": False, "manual_link": manual_link}

    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{query}",
                # truncateResponse=false returns full breach objects (BreachDate,
                # DataClasses, Description) instead of just the breach name.
                params={"truncateResponse": "false"},
                headers={"hibp-api-key": api_key, "user-agent": "Hannibal-OSINT"},
                timeout=10.0,
            )
        if r.status_code == 200:
            return {"breaches": r.json(), "error": None, "configured": True, "manual_link": manual_link}
        elif r.status_code == 404:
            return {"breaches": [], "error": None, "configured": True, "manual_link": manual_link}
        elif r.status_code == 401:
            return {"breaches": [], "error": "Invalid HIBP API key", "configured": True, "manual_link": manual_link}
        else:
            return {"breaches": [], "error": f"HIBP error: {r.status_code}", "configured": True, "manual_link": manual_link}
    except Exception as exc:
        return {"breaches": [], "error": str(exc), "configured": True, "manual_link": manual_link}

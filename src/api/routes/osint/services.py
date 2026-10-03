"""OSINT API — API-service status/registry, credential storage, Google dorks."""
from __future__ import annotations

import logging

from fastapi import HTTPException, Query
from pydantic import BaseModel

from src.osint.dorks import generate_dorks, DORK_CATEGORY_LABELS
from ._router import router

log = logging.getLogger(__name__)


class CredentialsRequest(BaseModel):
    # Free-form {field_name: value}; only fields known to the registry are saved.
    fields: dict[str, str] = {}


class DorkRunRequest(BaseModel):
    target: str
    categories: list[str] = []   # category keys to generate from (empty = all)
    queries: list[str] = []      # specific dork query strings to run (empty = all generated)
    max_per_dork: int = 25       # SERP results fetched per dork before filtering
    engine: str = "serpapi"      # "serpapi" (SerpAPI+AI judge) | "claude_code" (AI-only)


class DorkVerifyRequest(BaseModel):
    target: str
    runs: list[dict] = []        # the dork-run payload (per-dork results) to verify
    active: bool = False         # True = also fetch the target's OWN domain (active OPSEC)


@router.get("/api-status")
async def osint_api_status():
    """Return {service_id: configured?} for every registered API service."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import status_map
    return status_map(_load_creds())


@router.get("/api-services")
async def osint_api_services():
    """Registry for the credentials UI: services grouped by category, with their
    input fields and current configured state (no secret values are returned)."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import services_payload, CATEGORY_ORDER
    return {"services": services_payload(_load_creds()), "categories": CATEGORY_ORDER}


@router.get("/theharvester-sources")
async def osint_theharvester_sources():
    """Per-scan source picker: every theHarvester `-b` source, whether it needs a
    key, and whether that key is configured. Includes the default selection."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import (
        theharvester_picker, default_selected_sources, CATEGORY_ORDER,
    )
    creds = _load_creds()
    return {
        "sources": theharvester_picker(creds),
        "default_selected": default_selected_sources(creds),
        "categories": CATEGORY_ORDER,
    }


@router.post("/credentials")
async def save_credentials(body: CredentialsRequest):
    """Store API credentials encrypted at rest. Only non-empty, registry-known
    fields are saved/updated, so blank inputs never wipe an already-saved key.

    Requires HANNIBAL_SECRET; without it we refuse rather than write plaintext."""
    import stat
    from pathlib import Path
    from src.osint.api_services import all_field_keys
    from src.osint.breach import _load_creds
    from src.safeguards import secrets

    if not secrets.secret_available():
        raise HTTPException(
            status_code=400,
            detail="Vault is locked. Unlock with your operator passphrase to store credentials.",
        )

    known = all_field_keys()
    enc_path = Path("./data/credentials.json.enc")
    legacy_path = Path("./data/credentials.json")
    enc_path.parent.mkdir(parents=True, exist_ok=True)

    # Load current creds. If an encrypted store exists but can't be decrypted with the
    # passphrase in effect, ABORT — otherwise we'd rebuild from {} and overwrite it with
    # only the new field, silently destroying every previously-saved key.
    existing: dict
    if enc_path.exists():
        try:
            existing = secrets.decrypt(enc_path.read_bytes())
        except secrets.SecretsError:
            raise HTTPException(
                status_code=409,
                detail="Existing credentials can't be decrypted with the current passphrase. "
                       "Unlock with the correct one before saving (saving now would erase them).",
            )
    else:
        # No encrypted store yet: _load_creds() migrates any legacy plaintext.
        existing = _load_creds()

    saved = 0
    for field, raw in (body.fields or {}).items():
        if field not in known:
            continue
        val = (raw or "").strip()
        if val:
            existing[field] = val
            saved += 1

    try:
        enc_path.write_bytes(secrets.encrypt(existing))
        enc_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except secrets.SecretsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Belt-and-suspenders: never leave a plaintext copy behind.
    if legacy_path.exists():
        try:
            legacy_path.unlink()
        except Exception:
            log.warning("Could not remove legacy plaintext credentials.json")

    return {"saved": True, "count": saved}


@router.get("/dorks")
async def get_dorks(
    target: str = Query(..., description="Target domain"),
    categories: str = Query("", description="Comma-separated category keys (default all)"),
):
    """Generate Google dork queries for a target."""
    cats = [c.strip() for c in categories.split(",") if c.strip()]
    dorks = generate_dorks(target, cats)
    return {"dorks": dorks, "categories": DORK_CATEGORY_LABELS}


@router.post("/dorks/run")
async def run_dorks_endpoint(body: DorkRunRequest):
    """Execute selected Google dorks via the chosen engine + relevance filter (opt-in).

    engine="serpapi" → SerpAPI SERPs + LLM judge (paid per query, faithful operators).
    engine="claude_code" → Claude Code's WebSearch runs the dorks (no API, subscription).
    """
    if not body.target.strip():
        raise HTTPException(status_code=400, detail="target is required")

    only = set(body.queries) or None

    if body.engine == "claude_code":
        import asyncio
        from src.osint.dork_ai_runner import run_dorks_ai, DorkAIError
        try:
            return await asyncio.get_running_loop().run_in_executor(
                None, lambda: run_dorks_ai(body.target.strip(), body.categories, only))
        except DorkAIError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    from src.osint.breach import _load_creds
    from src.osint.dork_runner import run_dorks
    try:
        return await run_dorks(body.target.strip(), body.categories,
                               _load_creds(), body.max_per_dork, only)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/dorks/verify")
async def verify_dorks_endpoint(body: DorkVerifyRequest):
    """Agentically verify confident dork hits via Claude Code (WebFetch). Opt-in.

    Hybrid OPSEC: off-site URLs are fetched; the target's own domain is judged
    snippet-only unless `active=True`. Returns a curated high-value shortlist.
    """
    import asyncio
    from src.osint.dork_verifier import verify_dorks, DorkVerifyError

    if not body.target.strip():
        raise HTTPException(status_code=400, detail="target is required")
    try:
        return await asyncio.get_running_loop().run_in_executor(
            None, lambda: verify_dorks(body.target.strip(), body.runs, body.active))
    except DorkVerifyError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

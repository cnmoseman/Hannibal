"""OSINT API — web-endpoint screenshot capture, listing, and file serving."""
from __future__ import annotations

import logging

from fastapi import HTTPException
from pydantic import BaseModel

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.osint import screenshots as screenshot_svc
from src.osint.audit_exec import audit_context
from src.api.routes.report_full import _aggregate_findings
from ._router import router

log = logging.getLogger(__name__)


class ScreenshotRequest(BaseModel):
    engagement_id: str
    target: str


@router.post("/screenshot")
async def osint_screenshot(body: ScreenshotRequest):
    """Capture screenshots of the target's web endpoints (+ discovered subdomains
    from the latest scan) with gowitness."""
    host = body.target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()
    if not host:
        raise HTTPException(status_code=400, detail="invalid target")
    urls = [f"https://{host}", f"http://{host}"]
    with get_conn() as conn:
        rows = conn.execute(
            # Exclude recon-only modes (attribution) so the newest-run lookup lands on the real
            # passive/manual scan whose findings carry the web URLs + subs to screenshot.
            f"SELECT * FROM osint_runs WHERE engagement_id=? AND target=? AND status='complete'"
            f"{EXCLUDE_RECON_REPORT_MODES_SQL} ORDER BY started_at DESC LIMIT 1",
            (body.engagement_id, body.target),
        ).fetchall()
    if rows:
        agg = _aggregate_findings([dict(rows[0])])
        for w in agg["web"]:
            if w.get("url"):
                urls.append(w["url"])
        for sub in sorted(agg["subs"])[:20]:
            urls.append(f"https://{sub}")
    with audit_context(body.engagement_id, "osint-screenshot"):
        return await screenshot_svc.capture_screenshots(body.engagement_id, urls)


@router.get("/screenshots/{engagement_id}")
async def osint_screenshots_list(engagement_id: str):
    shots = screenshot_svc.list_screenshots(engagement_id)
    # Tag each screenshot with the site-type CATEGORY of the funnel host it belongs to (operator
    # pick, else the AI classification), so the gallery can be filtered by category. The reliable
    # link is the node's stored screenshot filename (formats vary), not a filename→host guess.
    try:
        from src.osint.active_funnel.store import load_funnel
        funnel = load_funnel(engagement_id)
        by_file: dict[str, str] = {}
        for n in funnel.nodes.values():
            cat = (n.data.get("operator_type")
                   or (n.data.get("ai_type") or {}).get("type") or "").strip()
            if not cat:
                continue
            for fn in [n.data.get("screenshot"),
                       *[(p or {}).get("screenshot") for p in (n.data.get("ports") or [])]]:
                if fn:
                    by_file.setdefault(fn, cat)
        for s in shots:
            c = by_file.get(s.get("file"))
            if c:
                s["category"] = c
    except Exception:
        log.warning("could not tag screenshots with categories", exc_info=True)
    return {"shots": shots}


@router.get("/screenshot/{engagement_id}/{filename}")
async def osint_screenshot_file(engagement_id: str, filename: str):
    p = screenshot_svc.screenshot_path(engagement_id, filename)
    if not p:
        raise HTTPException(status_code=404, detail="screenshot not found")
    mime = "image/jpeg" if p.suffix.lower() in (".jpg", ".jpeg") else "image/png"
    # Screenshots may be encrypted at rest — decrypt into memory and serve the plaintext bytes.
    # A plaintext (legacy) file passes through unchanged; when the file is encrypted but the vault
    # is locked, decryption fails closed and we 503 (never serve ciphertext).
    from fastapi import Response
    from src.safeguards import artifact_store, secrets
    try:
        data = artifact_store.read_bytes(p)
    except secrets.SecretsError:
        raise HTTPException(status_code=503, detail="vault locked")
    if data is None:
        raise HTTPException(status_code=404, detail="screenshot not found")
    return Response(content=data, media_type=mime)

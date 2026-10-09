"""Phishing-campaign endpoints — launch authorized GoPhish simulations and sync
their results onto the engagement record.

Every launch passes through the integration boundary in `integrations.gophish`,
which re-enforces the engagement authorization gate ([[safeguards.phishing_gate]]).
These endpoints never author lure content; they wire GoPhish and persist metrics.
"""
from __future__ import annotations

import json
import logging
import uuid

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src.database import get_conn
from src.integrations import gophish
from src.safeguards.redact import clean_error

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/phishing", tags=["phishing"])


class LaunchCampaignRequest(BaseModel):
    name: str
    spec: dict = {}          # GoPhish campaign spec (template, landing page, sending profile…)


def _load_scope(engagement_id: str) -> tuple[dict, dict]:
    """Return (row_dict, scope_json) or raise 404."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    row_dict = dict(row)
    return row_dict, json.loads(row_dict["scope_json"])


def _save_scope(engagement_id: str, scope_json: dict) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE engagements SET scope_json=? WHERE id=?",
                     (json.dumps(scope_json), engagement_id))


@router.post("/{engagement_id}/campaign")
def launch_campaign(engagement_id: str, req: LaunchCampaignRequest):
    """Launch a phishing-simulation campaign for an authorized engagement and record
    it (with its GoPhish id) on the engagement. 403 if the engagement fails the
    authorization gate; 503 if GoPhish is not configured."""
    _, scope = _load_scope(engagement_id)

    client = gophish.client_from_config()
    if client is None:
        raise HTTPException(status_code=503,
                            detail="GoPhish is not configured (set GOPHISH_BASE_URL + GOPHISH_API_KEY)")

    spec = {"name": req.name, **(req.spec or {})}
    try:
        created = gophish.launch_campaign(scope, spec, client=client)
    except gophish.PhishingNotAuthorized as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"GoPhish error: {clean_error(exc, 160)}")

    phishing = scope.setdefault("phishing", {})
    campaigns = phishing.setdefault("campaigns", [])
    record = {
        "id": str(uuid.uuid4()), "name": req.name,
        "gophish_id": created.get("id"), "status": "launched", "metrics": {},
    }
    campaigns.append(record)
    _save_scope(engagement_id, scope)
    return record


@router.post("/{engagement_id}/sync")
def sync_results(engagement_id: str):
    """Pull GoPhish results for each launched campaign and update its metrics on the
    engagement record."""
    _, scope = _load_scope(engagement_id)
    campaigns = (scope.get("phishing") or {}).get("campaigns") or []

    client = gophish.client_from_config()
    if client is None:
        raise HTTPException(status_code=503,
                            detail="GoPhish is not configured (set GOPHISH_BASE_URL + GOPHISH_API_KEY)")

    updated = 0
    for c in campaigns:
        gid = c.get("gophish_id")
        if gid is None:
            continue
        try:
            c["metrics"] = gophish.parse_results(client.campaign_summary(gid))
            updated += 1
        except Exception as exc:
            log.warning("gophish sync failed for campaign %s: %s", gid, exc)
    _save_scope(engagement_id, scope)
    return {"synced": updated, "campaigns": campaigns}

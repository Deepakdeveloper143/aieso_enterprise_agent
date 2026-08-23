from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import CurrentUser, get_current_user, require_permission
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.services.threat_feeds import FeedError, get_threat_feed_service
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])


@router.get("/feeds/status")
async def feeds_status(
    user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """
    The real threat-feed state: mode (baseline / external), per-feed status, and
    live baseline counts. Never fabricated — counts come from the actual
    indicator store, and baseline mode is stated with its reason, not hidden.
    Safe metadata only; no secrets or feed credentials are ever returned.
    """
    return get_threat_feed_service().status()


@router.post("/feeds/test-connection")
async def test_connection(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
) -> dict[str, Any]:
    """A real connectivity test against the configured feed (admin only)."""
    return await get_threat_feed_service().test_connection()


@router.post("/feeds/sync")
async def sync_now(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Run a real feed sync (admin only): fetch → validate → normalize → dedupe →
    store, then record the outcome. A failed sync surfaces its real error code
    and never wipes the previously loaded dataset.
    """
    svc = get_threat_feed_service()
    try:
        result = await svc.sync_now()
    except FeedError as exc:
        raise HTTPException(status_code=422, detail={"error": exc.code, "message": str(exc)})

    await AuditEngine(db).log_user_action(
        user_id=user.id, user_email=user.email, action="threat_intel.feeds.sync",
        description=(
            f"Threat feed sync: {result.get('indicators_loaded', 0)} indicators, "
            f"{result.get('vulnerabilities_loaded', 0)} vulnerabilities loaded."
        ),
        organization_id=user.organization_id, resource_type="threat_feed", resource_id="local-directory",
    )
    await db.commit()
    return result

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.api.deps import CurrentUser, get_current_user, require_permission
from app.config import get_settings
from app.core.permissions import Permission
from app.services import malware
from app.services.malware import EICAR_TEST_STRING

router = APIRouter(prefix="/security", tags=["security"])


@router.get("/malware/status")
async def malware_status(
    user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Malware-scanner health. Safe information only — the internal ClamAV host and
    port are never exposed. Reports the real availability of the daemon.
    """
    settings = get_settings()
    health = await malware.get_malware_scanner().health_check()
    return {
        "configured": settings.clamav_enabled,
        "provider": health.get("provider", "none"),
        "available": health.get("available", False),
        # healthy | starting | unavailable | error | not_configured
        "status": health.get("status", "not_configured"),
        # connected | unavailable | error (absent when not configured)
        "connection": health.get("connection"),
        # ready | not_ready | unknown (absent when not configured)
        "signature_database": health.get("signature_database"),
        "version": health.get("version"),
        "last_health_check": health.get("last_health_check"),
        "reason": health.get("reason"),
        # Fail-closed when enabled: an unavailable scanner blocks uploads.
        "fail_closed": settings.clamav_enabled,
    }


@router.post("/malware/test")
async def malware_test(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
) -> dict[str, Any]:
    """
    Scan the standard EICAR test string end to end (admin only).

    EICAR is a harmless, universally-recognised test signature — not malware. A
    working scanner returns MALWARE_DETECTED for it, which proves the detection
    path without ever handling a real sample.
    """
    result = await malware.get_malware_scanner().scan_bytes(EICAR_TEST_STRING)
    return {
        "test": "eicar",
        "expected": "malware_detected",
        "result": result.to_dict(),
        "detection_working": result.status == "malware_detected",
    }

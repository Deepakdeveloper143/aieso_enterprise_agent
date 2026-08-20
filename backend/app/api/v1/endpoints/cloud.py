from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends

from app.agents.cloud.detect import all_statuses
from app.api.deps import CurrentUser, require_permission
from app.core.permissions import Permission

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/cloud", tags=["cloud"])


@router.get("/providers")
async def cloud_providers(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
) -> dict[str, Any]:
    """
    Cloud provider readiness for the posture scanner.

    A local, network-free probe: it reports whether each provider's SDK and
    credentials are present, and if not, exactly what to configure. It never
    contacts a cloud account and never fabricates a posture — an unconfigured
    provider is reported as not ready, with the reason, never as clean.

    Read-only and side-effect free, so it is safe to poll from the Cloud
    Security workspace to show configuration status without running a scan.
    """
    statuses = all_statuses()
    return {
        "providers": [s.to_dict() for s in statuses],
        "ready_count": sum(1 for s in statuses if s.ready),
        "note": (
            "Readiness only. A provider marked ready can be scanned; an "
            "unconfigured provider is reported as NOT_CONFIGURED when a scan "
            "runs, never as clean. Cloud results are NOT VERIFIED without live "
            "credentials."
        ),
    }

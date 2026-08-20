from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.incident.timeline import IncidentReconstructor
from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db
from app.exceptions import AgentNotFoundError, AgentUnavailableError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/incidents", tags=["incidents"])

_MAX_WINDOW_DAYS = 90


@router.get("")
async def list_incidents(
    days: Annotated[int, Query(ge=1, le=_MAX_WINDOW_DAYS)] = 7,
    device_id: Optional[uuid.UUID] = None,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Findings reconstructed into incidents.

    Nothing new is detected here — every input is a finding, approval, audit
    entry, or investigation the platform already recorded. What this adds is
    the shape no single table holds: which detections were one event, what
    followed, whether anyone acted, and how long that took.

    Clustering is **temporal, not causal**. These things happened together; the
    response does not claim one caused another, because nothing available
    establishes that.
    """
    org_id = resolve_organization_id(user, organization_id)
    since = datetime.now(timezone.utc) - timedelta(days=days)

    clusters = await IncidentReconstructor(db).reconstruct(
        org_id, since=since, device_id=device_id
    )

    contained = [c for c in clusters if c.is_contained]
    return {
        "organization_id": str(org_id),
        "window_days": days,
        "incident_count": len(clusters),
        "uncontained": len(clusters) - len(contained),
        "incidents": [cluster.to_dict() for cluster in clusters],
        "note": (
            "Incidents are groups of findings that arrived close together. "
            "Grouping is by time, not by proven causation."
        ),
    }


@router.post("/review")
async def review_incidents(
    days: Annotated[int, Query(ge=1, le=_MAX_WINDOW_DAYS)] = 30,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    Run the incident-response agent over the reconstructed incidents.

    Answers the questions that only exist across incidents: what is still
    uncontained, which techniques keep coming back, and how long containment
    actually takes. A queue sorted by severity cannot show any of those.

    Read-only. The agent reasons over records and executes nothing.
    """
    org_id = resolve_organization_id(user, organization_id)
    since = datetime.now(timezone.utc) - timedelta(days=days)

    clusters = await IncidentReconstructor(db).reconstruct(org_id, since=since)
    payload = {"clusters": [cluster.to_dict() for cluster in clusters]}

    try:
        findings = await supervisor.dispatch(
            agent_type="incident_response",
            payload=payload,
            organization_id=org_id,
            strict=True,
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except Exception as exc:
        logger.error("Incident review failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"The incident-response agent failed, so no conclusion can be drawn: {exc}",
        ) from exc

    return {
        "organization_id": str(org_id),
        "window_days": days,
        "incidents_reviewed": len(clusters),
        "findings_count": len(findings),
        "findings": [
            {
                "finding_type": finding.finding_type,
                "severity": finding.severity,
                "title": finding.title,
                "description": finding.description,
                "asset_path": finding.asset_path,
                "confidence_score": finding.confidence_score,
                "tags": finding.tags,
            }
            for finding in findings
        ],
    }

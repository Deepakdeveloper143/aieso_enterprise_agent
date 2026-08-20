from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.api.deps import CurrentUser, require_permission
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.exceptions import AgentNotFoundError, AgentUnavailableError

router = APIRouter(prefix="/agents", tags=["agents"])


class DispatchRequest(BaseModel):
    # Scope comes from the token, not the body.
    agent_type: str
    payload: dict[str, Any] = {}
    device_id: Optional[uuid.UUID] = None
    scan_id: Optional[uuid.UUID] = None
    priority: int = 5
    timeout_seconds: Optional[int] = None


class DispatchParallelRequest(BaseModel):
    tasks: list[DispatchRequest]


@router.get("")
async def list_agents(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """List all registered agents and their current health/status."""
    return {"agents": supervisor.list_agents(), "stats": supervisor.stats}


@router.post("/dispatch")
async def dispatch_task(
    body: DispatchRequest,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Dispatch a task to a specific agent type and return raw findings.

    This bypasses the finding pipeline, so results are not persisted, scored,
    or routed to an approval queue. Use POST /scans/run for governed scanning.
    """
    try:
        findings = await supervisor.dispatch(
            agent_type=body.agent_type,
            payload=body.payload,
            organization_id=user.organization_id,
            device_id=body.device_id,
            scan_id=body.scan_id,
            priority=body.priority,
            timeout_seconds=body.timeout_seconds,
        )
    except AgentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except AgentUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    return {
        "findings_count": len(findings),
        "findings": [
            {
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "asset_path": f.asset_path,
                "confidence_score": f.confidence_score,
            }
            for f in findings
        ],
    }


@router.post("/dispatch/parallel")
async def dispatch_parallel(
    body: DispatchParallelRequest,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """Dispatch multiple tasks to different agents concurrently."""
    task_dicts = [t.model_dump() for t in body.tasks]
    results = await supervisor.dispatch_parallel(task_dicts, user.organization_id)
    return {
        "results": {
            agent_type: [
                {
                    "finding_type": f.finding_type,
                    "severity": f.severity,
                    "title": f.title,
                }
                for f in findings
            ]
            for agent_type, findings in results.items()
        }
    }

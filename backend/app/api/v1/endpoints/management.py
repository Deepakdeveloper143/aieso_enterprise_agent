from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.management.enrollment import EnrollmentService
from app.management.fleet import FleetService
from app.management.operations import describe_operations
from app.management.task_queue import EndpointTaskQueue
from app.models.management import EndpointTask, EnrollmentToken
from app.monitoring.publisher import TOPIC_TASK_STATE, publish_event

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/management", tags=["management"])


# ----------------------------------------------------------------------
# Request bodies
# ----------------------------------------------------------------------

class GroupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)
    priority: int = Field(default=0, ge=0, le=1000)


class GroupMembershipRequest(BaseModel):
    device_ids: list[uuid.UUID] = Field(default_factory=list, max_length=5000)


class EnrollmentTokenRequest(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    max_uses: int = Field(default=1, ge=1, le=10_000)
    ttl_hours: int = Field(default=24, ge=1, le=720)
    device_group_id: Optional[uuid.UUID] = None


class DispatchRequest(BaseModel):
    """
    A request to queue one operation.

    `operation` is validated against the allowlist rather than being free text.
    There is no field here that becomes a command on an endpoint.
    """

    operation: str = Field(min_length=1, max_length=60)
    device_ids: Optional[list[uuid.UUID]] = Field(default=None, max_length=5000)
    group_id: Optional[uuid.UUID] = None
    parameters: Optional[dict[str, Any]] = None
    # Required for any operation that changes endpoint state. The queue refuses
    # to dispatch one without an approval that has actually been granted.
    approval_request_id: Optional[uuid.UUID] = None
    priority: int = Field(default=5, ge=1, le=10)


class RevokeDeviceRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=255)


# ----------------------------------------------------------------------
# Fleet
# ----------------------------------------------------------------------

@router.get("/fleet/summary")
async def fleet_summary(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Headline fleet numbers, aggregated server-side."""
    org_id = resolve_organization_id(user, organization_id)
    summary = await FleetService(db).summary(org_id)
    return {"organization_id": str(org_id), **summary.to_dict()}


@router.get("/devices")
async def list_devices(
    group_id: Optional[uuid.UUID] = None,
    device_status: Optional[str] = Query(default=None, max_length=30),
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org_id = resolve_organization_id(user, organization_id)
    return await FleetService(db).list_devices(
        organization_id=org_id,
        group_id=group_id,
        status=device_status,
        limit=limit,
        offset=offset,
    )


@router.get("/devices/{device_id}")
async def device_detail(
    device_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await FleetService(db).device_detail(user.organization_id, device_id)


@router.get("/devices/{device_id}/heartbeats")
async def device_heartbeats(
    device_id: uuid.UUID,
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    The health series for one device.

    A series rather than the latest value, because "this laptop has been
    degrading for a week" and "this laptop is degraded" call for different
    responses and only the series distinguishes them.
    """
    history = await FleetService(db).heartbeat_history(
        user.organization_id, device_id, hours=hours
    )
    return {"device_id": str(device_id), "hours": hours, "heartbeats": history}


@router.post("/devices/{device_id}/revoke")
async def revoke_device(
    device_id: uuid.UUID,
    payload: RevokeDeviceRequest,
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Cut an endpoint off from the management plane.

    The device record is kept. Its findings, scans, and audit history are the
    account of what happened on that machine, and deleting them to revoke
    access would destroy exactly the evidence a revocation usually accompanies.
    """
    service = EnrollmentService(db, audit=AuditEngine(db))
    await service.revoke_device(
        organization_id=user.organization_id,
        device_id=device_id,
        revoked_by=user.id,
        revoked_by_email=user.email,
        reason=payload.reason,
    )
    return {"device_id": str(device_id), "revoked": True}


# ----------------------------------------------------------------------
# Device groups
# ----------------------------------------------------------------------

@router.get("/groups")
async def list_groups(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return {"groups": await FleetService(db).list_groups(user.organization_id)}


@router.post("/groups", status_code=status.HTTP_201_CREATED)
async def create_group(
    payload: GroupRequest,
    user: CurrentUser = Depends(require_permission(Permission.POLICY_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    group = await FleetService(db, audit=AuditEngine(db)).create_group(
        organization_id=user.organization_id,
        name=payload.name,
        created_by=user.id,
        description=payload.description,
        priority=payload.priority,
    )
    return {
        "id": str(group.id),
        "name": group.name,
        "slug": group.slug,
        "priority": group.priority,
    }


@router.put("/groups/{group_id}/devices")
async def set_group_devices(
    group_id: uuid.UUID,
    payload: GroupMembershipRequest,
    user: CurrentUser = Depends(require_permission(Permission.POLICY_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Replace a group's membership with exactly the supplied devices.

    Declarative rather than incremental: a manager editing a group is
    describing the end state, and add/remove calls would make the result depend
    on what the group contained when the page was loaded.
    """
    result = await FleetService(db, audit=AuditEngine(db)).set_group_membership(
        organization_id=user.organization_id,
        group_id=group_id,
        device_ids=payload.device_ids,
        added_by=user.id,
    )
    return {"group_id": str(group_id), **result}


# ----------------------------------------------------------------------
# Enrollment
# ----------------------------------------------------------------------

@router.post("/enrollment-tokens", status_code=status.HTTP_201_CREATED)
async def issue_enrollment_token(
    payload: EnrollmentTokenRequest,
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Mint a token that lets endpoints join this organization.

    The plaintext is returned exactly once. Only its digest is stored, so there
    is no endpoint that can hand it back — an enrollment token creates devices
    inside a tenant, and one retrievable from the console would be a standing
    key to the fleet for anyone who reaches the console.
    """
    service = EnrollmentService(db, audit=AuditEngine(db))
    issued = await service.issue_token(
        organization_id=user.organization_id,
        label=payload.label,
        created_by=user.id,
        created_by_email=user.email,
        max_uses=payload.max_uses,
        ttl_hours=payload.ttl_hours,
        device_group_id=payload.device_group_id,
    )
    return {
        "token": issued.token,
        "token_id": str(issued.token_id),
        "label": issued.label,
        "prefix": issued.prefix,
        "expires_at": issued.expires_at.isoformat(),
        "max_uses": issued.max_uses,
        "warning": (
            "This token is shown once. Store it somewhere safe — it cannot be "
            "retrieved again, only revoked and reissued."
        ),
    }


@router.get("/enrollment-tokens")
async def list_enrollment_tokens(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    tokens = (
        await db.execute(
            select(EnrollmentToken)
            .where(EnrollmentToken.organization_id == user.organization_id)
            .order_by(EnrollmentToken.created_at.desc())
            .limit(200)
        )
    ).scalars().all()

    return {
        "tokens": [
            {
                "id": str(token.id),
                "label": token.label,
                # The prefix only — enough to identify which token to revoke,
                # not enough to use one.
                "prefix": token.token_prefix,
                "max_uses": token.max_uses,
                "use_count": token.use_count,
                "expires_at": token.expires_at.isoformat() if token.expires_at else None,
                "revoked": token.revoked,
                "last_used_at": (
                    token.last_used_at.isoformat() if token.last_used_at else None
                ),
                "device_group_id": (
                    str(token.device_group_id) if token.device_group_id else None
                ),
            }
            for token in tokens
        ]
    }


@router.delete("/enrollment-tokens/{token_id}")
async def revoke_enrollment_token(
    token_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    service = EnrollmentService(db, audit=AuditEngine(db))
    token = await service.revoke_token(
        organization_id=user.organization_id,
        token_id=token_id,
        revoked_by=user.id,
        revoked_by_email=user.email,
    )
    return {"token_id": str(token.id), "revoked": True}


# ----------------------------------------------------------------------
# Remote operations
# ----------------------------------------------------------------------

@router.get("/operations")
async def list_operations(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
) -> dict[str, Any]:
    """
    The catalogue of operations an endpoint will accept.

    Published so the console can render exactly what is possible, and so the
    boundary is inspectable: anything not on this list cannot be asked of a
    device through this API.
    """
    return {"operations": describe_operations()}


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
async def dispatch_task(
    payload: DispatchRequest,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Queue an operation for one device, a group, or an explicit set.

    Nothing is executed here. The task is queued, the endpoint collects it and
    runs it locally under its own privilege checks, and any operation that
    changes endpoint state is refused unless it references an approval that has
    actually been granted.
    """
    queue = EndpointTaskQueue(db, audit=AuditEngine(db))
    result = await queue.dispatch(
        user=user,
        operation=payload.operation,
        organization_id=user.organization_id,
        device_ids=payload.device_ids,
        group_id=payload.group_id,
        parameters=payload.parameters,
        approval_request_id=payload.approval_request_id,
        priority=payload.priority,
    )

    await publish_event(
        topic=TOPIC_TASK_STATE,
        organization_id=user.organization_id,
        payload={
            "state": "queued",
            "operation": result.operation,
            "queued": result.queued,
            "skipped": result.skipped,
        },
        severity="low",
    )
    return result.to_dict()


@router.get("/tasks")
async def list_tasks(
    device_id: Optional[uuid.UUID] = None,
    task_status: Optional[str] = Query(default=None, max_length=20),
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    query = select(EndpointTask).where(
        EndpointTask.organization_id == user.organization_id
    )
    if device_id is not None:
        query = query.where(EndpointTask.device_id == device_id)
    if task_status:
        query = query.where(EndpointTask.status == task_status)

    tasks = (
        await db.execute(query.order_by(EndpointTask.created_at.desc()).limit(limit))
    ).scalars().all()

    return {
        "tasks": [
            {
                "id": str(task.id),
                "device_id": str(task.device_id),
                "operation": task.operation,
                "status": task.status,
                "priority": task.priority,
                "requires_approval": task.requires_approval,
                "approval_request_id": (
                    str(task.approval_request_id) if task.approval_request_id else None
                ),
                "attempt": task.attempt,
                "created_at": task.created_at.isoformat() if task.created_at else None,
                "dispatched_at": (
                    task.dispatched_at.isoformat() if task.dispatched_at else None
                ),
                "completed_at": (
                    task.completed_at.isoformat() if task.completed_at else None
                ),
                "error": task.error,
                "scan_id": str(task.scan_id) if task.scan_id else None,
            }
            for task in tasks
        ]
    }


@router.post("/tasks/{task_id}/cancel")
async def cancel_task(
    task_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Withdraw a queued or running task.

    A task already executing on an endpoint is marked cancelled but not
    interrupted: stopping a remediation halfway is more dangerous than letting
    it finish and verify. The cancellation prevents a retry and records intent.
    """
    queue = EndpointTaskQueue(db, audit=AuditEngine(db))
    task = await queue.cancel(
        user=user, organization_id=user.organization_id, task_id=task_id
    )
    return {"task_id": str(task.id), "status": task.status}

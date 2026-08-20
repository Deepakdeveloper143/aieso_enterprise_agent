from __future__ import annotations

import logging
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.a2a.cards import cards_summary, card_for, discover
from app.a2a.models import A2AAuthContext
from app.a2a.router import A2ARouter
from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db
from app.models.a2a import A2ATaskEvent, A2ATaskRecord

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/a2a", tags=["a2a"])


class A2ATaskRequest(BaseModel):
    """A request to task one agent over A2A."""

    recipient_agent: str = Field(min_length=1, max_length=60)
    task_type: Optional[str] = Field(default=None, max_length=80)
    payload: dict[str, Any] = Field(default_factory=dict)
    requested_capabilities: list[str] = Field(default_factory=list, max_length=20)
    priority: int = Field(default=5, ge=1, le=10)
    # Chain a request onto an existing correlation, so a caller building a
    # multi-agent flow keeps one correlation id across every hop.
    correlation_id: Optional[str] = Field(default=None, max_length=64)
    parent_task_id: Optional[str] = Field(default=None, max_length=64)


def _auth_from_user(user: CurrentUser, org_id) -> A2AAuthContext:
    return A2AAuthContext(
        principal=str(user.id),
        organization_id=org_id,
        role=user.role,
        permissions=tuple(p.value for p in user.permissions),
        on_behalf_of=user.email,
    )


@router.get("/agents")
async def list_a2a_agents(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    A2A discovery: every registered agent's card.

    Cards are built from the live registry, so this cannot disagree with what
    the agents actually offer. Privileged capabilities are not advertised —
    they are not dispatchable over A2A.
    """
    return cards_summary(await discover(supervisor))


@router.get("/agents/{agent_id}")
async def get_a2a_agent(
    agent_id: str,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    card = await card_for(supervisor, agent_id)
    if card is None:
        raise HTTPException(status_code=404, detail=f"No agent named {agent_id!r}.")
    return card.model_dump()


@router.get("/agents/{agent_id}/card")
async def get_a2a_agent_card(
    agent_id: str,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """The Agent Card — the same content as the agent view, at the A2A-standard
    path."""
    card = await card_for(supervisor, agent_id)
    if card is None:
        raise HTTPException(status_code=404, detail=f"No agent named {agent_id!r}.")
    return card.model_dump()


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
async def create_a2a_task(
    body: A2ATaskRequest,
    organization_id: Optional[Any] = None,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    Submit an A2A task to one agent.

    The request is signed, validated, and authorized before the agent runs. A
    privileged capability is refused here — A2A never becomes a path around the
    human approval workflow. A task failure is returned as a structured result
    (with an HTTP 200-family status), not a 500: the request was handled, the
    thing it asked for may not have succeeded, and the caller needs to tell
    those apart.
    """
    org_id = resolve_organization_id(user, organization_id)
    auth = _auth_from_user(user, org_id)
    a2a = A2ARouter(db, supervisor=supervisor)

    envelope = a2a.build_request(
        sender_agent="supervisor",
        recipient_agent=body.recipient_agent,
        task_type=body.task_type or f"{body.recipient_agent}.execute",
        auth=auth,
        payload=body.payload,
        requested_capabilities=tuple(body.requested_capabilities),
        correlation_id=body.correlation_id,
        parent_task_id=body.parent_task_id,
        priority=body.priority,
    )
    result = await a2a.handle(envelope, auth)
    return {
        "request": envelope.to_public_dict(),
        "result": result.to_dict(),
    }


@router.get("/tasks/{task_id}")
async def get_a2a_task(
    task_id: str,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """One A2A task with its lifecycle timeline, scoped to the caller's org."""
    org_id = resolve_organization_id(user, None)
    record = await db.get(A2ATaskRecord, task_id)
    # Scoped in code: a task with no organization (a purely internal system
    # task) is visible; one belonging to another tenant is answered as absent.
    if record is None or (
        record.organization_id is not None and record.organization_id != org_id
    ):
        raise HTTPException(status_code=404, detail="No such A2A task.")

    events = (
        await db.execute(
            select(A2ATaskEvent)
            .where(A2ATaskEvent.a2a_task_id == task_id)
            .order_by(A2ATaskEvent.created_at)
        )
    ).scalars().all()

    return {
        "task_id": record.id,
        "correlation_id": record.correlation_id,
        "parent_task_id": record.parent_task_id,
        "sender_agent": record.sender_agent,
        "recipient_agent": record.recipient_agent,
        "task_type": record.task_type,
        "status": record.status,
        "requested_capabilities": record.requested_capabilities or [],
        "findings_count": record.findings_count,
        "error": (
            {"code": record.error_code, "message": record.error_message}
            if record.error_code
            else None
        ),
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "timeline": [
            {
                "event": e.event,
                "detail": e.detail,
                "at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ],
    }


@router.get("/tasks")
async def list_a2a_tasks(
    correlation_id: Optional[str] = Query(default=None, max_length=64),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    A2A tasks for the caller's organization, newest first.

    Filter by `correlation_id` to see one whole chain — every hop of a
    Supervisor → Security → Vulnerability → … flow shares it.
    """
    org_id = resolve_organization_id(user, None)
    query = select(A2ATaskRecord).where(A2ATaskRecord.organization_id == org_id)
    if correlation_id:
        query = query.where(A2ATaskRecord.correlation_id == correlation_id)

    rows = (
        await db.execute(query.order_by(A2ATaskRecord.created_at.desc()).limit(limit))
    ).scalars().all()

    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "tasks": [
            {
                "task_id": r.id,
                "correlation_id": r.correlation_id,
                "sender_agent": r.sender_agent,
                "recipient_agent": r.recipient_agent,
                "task_type": r.task_type,
                "status": r.status,
                "findings_count": r.findings_count,
                "error_code": r.error_code,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.post("/tasks/{task_id}/cancel")
async def cancel_a2a_task(
    task_id: str,
    user: CurrentUser = Depends(require_permission(Permission.AGENT_DISPATCH)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    Cancel a running A2A task in this process.

    Cooperative — it stops the task at its next await point. A task not running
    here (already finished, or on another instance) reports `cancelled: false`
    rather than pretending to have stopped something it cannot reach.
    """
    cancelled = await A2ARouter(db, supervisor=supervisor).cancel(task_id)
    return {"task_id": task_id, "cancelled": cancelled}

from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.permissions import Permission
from app.database import get_db
from app.models.investigation import Investigation
from app.observability.context import correlation_id
from app.orchestration import runner
from app.orchestration.engine import InvestigationEngine
from app.orchestration.plan import available_playbooks
from app.orchestration.stages import PROGRESS_STAGES, is_terminal

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/investigations", tags=["investigations"])


class InvestigationRequest(BaseModel):
    """What to investigate, and against what."""

    investigation_type: str = Field(min_length=1, max_length=60)
    title: Optional[str] = Field(default=None, max_length=300)
    device_id: Optional[uuid.UUID] = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    start: bool = Field(
        default=True,
        description=(
            "Begin immediately. Set false to review the plan before any agent runs."
        ),
    )


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


def _describe(investigation: Investigation) -> dict[str, Any]:
    return {
        "id": str(investigation.id),
        "organization_id": str(investigation.organization_id),
        "investigation_type": investigation.investigation_type,
        "stage": investigation.stage,
        "is_terminal": is_terminal(investigation.stage),
        "title": investigation.title,
        "summary": investigation.summary,
        "device_id": str(investigation.device_id) if investigation.device_id else None,
        "scan_id": str(investigation.scan_id) if investigation.scan_id else None,
        "findings_total": investigation.findings_total,
        "findings_persisted": investigation.findings_persisted,
        "approvals_raised": investigation.approvals_raised,
        "highest_severity": investigation.highest_severity,
        "risk_score": investigation.risk_score,
        "correlation_count": investigation.correlation_count,
        "explanation": investigation.explanation,
        # Surfaced rather than buried. Every figure above is computed from agent
        # output; this says only whether the prose was rewritten by a model.
        "explanation_ai_generated": investigation.explanation_ai_generated,
        "recommendations": investigation.recommendations or [],
        "error": investigation.error,
        "cancelled_reason": investigation.cancelled_reason,
        "escalation_reason": investigation.escalation_reason,
        "started_at": investigation.started_at.isoformat() if investigation.started_at else None,
        "completed_at": (
            investigation.completed_at.isoformat() if investigation.completed_at else None
        ),
        "duration_ms": investigation.duration_ms,
        "created_at": investigation.created_at.isoformat() if investigation.created_at else None,
        "correlation_id": investigation.correlation_id,
    }


@router.get("/playbooks")
async def list_playbooks(
    user: CurrentUser = Depends(require_permission(Permission.SCAN_READ)),
) -> dict[str, Any]:
    """
    The investigation types this deployment can run, and which agents each uses.

    Routing is declared, not inferred by a model. Which agents examine a
    ransomware alert is a security decision that has to be reviewable and
    identical on every run — and a caller can see exactly what a playbook will
    touch before starting one.
    """
    return {
        "playbooks": available_playbooks(),
        "stages": [stage.value for stage in PROGRESS_STAGES],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_investigation(
    payload: InvestigationRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Plan an investigation, and by default start it.

    Returns as soon as the plan is persisted rather than when the agents
    finish. An investigation runs for minutes; holding the request open would
    make the console appear hung and would tie a long-lived scheduler to a
    request's database session.

    Nothing here changes an endpoint. Investigations dispatch detection agents
    only — the findings they produce enter the existing approval workflow, and
    a human decides before anything is applied.
    """
    org_id = resolve_organization_id(user, organization_id)
    engine = InvestigationEngine(db)

    investigation = await engine.create(
        org_id,
        investigation_type=payload.investigation_type,
        title=payload.title,
        parameters=payload.parameters,
        device_id=payload.device_id,
        initiated_by=user.id,
    )
    await db.commit()

    started = False
    if payload.start:
        try:
            runner.launch(investigation.id, org_id, correlation=correlation_id())
            started = True
        except runner.InvestigationBusy as exc:
            # 202 rather than 503: the investigation exists and is planned, and
            # the caller can start it later. Reporting a failure would suggest
            # the plan was lost.
            logger.warning("Investigation %s queued but not started: %s", investigation.id, exc)

    return {
        **_describe(investigation),
        "plan": investigation.plan,
        "started": started,
        "note": (
            "Running. Poll this investigation or watch the live stream for progress."
            if started
            else "Planned but not started. POST /investigations/{id}/run to begin."
        ),
    }


@router.post("/{investigation_id}/run")
async def run_investigation(
    investigation_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Start a planned investigation, or restart one that failed."""
    org_id = resolve_organization_id(user, organization_id)
    investigation = await InvestigationEngine(db).get(org_id, investigation_id)

    if runner.is_running(investigation_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This investigation is already running.",
        )
    if is_terminal(investigation.stage) and investigation.stage != "failed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"This investigation finished as {investigation.stage}. Create a new "
                f"one rather than re-running a completed record."
            ),
        )

    try:
        runner.launch(investigation_id, org_id, correlation=correlation_id())
    except runner.InvestigationBusy as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc

    return {"id": str(investigation_id), "started": True}


@router.get("")
async def list_investigations(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    stage: Optional[str] = Query(default=None, max_length=30),
    active_only: bool = False,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org_id = resolve_organization_id(user, organization_id)

    query = select(Investigation).where(Investigation.organization_id == org_id)
    if stage:
        query = query.where(Investigation.stage == stage)
    if active_only:
        query = query.where(
            Investigation.stage.not_in(
                ("completed", "failed", "cancelled", "escalated")
            )
        )

    rows = (
        await db.execute(query.order_by(Investigation.created_at.desc()).limit(limit))
    ).scalars().all()

    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "investigations": [_describe(row) for row in rows],
    }


@router.get("/stats")
async def investigation_stats(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org_id = resolve_organization_id(user, organization_id)
    return {
        "organization_id": str(org_id),
        **await InvestigationEngine(db).stats(org_id),
    }


@router.get("/{investigation_id}")
async def get_investigation(
    investigation_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    One investigation, with its task graph and stage timeline.

    The timeline is what a console renders as progress. It comes from persisted
    transitions rather than being inferred from the current stage, so the
    duration of each step survives a restart and an after-action review can see
    where the time actually went.
    """
    org_id = resolve_organization_id(user, organization_id)
    engine = InvestigationEngine(db)
    investigation = await engine.get(org_id, investigation_id)

    tasks = await engine.tasks_for(investigation_id)
    timeline = await engine.timeline_for(investigation_id)

    return {
        **_describe(investigation),
        "plan": investigation.plan,
        "parameters": investigation.parameters,
        "running_here": runner.is_running(investigation_id),
        "tasks": [
            {
                "task_key": task.task_key,
                "agent_type": task.agent_type,
                "status": task.status,
                "depends_on": task.depends_on or [],
                "optional": task.optional,
                "attempt": task.attempt,
                "max_attempts": task.max_attempts,
                "findings_count": task.findings_count,
                "severity_counts": task.severity_counts or {},
                "duration_ms": task.duration_ms,
                "error": task.error,
                "skip_reason": task.skip_reason,
                "finished_at": task.finished_at.isoformat() if task.finished_at else None,
            }
            for task in tasks
        ],
        "timeline": [
            {
                "from_stage": entry.from_stage,
                "to_stage": entry.to_stage,
                "note": entry.note,
                "duration_ms": entry.duration_ms,
                "at": entry.created_at.isoformat() if entry.created_at else None,
            }
            for entry in timeline
        ],
    }


@router.post("/{investigation_id}/cancel")
async def cancel_investigation(
    investigation_id: uuid.UUID,
    payload: ReasonRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Stop an investigation.

    Safe at any point: every agent an investigation dispatches is read-only, so
    there is no partially applied change to unwind. Whatever was already found
    is kept.
    """
    org_id = resolve_organization_id(user, organization_id)
    engine = InvestigationEngine(db)
    investigation = await engine.get(org_id, investigation_id)
    await engine.cancel(investigation, reason=payload.reason, actor_id=user.id)
    return _describe(investigation)


@router.post("/{investigation_id}/escalate")
async def escalate_investigation(
    investigation_id: uuid.UUID,
    payload: ReasonRequest,
    organization_id: Optional[uuid.UUID] = None,
    # Escalation is a judgement that this needs a human owner, which is the
    # same class of decision as approving remediation — hence the same
    # permission rather than a new one.
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Hand the investigation to a person. Terminal for the engine."""
    org_id = resolve_organization_id(user, organization_id)
    engine = InvestigationEngine(db)
    investigation = await engine.get(org_id, investigation_id)
    await engine.escalate(investigation, reason=payload.reason, actor_id=user.id)
    return _describe(investigation)

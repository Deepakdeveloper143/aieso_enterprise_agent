from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import and_, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    assert_can_approve,
    assert_same_organization,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.core.workflow_engine import WorkflowEngine, is_approval_expired
from app.database import get_db
from app.exceptions import (
    ApprovalExpiredError,
    InvalidStateTransitionError,
    WorkflowNotFoundError,
)
from app.models.finding import Finding, Recommendation
from app.models.workflow import ApprovalRequest

router = APIRouter(prefix="/approvals", tags=["approvals"])


class DecisionRequest(BaseModel):
    notes: Optional[str] = None


class RejectionRequest(BaseModel):
    reason: str = Field(min_length=10)


def _approval_to_dict(a: ApprovalRequest) -> dict:
    # A row can be status 'pending' and past its deadline at the same time.
    # Reporting only the stored status let the queue advertise decisions the
    # workflow engine would refuse, so expiry is surfaced as its own field.
    expired = a.status == "pending" and is_approval_expired(a.expires_at)
    return {
        "id": str(a.id),
        "workflow_state_id": str(a.workflow_state_id),
        "finding_id": str(a.finding_id),
        "organization_id": str(a.organization_id),
        "title": a.title,
        "description": a.description,
        "action_summary": a.action_summary,
        "risk_level": a.risk_level,
        "status": a.status,
        "is_expired": expired,
        "expires_at": a.expires_at.isoformat() if a.expires_at else None,
        "decided_by": str(a.decided_by) if a.decided_by else None,
        "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        "decision_notes": a.decision_notes,
        "created_at": a.created_at.isoformat(),
    }


async def _retire_expired(
    db: AsyncSession, approval: ApprovalRequest, user: CurrentUser
) -> None:
    """
    Move a lapsed request to 'expired' and commit it before the caller raises.

    The commit is the point. Setting the status and then raising left the change
    to be discarded by the session rollback in `get_db`, so the row stayed
    'pending' forever and every retry produced the same 410 — the queue could
    never drain.
    """
    approval.status = "expired"

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="approval.expired",
        description=(
            f"Approval window closed without a decision for: {approval.title}"
        ),
        organization_id=approval.organization_id,
        resource_type="approval_request",
        resource_id=str(approval.id),
        severity="warning",
        metadata={
            "workflow_id": str(approval.workflow_state_id),
            "finding_id": str(approval.finding_id),
            "risk_level": approval.risk_level,
            "expires_at": approval.expires_at.isoformat() if approval.expires_at else None,
        },
    )
    await db.commit()


async def _load_for_decision(
    db: AsyncSession,
    approval_id: uuid.UUID,
    user: CurrentUser,
    *,
    require_unexpired: bool,
) -> ApprovalRequest:
    rows = await db.execute(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))
    approval = rows.scalar_one_or_none()
    if approval is None:
        raise HTTPException(status_code=404, detail=f"Approval request {approval_id} not found")

    assert_same_organization(user, approval.organization_id, "Approval request")

    if approval.status != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"Approval request is already '{approval.status}' and cannot be decided again.",
        )

    # Rejection stays available on a lapsed request: it authorizes nothing, and
    # blocking it would leave the operator no way to clear the queue.
    if require_unexpired and is_approval_expired(approval.expires_at):
        await _retire_expired(db, approval, user)
        raise HTTPException(
            status_code=410,
            detail=(
                f"This approval expired at "
                f"{approval.expires_at:%Y-%m-%d %H:%M UTC} and can no longer authorize "
                f"remediation. The finding is still open — rescan to raise a fresh "
                f"approval request."
            ),
        )
    return approval


@router.get("")
async def list_approvals(
    organization_id: Optional[uuid.UUID] = Query(None),
    status_filter: str = Query("pending", alias="status"),
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    The SOC approval queue — what a human must decide on before anything executes.

    'pending' means actionable, so lapsed requests are excluded rather than
    listed alongside live ones: a queue that offers decisions the engine will
    reject trains operators to ignore it. They remain retrievable under the
    'expired' filter, because a request that timed out without a decision is
    itself worth seeing.
    """
    org_id = resolve_organization_id(user, organization_id)
    now = datetime.now(timezone.utc)
    unexpired = or_(ApprovalRequest.expires_at.is_(None), ApprovalRequest.expires_at > now)

    query = select(ApprovalRequest).where(ApprovalRequest.organization_id == org_id)
    if status_filter == "pending":
        query = query.where(ApprovalRequest.status == "pending", unexpired)
    elif status_filter == "expired":
        # Both the rows already retired and the ones whose deadline has passed
        # but that nobody has tried to decide on yet.
        query = query.where(
            or_(
                ApprovalRequest.status == "expired",
                and_(ApprovalRequest.status == "pending", not_(unexpired)),
            )
        )
    elif status_filter != "all":
        query = query.where(ApprovalRequest.status == status_filter)

    query = query.order_by(ApprovalRequest.created_at.desc()).limit(limit).offset(offset)

    rows = await db.execute(query)
    approvals = rows.scalars().all()
    return {
        "total": len(approvals),
        "status": status_filter,
        "approvals": [_approval_to_dict(a) for a in approvals],
    }


@router.get("/{approval_id}")
async def get_approval(
    approval_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Full decision context: the request, the finding, and the recommended steps."""
    rows = await db.execute(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))
    approval = rows.scalar_one_or_none()
    if approval is None:
        raise HTTPException(status_code=404, detail=f"Approval request {approval_id} not found")

    assert_same_organization(user, approval.organization_id, "Approval request")

    finding_rows = await db.execute(select(Finding).where(Finding.id == approval.finding_id))
    finding = finding_rows.scalar_one_or_none()

    rec_rows = await db.execute(
        select(Recommendation).where(Recommendation.finding_id == approval.finding_id)
    )
    recommendation = rec_rows.scalar_one_or_none()

    return {
        **_approval_to_dict(approval),
        # An expired request cannot authorize anything regardless of role, so
        # the flag the UI enables its Approve button from must say so.
        "can_decide": (
            _can_decide(user, approval.risk_level)
            and not is_approval_expired(approval.expires_at)
        ),
        "finding": (
            {
                "id": str(finding.id),
                "finding_type": finding.finding_type,
                "severity": finding.severity,
                "risk_score": finding.risk_score,
                "asset_path": finding.asset_path,
                "mitre_technique": finding.mitre_technique,
                "occurrence_count": finding.occurrence_count,
                "remediation_status": finding.remediation_status,
            }
            if finding
            else None
        ),
        "recommendation": (
            {
                "summary": recommendation.summary,
                "steps": recommendation.steps or [],
                "rollback_plan": recommendation.rollback_plan,
                "effort_estimate": recommendation.effort_estimate,
            }
            if recommendation
            else None
        ),
    }


def _can_decide(user: CurrentUser, risk_level: Optional[str]) -> bool:
    from app.core.permissions import can_approve_risk

    return can_approve_risk(user.role, risk_level)


@router.post("/{approval_id}/approve")
async def approve(
    approval_id: uuid.UUID,
    body: DecisionRequest,
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Record a human approval. This unlocks the EXECUTE stage but does not
    execute anything — remediation is a separate, explicit step.

    The approver is taken from the authenticated token, never from the request
    body, so an approval cannot be attributed to someone else.
    """
    approval = await _load_for_decision(db, approval_id, user, require_unexpired=True)
    assert_can_approve(user, approval.risk_level)

    engine = WorkflowEngine(db)
    try:
        workflow = await engine.approve(
            workflow_id=approval.workflow_state_id,
            approved_by=user.id,
            notes=body.notes,
        )
    except WorkflowNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ApprovalExpiredError as exc:
        # Reached only if the workflow's own deadline differs from the request's.
        # Retiring the row here too keeps the queue from re-offering it.
        await _retire_expired(db, approval, user)
        raise HTTPException(status_code=410, detail=str(exc))
    except InvalidStateTransitionError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    approval.status = "approved"
    approval.decided_by = user.id
    approval.decided_at = datetime.now(timezone.utc)
    approval.decision_notes = body.notes

    finding_rows = await db.execute(select(Finding).where(Finding.id == approval.finding_id))
    finding = finding_rows.scalar_one_or_none()
    if finding:
        finding.remediation_status = "approved"

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="approval.granted",
        description=f"Approved remediation for: {approval.title}",
        organization_id=approval.organization_id,
        resource_type="approval_request",
        resource_id=str(approval.id),
        severity="warning",
        metadata={
            "workflow_id": str(approval.workflow_state_id),
            "finding_id": str(approval.finding_id),
            "risk_level": approval.risk_level,
            "approver_role": user.role,
            "notes": body.notes,
        },
    )

    return {
        "approval": _approval_to_dict(approval),
        "workflow_stage": workflow.current_stage,
        "approved_at": workflow.approved_at.isoformat() if workflow.approved_at else None,
        "next_step": (
            "Remediation is now authorized. Advance the workflow to 'execute' to apply it."
        ),
    }


@router.post("/{approval_id}/reject")
async def reject(
    approval_id: uuid.UUID,
    body: RejectionRequest,
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Reject the proposed remediation, moving the workflow to a terminal state.

    Rejection is not risk-tiered: declining to act is always the safer choice,
    so any role that can decide approvals may reject one.
    """
    approval = await _load_for_decision(db, approval_id, user, require_unexpired=False)
    engine = WorkflowEngine(db)

    try:
        workflow = await engine.reject(
            workflow_id=approval.workflow_state_id,
            rejected_by=user.id,
            reason=body.reason,
        )
    except WorkflowNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except InvalidStateTransitionError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    approval.status = "rejected"
    approval.decided_by = user.id
    approval.decided_at = datetime.now(timezone.utc)
    approval.decision_notes = body.reason

    finding_rows = await db.execute(select(Finding).where(Finding.id == approval.finding_id))
    finding = finding_rows.scalar_one_or_none()
    if finding:
        # Return the finding to the queue rather than closing it — a rejected
        # remediation does not mean the underlying condition went away.
        finding.remediation_status = "open"

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="approval.rejected",
        description=f"Rejected remediation for: {approval.title}",
        organization_id=approval.organization_id,
        resource_type="approval_request",
        resource_id=str(approval.id),
        severity="warning",
        metadata={
            "reason": body.reason,
            "workflow_id": str(approval.workflow_state_id),
            "decider_role": user.role,
        },
    )

    return {"approval": _approval_to_dict(approval), "workflow_stage": workflow.current_stage}

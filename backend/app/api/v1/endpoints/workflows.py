from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    assert_can_approve,
    assert_same_organization,
    require_permission,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.core.workflow_engine import WorkflowEngine, WorkflowStage
from app.database import get_db
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    InvalidStateTransitionError,
    WorkflowNotFoundError,
)

router = APIRouter(prefix="/workflows", tags=["workflows"])


class CreateWorkflowRequest(BaseModel):
    finding_id: uuid.UUID
    auto_remediate: Optional[bool] = None


class AdvanceWorkflowRequest(BaseModel):
    to_stage: WorkflowStage
    stage_data: Optional[dict] = None


class RejectWorkflowRequest(BaseModel):
    reason: str


def _workflow_to_dict(w) -> dict:
    return {
        "id": str(w.id),
        "finding_id": str(w.finding_id),
        "organization_id": str(w.organization_id),
        "current_stage": w.current_stage,
        "previous_stage": w.previous_stage,
        "is_terminal": w.is_terminal,
        "transition_count": w.transition_count,
        "auto_remediate": w.auto_remediate,
        "approved_at": w.approved_at.isoformat() if w.approved_at else None,
        "approval_expires_at": w.approval_expires_at.isoformat() if w.approval_expires_at else None,
        "stage_data": w.stage_data,
        "failure_reason": w.failure_reason,
        "created_at": w.created_at.isoformat(),
        "updated_at": w.updated_at.isoformat(),
    }


async def _load_scoped(db: AsyncSession, workflow_id: uuid.UUID, user: CurrentUser):
    engine = WorkflowEngine(db)
    try:
        workflow = await engine.get_workflow(workflow_id)
    except WorkflowNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    assert_same_organization(user, workflow.organization_id, "Workflow")
    return engine, workflow


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_workflow(
    body: CreateWorkflowRequest,
    user: CurrentUser = Depends(require_permission(Permission.WORKFLOW_ADVANCE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    engine = WorkflowEngine(db)
    workflow = await engine.create_workflow(
        finding_id=body.finding_id,
        organization_id=user.organization_id,
        auto_remediate=body.auto_remediate,
    )
    return _workflow_to_dict(workflow)


@router.get("/{workflow_id}")
async def get_workflow(
    workflow_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.WORKFLOW_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    _, workflow = await _load_scoped(db, workflow_id, user)
    return _workflow_to_dict(workflow)


@router.post("/{workflow_id}/advance")
async def advance_workflow(
    workflow_id: uuid.UUID,
    body: AdvanceWorkflowRequest,
    user: CurrentUser = Depends(require_permission(Permission.WORKFLOW_ADVANCE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    engine, workflow = await _load_scoped(db, workflow_id, user)

    # Entering EXECUTE is what actually authorizes an endpoint change, so it
    # carries the same seniority requirement as granting the approval. Without
    # this, an analyst could approve a low-risk item and then advance an
    # unrelated critical workflow into execution.
    if body.to_stage is WorkflowStage.EXECUTE:
        if not user.has(Permission.REMEDIATION_EXECUTE):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Your role '{user.role}' does not grant "
                    f"'{Permission.REMEDIATION_EXECUTE.value}'."
                ),
            )
        stage_data = workflow.stage_data or {}
        risk_level = (stage_data.get("risk_assessment") or {}).get("band")
        assert_can_approve(user, risk_level)

    try:
        workflow = await engine.advance(
            workflow_id=workflow_id,
            to_stage=body.to_stage,
            triggered_by=f"user:{user.id}",
            stage_data=body.stage_data,
        )
    except InvalidStateTransitionError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except ApprovalRequiredError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ApprovalExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc))

    if body.to_stage is WorkflowStage.EXECUTE:
        await AuditEngine(db).log_user_action(
            user_id=user.id,
            user_email=user.email,
            action="workflow.execute.authorized",
            description=f"Advanced workflow {workflow_id} into the execute stage",
            organization_id=workflow.organization_id,
            resource_type="workflow",
            resource_id=str(workflow_id),
            severity="warning",
            metadata={"finding_id": str(workflow.finding_id), "role": user.role},
        )

    return _workflow_to_dict(workflow)


@router.post("/{workflow_id}/reject")
async def reject_workflow(
    workflow_id: uuid.UUID,
    body: RejectWorkflowRequest,
    user: CurrentUser = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    engine, _ = _load_scoped(db, workflow_id, user)
    try:
        workflow = await engine.reject(
            workflow_id=workflow_id,
            rejected_by=user.id,
            reason=body.reason,
        )
    except InvalidStateTransitionError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _workflow_to_dict(workflow)


@router.post("/{workflow_id}/run-remediation")
async def run_remediation(
    workflow_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.REMEDIATION_EXECUTE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Execute the approved remediation for this workflow and drive it through
    VERIFY → RESCAN → AUDIT → EXECUTIVE_REPORT → CONTINUOUS_MONITORING →
    COMPLETED (or FAILED with rollback if verification fails).

    This endpoint runs RemediationOrchestrator.run_approved(), which performs
    its own duplicate approval gating (same checks as POST approvals/{id}/approve
    + POST workflows/{id}/advance EXECUTE combined). Executing through here
    rather than two separate calls guarantees the EXECUTE-to-COMPLETED
    transition chain happens atomically and retries from EXECUTE on failure.
    """
    from app.services.remediation import (
        ActionMappingError,
        RemediationError,
        RemediationNotApprovedError,
        RemediationOrchestrator,
    )

    orchestrator = RemediationOrchestrator(db)
    try:
        result = await orchestrator.run_approved(workflow_id, user)
    except RemediationNotApprovedError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc))
    except ActionMappingError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": exc.code, "message": str(exc), "detail": exc.detail},
        )
    except RemediationError as exc:
        status_code = status.HTTP_403_FORBIDDEN
        if exc.code == "WORKFLOW_NOT_FOUND" or exc.code == "FINDING_NOT_FOUND":
            status_code = status.HTTP_404_NOT_FOUND
        if exc.code == "INVALID_STAGE":
            status_code = status.HTTP_409_CONFLICT
        raise HTTPException(
            status_code=status_code,
            detail={"code": exc.code, "message": str(exc), "detail": exc.detail},
        )

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action=(
            "workflow.remediation.succeeded"
            if result.verified
            else "workflow.remediation.failed"
        ),
        description=(
            f"Ran remediation for workflow {workflow_id} — "
            + (
                f"verified successfully (stage {result.final_stage})"
                if result.verified
                else f"verification failed; rolled_back={result.rolled_back}"
            )
        ),
        organization_id=user.organization_id,
        resource_type="workflow",
        resource_id=str(workflow_id),
        severity="warning" if result.verified else "error",
        metadata={
            "remediated": result.remediated,
            "verified": result.verified,
            "rolled_back": result.rolled_back,
            "final_stage": result.final_stage,
            "error": result.error,
        },
    )
    return result.to_dict()

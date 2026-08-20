from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    InvalidStateTransitionError,
    WorkflowNotFoundError,
)
from app.models.workflow import ApprovalRequest, WorkflowState, WorkflowTransition

logger = logging.getLogger(__name__)
settings = get_settings()


class WorkflowStage(str, Enum):
    DETECT = "detect"
    CLASSIFY = "classify"
    EXPLAIN = "explain"
    RECOMMEND = "recommend"
    RISK_ASSESSMENT = "risk_assessment"
    IMPACT_ANALYSIS = "impact_analysis"
    ROLLBACK_PLAN = "rollback_plan"
    USER_APPROVAL = "user_approval"
    EXECUTE = "execute"
    VERIFY = "verify"
    RESCAN = "rescan"
    AUDIT = "audit"
    EXECUTIVE_REPORT = "executive_report"
    CONTINUOUS_MONITORING = "continuous_monitoring"
    COMPLETED = "completed"
    FAILED = "failed"
    REJECTED = "rejected"


# Legal forward transitions for the state machine
_TRANSITIONS: dict[WorkflowStage, list[WorkflowStage]] = {
    WorkflowStage.DETECT: [WorkflowStage.CLASSIFY, WorkflowStage.FAILED],
    WorkflowStage.CLASSIFY: [WorkflowStage.EXPLAIN, WorkflowStage.FAILED],
    WorkflowStage.EXPLAIN: [WorkflowStage.RECOMMEND, WorkflowStage.FAILED],
    WorkflowStage.RECOMMEND: [WorkflowStage.RISK_ASSESSMENT, WorkflowStage.FAILED],
    WorkflowStage.RISK_ASSESSMENT: [WorkflowStage.IMPACT_ANALYSIS, WorkflowStage.FAILED],
    WorkflowStage.IMPACT_ANALYSIS: [WorkflowStage.ROLLBACK_PLAN, WorkflowStage.FAILED],
    WorkflowStage.ROLLBACK_PLAN: [WorkflowStage.USER_APPROVAL, WorkflowStage.FAILED],
    WorkflowStage.USER_APPROVAL: [
        WorkflowStage.EXECUTE,
        WorkflowStage.REJECTED,
        WorkflowStage.FAILED,
    ],
    WorkflowStage.EXECUTE: [WorkflowStage.VERIFY, WorkflowStage.FAILED],
    WorkflowStage.VERIFY: [WorkflowStage.RESCAN, WorkflowStage.FAILED],
    WorkflowStage.RESCAN: [WorkflowStage.AUDIT, WorkflowStage.FAILED],
    WorkflowStage.AUDIT: [WorkflowStage.EXECUTIVE_REPORT, WorkflowStage.FAILED],
    WorkflowStage.EXECUTIVE_REPORT: [WorkflowStage.CONTINUOUS_MONITORING, WorkflowStage.FAILED],
    WorkflowStage.CONTINUOUS_MONITORING: [WorkflowStage.COMPLETED],
    WorkflowStage.COMPLETED: [],
    WorkflowStage.FAILED: [],
    WorkflowStage.REJECTED: [],
}

_TERMINAL_STAGES = {WorkflowStage.COMPLETED, WorkflowStage.FAILED, WorkflowStage.REJECTED}


def _as_aware_utc(value: Optional[datetime]) -> Optional[datetime]:
    """
    Normalize a stored timestamp to timezone-aware UTC.

    Not every backend round-trips timezone information — SQLite returns naive
    datetimes for timezone-aware columns — and comparing naive to aware raises
    TypeError. Since these comparisons gate remediation, they must not depend
    on backend-specific datetime behavior.
    """
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def is_approval_expired(expires_at: Optional[datetime]) -> bool:
    aware = _as_aware_utc(expires_at)
    return aware is not None and aware < datetime.now(timezone.utc)


class WorkflowEngine:
    """
    14-stage remediation workflow state machine.

    Enforces:
    - Legal state transitions only
    - Human approval before execution (unless policy permits auto-remediation)
    - Approval timeout enforcement
    - Full transition audit trail
    - Event emission on every transition

    The engine never performs remediation — it orchestrates workflow state
    and gates the EXECUTE stage behind human or policy approval.
    """

    def __init__(self, db: AsyncSession) -> None:
        self._db = db
        self._auto_remediate = settings.workflow_auto_remediate
        self._approval_timeout_hours = settings.workflow_approval_timeout_hours

    async def create_workflow(
        self,
        finding_id: uuid.UUID,
        organization_id: uuid.UUID,
        auto_remediate: Optional[bool] = None,
    ) -> WorkflowState:
        """Create a new workflow starting at DETECT stage."""
        workflow = WorkflowState(
            finding_id=finding_id,
            organization_id=organization_id,
            current_stage=WorkflowStage.DETECT.value,
            auto_remediate=auto_remediate if auto_remediate is not None else self._auto_remediate,
        )
        self._db.add(workflow)
        await self._db.flush()
        logger.info("Workflow created: %s for finding %s", workflow.id, finding_id)
        return workflow

    async def get_workflow(self, workflow_id: uuid.UUID) -> WorkflowState:
        result = await self._db.execute(
            select(WorkflowState).where(WorkflowState.id == workflow_id)
        )
        workflow = result.scalar_one_or_none()
        if not workflow:
            raise WorkflowNotFoundError(str(workflow_id))
        return workflow

    async def advance(
        self,
        workflow_id: uuid.UUID,
        to_stage: WorkflowStage,
        triggered_by: str,
        stage_data: Optional[dict[str, Any]] = None,
        failure_reason: Optional[str] = None,
    ) -> WorkflowState:
        """
        Advance a workflow to the next stage.

        Validates the transition is legal, enforces approval gates,
        persists the transition record, and updates workflow state.
        """
        workflow = await self.get_workflow(workflow_id)
        from_stage = WorkflowStage(workflow.current_stage)

        if from_stage in _TERMINAL_STAGES:
            raise InvalidStateTransitionError(from_stage.value, to_stage.value)

        allowed = _TRANSITIONS.get(from_stage, [])
        if to_stage not in allowed:
            raise InvalidStateTransitionError(from_stage.value, to_stage.value)

        # Enforce approval gate before EXECUTE
        if to_stage == WorkflowStage.EXECUTE and not workflow.auto_remediate:
            if not workflow.approved_at:
                raise ApprovalRequiredError(str(workflow_id))
            if is_approval_expired(workflow.approval_expires_at):
                raise ApprovalExpiredError(str(workflow_id))

        # Record transition
        transition = WorkflowTransition(
            workflow_state_id=workflow.id,
            from_stage=from_stage.value,
            to_stage=to_stage.value,
            triggered_by=triggered_by,
            transition_metadata=stage_data or {},
        )
        self._db.add(transition)

        # Update workflow state
        workflow.previous_stage = from_stage.value
        workflow.current_stage = to_stage.value
        workflow.transition_count += 1
        workflow.is_terminal = to_stage in _TERMINAL_STAGES

        if stage_data:
            # Build a new dict rather than mutating in place: a JSON column
            # reassigned to the same object is not flagged dirty, so mutating
            # would silently discard every stage after the first.
            workflow.stage_data = {**(workflow.stage_data or {}), to_stage.value: stage_data}

        if failure_reason and to_stage == WorkflowStage.FAILED:
            workflow.failure_reason = failure_reason

        if to_stage == WorkflowStage.USER_APPROVAL and not workflow.auto_remediate:
            workflow.approval_expires_at = datetime.now(timezone.utc) + timedelta(
                hours=self._approval_timeout_hours
            )

        await self._db.flush()
        logger.info(
            "Workflow %s: %s → %s (by %s)",
            workflow_id,
            from_stage.value,
            to_stage.value,
            triggered_by,
        )
        return workflow

    async def approve(
        self,
        workflow_id: uuid.UUID,
        approved_by: uuid.UUID,
        notes: Optional[str] = None,
    ) -> WorkflowState:
        """Record human approval — does NOT advance to EXECUTE automatically."""
        workflow = await self.get_workflow(workflow_id)
        if WorkflowStage(workflow.current_stage) != WorkflowStage.USER_APPROVAL:
            raise InvalidStateTransitionError(workflow.current_stage, "approved")
        if is_approval_expired(workflow.approval_expires_at):
            raise ApprovalExpiredError(str(workflow_id))

        workflow.approved_by = approved_by
        workflow.approved_at = datetime.now(timezone.utc)
        metadata = workflow.stage_data or {}
        metadata["approval_notes"] = notes
        workflow.stage_data = metadata
        await self._db.flush()
        logger.info("Workflow %s approved by user %s", workflow_id, approved_by)
        return workflow

    async def reject(
        self,
        workflow_id: uuid.UUID,
        rejected_by: uuid.UUID,
        reason: str,
    ) -> WorkflowState:
        """Record human rejection and advance to REJECTED terminal stage."""
        workflow = await self.get_workflow(workflow_id)
        workflow.rejected_by = rejected_by
        workflow.rejected_at = datetime.now(timezone.utc)
        workflow.rejection_reason = reason
        await self._db.flush()
        return await self.advance(
            workflow_id=workflow_id,
            to_stage=WorkflowStage.REJECTED,
            triggered_by=f"user:{rejected_by}",
            stage_data={"rejection_reason": reason},
        )

    async def fail(
        self,
        workflow_id: uuid.UUID,
        reason: str,
        triggered_by: str,
    ) -> WorkflowState:
        return await self.advance(
            workflow_id=workflow_id,
            to_stage=WorkflowStage.FAILED,
            triggered_by=triggered_by,
            failure_reason=reason,
        )

    async def create_approval_request(
        self,
        workflow_id: uuid.UUID,
        finding_id: uuid.UUID,
        organization_id: uuid.UUID,
        title: str,
        description: str,
        action_summary: str,
        risk_level: str,
    ) -> ApprovalRequest:
        """Create a persistent approval request record for the UI."""
        workflow = await self.get_workflow(workflow_id)
        request = ApprovalRequest(
            workflow_state_id=workflow_id,
            organization_id=organization_id,
            finding_id=finding_id,
            title=title,
            description=description,
            action_summary=action_summary,
            risk_level=risk_level,
            status="pending",
            expires_at=workflow.approval_expires_at,
        )
        self._db.add(request)
        await self._db.flush()
        return request

    @staticmethod
    def is_terminal(stage: str) -> bool:
        try:
            return WorkflowStage(stage) in _TERMINAL_STAGES
        except ValueError:
            return False

    @staticmethod
    def get_next_stage(current: str) -> Optional[WorkflowStage]:
        """Return the default (non-failure) next stage, or None if terminal."""
        try:
            s = WorkflowStage(current)
        except ValueError:
            return None
        nexts = [x for x in _TRANSITIONS.get(s, []) if x != WorkflowStage.FAILED]
        return nexts[0] if nexts else None

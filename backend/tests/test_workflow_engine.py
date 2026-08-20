from __future__ import annotations

import uuid

import pytest
import pytest_asyncio

from app.core.workflow_engine import WorkflowEngine, WorkflowStage
from app.exceptions import (
    ApprovalRequiredError,
    InvalidStateTransitionError,
    WorkflowNotFoundError,
)


@pytest.mark.asyncio
async def test_create_workflow(db_session):
    engine = WorkflowEngine(db_session)
    finding_id = uuid.uuid4()
    org_id = uuid.uuid4()

    workflow = await engine.create_workflow(finding_id=finding_id, organization_id=org_id)

    assert workflow.current_stage == WorkflowStage.DETECT.value
    assert workflow.finding_id == finding_id
    assert workflow.organization_id == org_id
    assert not workflow.is_terminal
    assert workflow.transition_count == 0


@pytest.mark.asyncio
async def test_advance_detect_to_classify(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4())

    advanced = await engine.advance(
        workflow_id=workflow.id,
        to_stage=WorkflowStage.CLASSIFY,
        triggered_by="security_agent",
        stage_data={"classification": "malware"},
    )

    assert advanced.current_stage == WorkflowStage.CLASSIFY.value
    assert advanced.previous_stage == WorkflowStage.DETECT.value
    assert advanced.transition_count == 1
    assert advanced.stage_data[WorkflowStage.CLASSIFY.value] == {"classification": "malware"}


@pytest.mark.asyncio
async def test_invalid_transition_raises(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4())

    with pytest.raises(InvalidStateTransitionError):
        await engine.advance(
            workflow_id=workflow.id,
            to_stage=WorkflowStage.EXECUTE,  # skipping many stages
            triggered_by="test",
        )


@pytest.mark.asyncio
async def test_execute_requires_approval(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4(), auto_remediate=False)

    # Advance through all stages up to USER_APPROVAL
    stages = [
        WorkflowStage.CLASSIFY,
        WorkflowStage.EXPLAIN,
        WorkflowStage.RECOMMEND,
        WorkflowStage.RISK_ASSESSMENT,
        WorkflowStage.IMPACT_ANALYSIS,
        WorkflowStage.ROLLBACK_PLAN,
        WorkflowStage.USER_APPROVAL,
    ]
    for stage in stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="test_agent",
        )

    # Trying to advance to EXECUTE without approval should fail
    with pytest.raises(ApprovalRequiredError):
        await engine.advance(
            workflow_id=workflow.id,
            to_stage=WorkflowStage.EXECUTE,
            triggered_by="test_agent",
        )


@pytest.mark.asyncio
async def test_approval_unlocks_execute(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4(), auto_remediate=False)

    stages = [
        WorkflowStage.CLASSIFY,
        WorkflowStage.EXPLAIN,
        WorkflowStage.RECOMMEND,
        WorkflowStage.RISK_ASSESSMENT,
        WorkflowStage.IMPACT_ANALYSIS,
        WorkflowStage.ROLLBACK_PLAN,
        WorkflowStage.USER_APPROVAL,
    ]
    for stage in stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="test_agent",
        )

    user_id = uuid.uuid4()
    workflow = await engine.approve(workflow_id=workflow.id, approved_by=user_id, notes="Approved in test")
    assert workflow.approved_at is not None
    assert workflow.approved_by == user_id

    # Now EXECUTE should succeed
    workflow = await engine.advance(
        workflow_id=workflow.id,
        to_stage=WorkflowStage.EXECUTE,
        triggered_by="executor_agent",
    )
    assert workflow.current_stage == WorkflowStage.EXECUTE.value


@pytest.mark.asyncio
async def test_auto_remediate_skips_approval(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4(), auto_remediate=True)

    stages = [
        WorkflowStage.CLASSIFY,
        WorkflowStage.EXPLAIN,
        WorkflowStage.RECOMMEND,
        WorkflowStage.RISK_ASSESSMENT,
        WorkflowStage.IMPACT_ANALYSIS,
        WorkflowStage.ROLLBACK_PLAN,
        WorkflowStage.USER_APPROVAL,
        WorkflowStage.EXECUTE,
    ]
    for stage in stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="supervisor",
        )
    assert workflow.current_stage == WorkflowStage.EXECUTE.value


@pytest.mark.asyncio
async def test_reject_workflow(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4())

    stages = [
        WorkflowStage.CLASSIFY,
        WorkflowStage.EXPLAIN,
        WorkflowStage.RECOMMEND,
        WorkflowStage.RISK_ASSESSMENT,
        WorkflowStage.IMPACT_ANALYSIS,
        WorkflowStage.ROLLBACK_PLAN,
        WorkflowStage.USER_APPROVAL,
    ]
    for stage in stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="agent",
        )

    user_id = uuid.uuid4()
    workflow = await engine.reject(
        workflow_id=workflow.id,
        rejected_by=user_id,
        reason="Too risky for production",
    )
    assert workflow.current_stage == WorkflowStage.REJECTED.value
    assert workflow.is_terminal
    assert workflow.rejection_reason == "Too risky for production"


@pytest.mark.asyncio
async def test_stage_data_accumulates_across_transitions(db_session):
    """
    Regression: advance() used to mutate stage_data in place and reassign the
    same object, which SQLAlchemy does not flag as dirty. Every stage after the
    first was silently discarded, destroying the workflow's evidence trail.
    """
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4())

    stages = [
        (WorkflowStage.CLASSIFY, {"classification": "malware"}),
        (WorkflowStage.EXPLAIN, {"explanation": "an explanation"}),
        (WorkflowStage.RECOMMEND, {"summary": "quarantine the file"}),
    ]
    for stage, data in stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="test",
            stage_data=data,
        )

    for stage, data in stages:
        assert stage.value in workflow.stage_data, f"lost stage data for {stage.value}"
        assert workflow.stage_data[stage.value] == data


@pytest.mark.asyncio
async def test_naive_expiry_timestamp_does_not_raise(db_session):
    """
    Regression: comparing a backend-returned naive datetime against an aware
    one raised TypeError, which would surface as a 500 on the approval path.
    """
    from datetime import datetime, timedelta

    from app.core.workflow_engine import is_approval_expired

    naive_future = datetime.utcnow() + timedelta(hours=1)
    naive_past = datetime.utcnow() - timedelta(hours=1)

    assert is_approval_expired(naive_future) is False
    assert is_approval_expired(naive_past) is True
    assert is_approval_expired(None) is False


@pytest.mark.asyncio
async def test_workflow_not_found(db_session):
    engine = WorkflowEngine(db_session)
    with pytest.raises(WorkflowNotFoundError):
        await engine.get_workflow(uuid.uuid4())


@pytest.mark.asyncio
async def test_complete_happy_path(db_session):
    engine = WorkflowEngine(db_session)
    workflow = await engine.create_workflow(uuid.uuid4(), uuid.uuid4(), auto_remediate=True)

    all_stages = [
        WorkflowStage.CLASSIFY,
        WorkflowStage.EXPLAIN,
        WorkflowStage.RECOMMEND,
        WorkflowStage.RISK_ASSESSMENT,
        WorkflowStage.IMPACT_ANALYSIS,
        WorkflowStage.ROLLBACK_PLAN,
        WorkflowStage.USER_APPROVAL,
        WorkflowStage.EXECUTE,
        WorkflowStage.VERIFY,
        WorkflowStage.RESCAN,
        WorkflowStage.AUDIT,
        WorkflowStage.EXECUTIVE_REPORT,
        WorkflowStage.CONTINUOUS_MONITORING,
        WorkflowStage.COMPLETED,
    ]
    for stage in all_stages:
        workflow = await engine.advance(
            workflow_id=workflow.id,
            to_stage=stage,
            triggered_by="supervisor",
        )

    assert workflow.current_stage == WorkflowStage.COMPLETED.value
    assert workflow.is_terminal
    assert workflow.transition_count == len(all_stages)

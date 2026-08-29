from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.core.base_agent import AgentFinding
from app.core.workflow_engine import WorkflowEngine, WorkflowStage
from app.models.finding import AIExplanation, Finding, Recommendation
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, Policy, WorkflowState
from app.services.analysis import DETERMINISTIC_MODEL, AnalysisService
from app.services.finding_pipeline import FindingPipeline, compute_fingerprint


ORG_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")


def make_finding(
    finding_type: str = "persistence",
    severity: str = "high",
    title: str = "Suspicious autostart entry 'Updater'",
    asset_path: str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
    **kwargs,
) -> AgentFinding:
    return AgentFinding(
        finding_type=finding_type,
        severity=severity,
        title=title,
        description=kwargs.pop("description", "An autostart entry runs an encoded payload."),
        asset_path=asset_path,
        mitre_tactic=kwargs.pop("mitre_tactic", "Persistence"),
        mitre_technique=kwargs.pop("mitre_technique", "T1547.001"),
        **kwargs,
    )


@pytest.fixture
def pipeline(db_session) -> FindingPipeline:
    # No LLM client: exercises the deterministic path, which is what runs
    # whenever Groq is unreachable in production.
    return FindingPipeline(db=db_session, analysis=AnalysisService(llm=None))


# ----------------------------------------------------------------------
# Fingerprinting and deduplication
# ----------------------------------------------------------------------

def test_fingerprint_is_stable_across_volatile_evidence():
    a = make_finding(raw_data={"pid": 1234, "command_line": "x"})
    b = make_finding(raw_data={"pid": 9999, "command_line": "y"})
    assert compute_fingerprint(a) == compute_fingerprint(b)


def test_fingerprint_differs_by_asset():
    a = make_finding(asset_path=r"HKCU\...\Run\Updater")
    b = make_finding(asset_path=r"HKCU\...\Run\Other")
    assert compute_fingerprint(a) != compute_fingerprint(b)


@pytest.mark.asyncio
async def test_repeated_scan_does_not_create_duplicate_approvals(pipeline, db_session):
    """The same condition seen on ten scans must yield one approval, not ten."""
    finding = make_finding()

    first = await pipeline.process([finding], organization_id=ORG_ID)
    assert first.findings_ingested == 1
    assert first.workflows_created == 1
    assert first.approvals_created == 1

    for _ in range(3):
        repeat = await pipeline.process([make_finding()], organization_id=ORG_ID)
        assert repeat.findings_ingested == 0
        assert repeat.findings_deduplicated == 1
        assert repeat.workflows_created == 0
        assert repeat.approvals_created == 0

    rows = await db_session.execute(select(ApprovalRequest))
    assert len(rows.scalars().all()) == 1

    findings = (await db_session.execute(select(Finding))).scalars().all()
    assert len(findings) == 1
    assert findings[0].occurrence_count == 4


@pytest.mark.asyncio
async def test_recurring_finding_refreshes_volatile_evidence(pipeline, db_session):
    await pipeline.process([make_finding(raw_data={"pid": 111})], organization_id=ORG_ID)
    await pipeline.process([make_finding(raw_data={"pid": 222})], organization_id=ORG_ID)

    finding = (await db_session.execute(select(Finding))).scalars().one()
    assert finding.raw_data["pid"] == 222, "analyst should see the most recent occurrence"

    # Enrichment is namespaced under its own key rather than merged into the
    # scanner's evidence. An analyst has to be able to tell what was observed
    # on the host from what was inferred from a feed, and flattening the two
    # together would make a stale indicator indistinguishable from a
    # measurement.
    scanner_evidence = {
        key: value
        for key, value in finding.raw_data.items()
        if key != "threat_intelligence"
    }
    assert scanner_evidence == {"pid": 222}


@pytest.mark.asyncio
async def test_resolved_finding_reopens_as_new(pipeline, db_session):
    """A condition that returns after being resolved is a new incident."""
    await pipeline.process([make_finding()], organization_id=ORG_ID)
    finding = (await db_session.execute(select(Finding))).scalars().one()
    finding.remediation_status = "resolved"
    await db_session.flush()

    result = await pipeline.process([make_finding()], organization_id=ORG_ID)
    assert result.findings_ingested == 1
    assert result.workflows_created == 1


# ----------------------------------------------------------------------
# Workflow progression
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_workflow_stops_at_user_approval(pipeline, db_session):
    """The pipeline must never advance itself into EXECUTE."""
    await pipeline.process([make_finding()], organization_id=ORG_ID)

    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    assert workflow.current_stage == WorkflowStage.USER_APPROVAL.value
    assert workflow.approved_at is None
    assert not workflow.is_terminal
    assert workflow.approval_expires_at is not None


@pytest.mark.asyncio
async def test_all_automated_stages_are_recorded(pipeline, db_session):
    await pipeline.process([make_finding()], organization_id=ORG_ID)

    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    # detect → classify → explain → recommend → risk → impact → rollback → approval
    assert workflow.transition_count == 7
    for stage in ("classify", "explain", "recommend", "risk_assessment",
                  "impact_analysis", "rollback_plan", "user_approval"):
        assert stage in workflow.stage_data, f"missing stage data for {stage}"


@pytest.mark.asyncio
async def test_explanation_and_recommendation_are_persisted(pipeline, db_session):
    await pipeline.process([make_finding()], organization_id=ORG_ID)

    explanation = (await db_session.execute(select(AIExplanation))).scalars().one()
    assert explanation.explanation
    assert explanation.model_used == DETERMINISTIC_MODEL
    assert explanation.attack_chain == "Persistence → T1547.001"

    recommendation = (await db_session.execute(select(Recommendation))).scalars().one()
    assert recommendation.steps
    assert recommendation.rollback_plan
    assert recommendation.requires_approval is True


@pytest.mark.asyncio
async def test_approval_request_carries_actionable_context(pipeline, db_session):
    await pipeline.process([make_finding(severity="critical")], organization_id=ORG_ID)

    approval = (await db_session.execute(select(ApprovalRequest))).scalars().one()
    assert approval.status == "pending"
    assert approval.title.startswith("[CRITICAL]")
    # An operator cannot approve responsibly without steps and a rollback plan.
    assert "1." in approval.action_summary
    assert "Rollback:" in approval.action_summary


@pytest.mark.asyncio
async def test_finding_status_moves_into_workflow(pipeline, db_session):
    await pipeline.process([make_finding()], organization_id=ORG_ID)
    finding = (await db_session.execute(select(Finding))).scalars().one()
    assert finding.remediation_status == "in_workflow"
    assert finding.risk_score > 0


# ----------------------------------------------------------------------
# Severity threshold
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_low_severity_is_recorded_without_an_approval(pipeline, db_session):
    """Routine hygiene must not bury real decisions in the approval queue."""
    result = await pipeline.process(
        [make_finding(severity="low", title="Firewall logging disabled")],
        organization_id=ORG_ID,
    )

    assert result.findings_ingested == 1
    assert result.workflows_created == 0
    assert result.approvals_created == 0

    finding = (await db_session.execute(select(Finding))).scalars().one()
    assert finding.remediation_status == "open"


@pytest.mark.asyncio
async def test_low_confidence_finding_is_kept_out_of_the_approval_queue(pipeline, db_session, monkeypatch):
    """
    A medium finding detected at 40% confidence scores as minimal risk. It is
    worth recording for correlation, but asking a human to decide on it is the
    queue noise that causes real alerts to be missed.
    """
    # Pin the risk floor to the in-code default so the developer's ambient .env
    # (which may set WORKFLOW_MIN_RISK_SCORE=0) cannot change the outcome.
    from app.services import finding_pipeline as _module

    monkeypatch.setattr(_module.settings, "workflow_min_risk_score", 15.0)
    result = await pipeline.process(
        [
            make_finding(
                severity="medium",
                title="Process 'python.exe' executing from user-writable directory",
                confidence_score=0.4,
                tags=["low_confidence"],
            )
        ],
        organization_id=ORG_ID,
    )

    assert result.findings_ingested == 1
    assert result.findings_below_risk_floor == 1
    assert result.approvals_created == 0

    finding = (await db_session.execute(select(Finding))).scalars().one()
    assert finding.risk_score < 15
    assert finding.remediation_status == "open"


@pytest.mark.asyncio
async def test_high_confidence_medium_finding_still_opens_an_approval(pipeline, db_session):
    """The risk floor must not swallow well-evidenced findings."""
    result = await pipeline.process(
        [make_finding(severity="medium", confidence_score=1.0)],
        organization_id=ORG_ID,
    )
    assert result.findings_below_risk_floor == 0
    assert result.approvals_created == 1


@pytest.mark.asyncio
async def test_threshold_is_configurable_per_scan(pipeline, db_session):
    result = await pipeline.process(
        [make_finding(severity="low", title="Firewall logging disabled")],
        organization_id=ORG_ID,
        min_workflow_severity="low",
    )
    assert result.workflows_created == 1


@pytest.mark.asyncio
async def test_mixed_severities_are_partitioned(pipeline, db_session):
    findings = [
        make_finding(severity="critical", title="Ransom note detected", asset_path="C:/a"),
        make_finding(severity="high", title="Encoded autostart", asset_path="C:/b"),
        make_finding(severity="low", title="Logging disabled", asset_path="C:/c"),
        make_finding(severity="informational", title="USB attached", asset_path="C:/d"),
    ]
    result = await pipeline.process(findings, organization_id=ORG_ID)

    assert result.findings_ingested == 4
    assert result.workflows_created == 2  # critical + high only
    assert result.approvals_created == 2


# ----------------------------------------------------------------------
# Resilience
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pipeline_completes_when_llm_is_unavailable(db_session):
    """An external API outage must not stall a security workflow."""

    class BrokenLLM:
        async def explain_finding(self, context):
            raise RuntimeError("groq: connection refused")

        async def generate_recommendation(self, context, explanation):
            raise RuntimeError("groq: connection refused")

    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=BrokenLLM()))
    result = await pipeline.process([make_finding()], organization_id=ORG_ID)

    assert result.workflows_created == 1
    assert result.approvals_created == 1
    assert result.llm_used is False
    assert any("LLM unavailable" in reason for reason in result.degraded_reasons)

    explanation = (await db_session.execute(select(AIExplanation))).scalars().one()
    assert explanation.model_used == DETERMINISTIC_MODEL
    assert explanation.explanation, "a usable explanation must still be produced"


@pytest.mark.asyncio
async def test_llm_structured_fields_render_as_prose(db_session):
    """
    Regression: the model returned {"steps": [...]} for rollback_plan, and
    str() put Python dict syntax in front of an operator deciding whether to
    approve a change to a production endpoint.
    """
    import json

    class StructuredLLM:
        async def explain_finding(self, context):
            class R:
                content = "An explanation."
                model = "test-model"
                prompt_tokens = completion_tokens = latency_ms = 1
            return R()

        async def generate_recommendation(self, context, explanation):
            class R:
                content = json.dumps(
                    {
                        "summary": "Rotate the key.",
                        # Each of these is a shape the model has actually returned.
                        "steps": {"steps": ["Generate a new key", "Distribute it"]},
                        "rollback_plan": {"steps": ["Restore the previous key", "Notify owners"]},
                        "impact_analysis": ["Brief SSH interruption", "No data loss"],
                        "effort_estimate": "hours",
                    }
                )
                model = "test-model"
                prompt_tokens = completion_tokens = latency_ms = 1
            return R()

    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=StructuredLLM()))
    await pipeline.process([make_finding(severity="high")], organization_id=ORG_ID)

    recommendation = (await db_session.execute(select(Recommendation))).scalars().one()

    for field in (recommendation.rollback_plan, recommendation.impact_analysis):
        assert field
        for token in ("{'", "['", "':", "\"steps\""):
            assert token not in field, f"raw structure leaked into operator-facing text: {field}"

    assert "Restore the previous key" in recommendation.rollback_plan
    assert recommendation.steps == ["Generate a new key", "Distribute it"]

    approval = (await db_session.execute(select(ApprovalRequest))).scalars().one()
    assert "{'" not in approval.action_summary


@pytest.mark.asyncio
async def test_overlong_llm_effort_estimate_does_not_fail_the_insert(db_session):
    """
    Regression: the model returned 110 characters of prose for effort_estimate,
    a String(50) column documented as an enum. The insert failed, which poisoned
    the session and took the whole scan down with it.
    """
    import json

    class VerboseLLM:
        async def explain_finding(self, context):
            class R:
                content = "An explanation."
                model = "x" * 400  # also overlong for its String(100) column
                prompt_tokens = completion_tokens = latency_ms = 1
            return R()

        async def generate_recommendation(self, context, explanation):
            class R:
                content = json.dumps(
                    {
                        "summary": "Investigate.",
                        "steps": ["Look at it"],
                        "effort_estimate": (
                            "Immediate to hours, depending on the complexity of the "
                            "investigation and the scope of the remediation required."
                        ),
                    }
                )
                model = "test-model"
                prompt_tokens = completion_tokens = latency_ms = 1
            return R()

    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=VerboseLLM()))
    result = await pipeline.process([make_finding(severity="high")], organization_id=ORG_ID)

    assert result.findings_failed == 0
    assert result.approvals_created == 1

    recommendation = (await db_session.execute(select(Recommendation))).scalars().one()
    assert recommendation.effort_estimate == "immediate", "spanning estimate takes the urgent bucket"
    assert len(recommendation.effort_estimate) <= 50

    explanation = (await db_session.execute(select(AIExplanation))).scalars().one()
    assert len(explanation.model_used) <= 100


@pytest.mark.parametrize(
    "given,expected",
    [
        ("Immediate to hours, depending on the complexity of the investigation.", "immediate"),
        ("within a few hours", "hours"),
        ("2-3 days of engineering effort", "days"),
        ("next quarter", "planned"),
        ("", "hours"),
        (None, "hours"),
        ({"steps": ["immediate action"]}, "immediate"),
    ],
)
def test_effort_estimates_are_normalized_to_buckets(given, expected):
    from app.services.analysis import normalize_effort

    assert normalize_effort(given) == expected


@pytest.mark.asyncio
async def test_one_bad_finding_does_not_abort_the_scan(db_session):
    """
    Regression: a failed flush left the session in PendingRollbackError, so
    every later finding failed on an unusable session and the closing audit
    write returned 500 for the entire scan. Each finding now runs in its own
    savepoint.
    """
    findings = [
        make_finding(severity="high", title="First", asset_path="C:/one"),
        make_finding(severity="high", title="Poison", asset_path="C:/two"),
        make_finding(severity="high", title="Third", asset_path="C:/three"),
    ]

    real_upsert = FindingPipeline._upsert_finding
    calls = {"n": 0}

    async def failing_upsert(self, agent_finding, scan, organization_id, device_id):
        finding, is_new = await real_upsert(self, agent_finding, scan, organization_id, device_id)
        calls["n"] += 1
        if agent_finding.title == "Poison":
            # A database-level failure mid-flush, the shape that poisoned the session.
            from sqlalchemy.exc import IntegrityError

            raise IntegrityError("simulated", None, Exception("value too long"))
        return finding, is_new

    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=None))
    pipeline._upsert_finding = failing_upsert.__get__(pipeline, FindingPipeline)

    result = await pipeline.process(findings, organization_id=ORG_ID)

    assert calls["n"] == 3, "every finding must be attempted"
    assert result.findings_failed == 1
    assert result.findings_ingested == 2, "the two healthy findings still landed"
    assert result.approvals_created == 2

    # The scan summary itself must still be written — that write is what
    # previously turned a single bad record into a 500.
    scan = (await db_session.execute(select(Scan))).scalars().one()
    assert scan.status == "completed"


@pytest.mark.asyncio
async def test_a_rolled_back_finding_is_not_counted_as_ingested(db_session):
    """Counters are applied after the savepoint commits, never before."""
    from sqlalchemy.exc import IntegrityError

    async def always_fails(self, agent_finding, scan, organization_id, device_id):
        raise IntegrityError("simulated", None, Exception("boom"))

    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=None))
    pipeline._upsert_finding = always_fails.__get__(pipeline, FindingPipeline)

    result = await pipeline.process(
        [make_finding(), make_finding(asset_path="C:/b")], organization_id=ORG_ID
    )

    assert result.findings_ingested == 0
    assert result.findings_failed == 2
    assert result.finding_ids == []


@pytest.mark.asyncio
async def test_pipeline_records_scan_summary(pipeline, db_session):
    findings = [
        make_finding(severity="critical", asset_path="C:/a"),
        make_finding(severity="high", asset_path="C:/b"),
        make_finding(severity="low", asset_path="C:/c"),
    ]
    await pipeline.process(findings, organization_id=ORG_ID, scan_type="full")

    scan = (await db_session.execute(select(Scan))).scalars().one()
    assert scan.status == "completed"
    assert scan.scan_type == "full"
    assert scan.findings_count == 3
    assert scan.critical_count == 1
    assert scan.high_count == 1
    assert scan.low_count == 1
    assert scan.completed_at is not None


@pytest.mark.asyncio
async def test_empty_finding_list_still_records_a_scan(pipeline, db_session):
    result = await pipeline.process([], organization_id=ORG_ID)
    assert result.findings_ingested == 0

    scan = (await db_session.execute(select(Scan))).scalars().one()
    assert scan.status == "completed"
    assert scan.findings_count == 0


# ----------------------------------------------------------------------
# Auto-remediation policy
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_auto_remediate_defaults_off(pipeline, db_session):
    await pipeline.process([make_finding()], organization_id=ORG_ID)
    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    assert workflow.auto_remediate is False


@pytest.mark.asyncio
async def test_org_policy_cannot_enable_auto_remediate_when_globally_disabled(
    pipeline, db_session
):
    """
    The global setting is a ceiling. An org policy must not be able to raise it,
    or a tenant could grant itself unattended remediation.
    """
    db_session.add(
        Policy(
            organization_id=ORG_ID,
            name="Auto remediate",
            policy_type="auto_remediate",
            is_enabled=True,
            rules={"enabled": True},
        )
    )
    await db_session.flush()

    await pipeline.process([make_finding()], organization_id=ORG_ID)
    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    assert workflow.auto_remediate is False


@pytest.mark.asyncio
async def test_org_policy_required_even_when_globally_enabled(pipeline, db_session, monkeypatch):
    """With the ceiling raised, an org that has not opted in still gets manual approval."""
    from app.services import finding_pipeline as module

    monkeypatch.setattr(module.settings, "workflow_auto_remediate", True)

    await pipeline.process([make_finding()], organization_id=ORG_ID)
    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    assert workflow.auto_remediate is False, "no org policy exists, so approval is still required"


@pytest.mark.asyncio
async def test_auto_remediate_requires_both_global_and_org_optin(
    pipeline, db_session, monkeypatch
):
    from app.services import finding_pipeline as module

    monkeypatch.setattr(module.settings, "workflow_auto_remediate", True)
    db_session.add(
        Policy(
            organization_id=ORG_ID,
            name="Auto remediate",
            policy_type="auto_remediate",
            is_enabled=True,
            rules={"enabled": True},
        )
    )
    await db_session.flush()

    await pipeline.process([make_finding()], organization_id=ORG_ID)
    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    assert workflow.auto_remediate is True


# ----------------------------------------------------------------------
# End-to-end: detection through to an executable authorization
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_full_chain_detection_to_authorized_execution(pipeline, db_session):
    from app.agents.security.remediation import RemediationExecutor, RemediationNotApprovedError

    await pipeline.process([make_finding(severity="critical")], organization_id=ORG_ID)

    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    approval = (await db_session.execute(select(ApprovalRequest))).scalars().one()
    engine = WorkflowEngine(db_session)

    # Before approval, remediation must be refused.
    with pytest.raises(RemediationNotApprovedError):
        RemediationExecutor.assert_approved(workflow)

    approver = uuid.uuid4()
    workflow = await engine.approve(workflow.id, approved_by=approver, notes="Confirmed malicious")
    approval.status = "approved"

    # Approval alone is not authorization — the workflow must also reach EXECUTE.
    with pytest.raises(RemediationNotApprovedError):
        RemediationExecutor.assert_approved(workflow)

    workflow = await engine.advance(
        workflow_id=workflow.id,
        to_stage=WorkflowStage.EXECUTE,
        triggered_by=f"user:{approver}",
    )

    RemediationExecutor.assert_approved(workflow)
    assert workflow.current_stage == WorkflowStage.EXECUTE.value


@pytest.mark.asyncio
async def test_rejection_returns_finding_to_the_queue(pipeline, db_session):
    await pipeline.process([make_finding()], organization_id=ORG_ID)

    workflow = (await db_session.execute(select(WorkflowState))).scalars().one()
    engine = WorkflowEngine(db_session)

    workflow = await engine.reject(
        workflow_id=workflow.id,
        rejected_by=uuid.uuid4(),
        reason="Known-good internal tooling",
    )

    assert workflow.current_stage == WorkflowStage.REJECTED.value
    assert workflow.is_terminal

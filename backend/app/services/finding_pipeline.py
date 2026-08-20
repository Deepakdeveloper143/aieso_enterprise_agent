from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.agents.threat_intel.service import (
    ThreatIntelligenceService,
    get_threat_intelligence,
)
from app.core.audit_engine import AuditEngine
from app.core.base_agent import AgentFinding
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.workflow_engine import WorkflowEngine, WorkflowStage
from app.exceptions import WorkflowError
from app.models.finding import AIExplanation, Finding, Recommendation
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, Policy, WorkflowState
from app.services.analysis import AnalysisService
from app.services.risk_scoring import RiskAssessment, score_finding

logger = logging.getLogger(__name__)
settings = get_settings()

_SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]

# A recurring finding in one of these states has already had its decision made,
# so it must not be raised again. 'in_workflow' is deliberately absent: it only
# means an approval was created, and that approval may since have lapsed —
# which is precisely the case that needs re-raising.
_IN_FLIGHT_REMEDIATION_STATUSES = frozenset({"approved", "suppressed"})

# Stages the pipeline drives automatically. It stops at USER_APPROVAL by design:
# everything past that point modifies the endpoint and requires a human.
_AUTOMATED_STAGES: tuple[WorkflowStage, ...] = (
    WorkflowStage.CLASSIFY,
    WorkflowStage.EXPLAIN,
    WorkflowStage.RECOMMEND,
    WorkflowStage.RISK_ASSESSMENT,
    WorkflowStage.IMPACT_ANALYSIS,
    WorkflowStage.ROLLBACK_PLAN,
    WorkflowStage.USER_APPROVAL,
)


@dataclass
class FindingOutcome:
    """
    What happened to one finding, applied only once its savepoint commits.

    Counters are collected here rather than incremented in place so a rolled
    back finding cannot leave the summary claiming work that was undone.
    """

    finding_id: uuid.UUID
    ingested: bool = False
    deduplicated: bool = False
    below_risk_floor: bool = False
    workflow_created: bool = False


@dataclass
class PipelineResult:
    scan_id: uuid.UUID
    findings_ingested: int = 0
    findings_failed: int = 0
    findings_deduplicated: int = 0
    findings_below_risk_floor: int = 0
    workflows_created: int = 0
    approvals_created: int = 0
    workflows_failed: int = 0
    llm_used: bool = False
    degraded_reasons: list[str] = field(default_factory=list)
    finding_ids: list[uuid.UUID] = field(default_factory=list)

    def apply(self, outcome: FindingOutcome) -> None:
        self.finding_ids.append(outcome.finding_id)
        if outcome.ingested:
            self.findings_ingested += 1
        if outcome.deduplicated:
            self.findings_deduplicated += 1
        if outcome.below_risk_floor:
            self.findings_below_risk_floor += 1
        if outcome.workflow_created:
            self.workflows_created += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": str(self.scan_id),
            "findings_ingested": self.findings_ingested,
            "findings_failed": self.findings_failed,
            "findings_deduplicated": self.findings_deduplicated,
            "findings_below_risk_floor": self.findings_below_risk_floor,
            "workflows_created": self.workflows_created,
            "approvals_created": self.approvals_created,
            "workflows_failed": self.workflows_failed,
            "llm_used": self.llm_used,
            "degraded_reasons": sorted(set(self.degraded_reasons)),
            "finding_ids": [str(f) for f in self.finding_ids],
        }


def compute_fingerprint(finding: AgentFinding) -> str:
    """
    Stable identity for the underlying condition.

    Deliberately excludes volatile details such as PIDs and timestamps, so the
    same malicious autostart entry seen on ten consecutive scans resolves to one
    record rather than ten approval requests.
    """
    parts = [
        finding.finding_type.lower().strip(),
        (finding.asset_path or "").lower().strip(),
        finding.mitre_technique or "",
        finding.title.lower().strip(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


class FindingPipeline:
    """
    Turns raw agent findings into governed, auditable workflows.

    For each finding it persists the record, deduplicates against prior scans,
    then advances a workflow through classify → explain → recommend → risk →
    impact → rollback → user_approval, writing an ApprovalRequest at the end.

    It never advances past USER_APPROVAL. Execution is gated on a human
    decision recorded through the approvals API.
    """

    def __init__(
        self,
        db: AsyncSession,
        analysis: AnalysisService,
        audit: Optional[AuditEngine] = None,
        event_bus: Optional[EventBus] = None,
        threat_intel: Optional[ThreatIntelligenceService] = None,
    ) -> None:
        self._db = db
        self._analysis = analysis
        self._audit = audit or AuditEngine(db)
        self._events = event_bus or get_event_bus()
        self._workflows = WorkflowEngine(db)
        self._threat_intel = threat_intel or get_threat_intelligence()

    # ------------------------------------------------------------------

    async def process(
        self,
        findings: list[AgentFinding],
        organization_id: uuid.UUID,
        agent_type: str = "security",
        scan_type: str = "quick",
        device_id: Optional[uuid.UUID] = None,
        initiated_by: Optional[uuid.UUID] = None,
        min_workflow_severity: Optional[str] = None,
    ) -> PipelineResult:
        scan = await self._create_scan(
            organization_id, agent_type, scan_type, device_id, initiated_by
        )
        # Committed before any finding is processed. Every finding below rolls
        # back its own transaction on failure, and the scan row would otherwise
        # be caught in the first such rollback — leaving the remaining findings
        # pointing at a scan that no longer exists.
        await self._db.commit()
        result = PipelineResult(scan_id=scan.id)

        threshold = min_workflow_severity or self._min_workflow_severity()
        auto_remediate = await self._auto_remediate_policy(organization_id)

        # Enriched before the threshold is evaluated, not after. An IOC match or
        # a known-exploited CVE has to be able to lift a finding into the
        # approval queue; enriching downstream would mean that decision was
        # already made without the context that should have changed it.
        #
        # Enrichment only ever raises severity. The scanner inspected the actual
        # host and saw the actual condition — a feed did not, and letting one
        # downgrade a local observation would quietly drop real issues.
        findings = self._threat_intel.enrich_all(findings)

        for agent_finding in findings:
            # Each finding is processed inside a SAVEPOINT. Without one, a
            # single failed flush leaves the session in PendingRollbackError:
            # every subsequent finding then fails on an unusable session, and
            # the closing audit write fails too, turning one bad record into a
            # 500 for the whole scan. A savepoint confines the damage to the
            # finding that caused it.
            try:
                async with self._db.begin_nested():
                    outcome = await self._process_one(
                        agent_finding, scan, organization_id, device_id,
                        threshold, auto_remediate, result,
                    )
                # Commit per finding rather than once at the end of the scan.
                # Processing a finding waits on the LLM, and a scan covering
                # many findings can run for minutes; holding one transaction
                # across all of it pins a pooled connection that is idle almost
                # the whole time, and the connection pooler eventually drops it
                # — losing the entire scan. Committing here releases the
                # connection between findings and makes each one durable as it
                # completes.
                await self._db.commit()
            except Exception as exc:
                logger.error(
                    "Failed to process finding '%s': %s",
                    agent_finding.title[:120],
                    exc,
                    exc_info=True,
                )
                # No outer rollback here: exiting the savepoint already undid
                # this finding's writes and left the transaction usable. Rolling
                # back the whole transaction as well would expire `scan`, and
                # finalizing it afterwards then fails on a detached instance.
                result.findings_failed += 1
                continue

            # Counters are applied only after the commit succeeds, so a
            # rolled-back finding is never reported as ingested.
            result.apply(outcome)

        await self._finalize_scan(scan, result, findings)
        await self._db.flush()

        await self._audit.log(
            action="pipeline.scan.processed",
            description=(
                f"Processed {len(findings)} finding(s) from a {scan_type} {agent_type} scan: "
                f"{result.findings_ingested} new, {result.findings_deduplicated} recurring, "
                f"{result.workflows_created} workflow(s), {result.approvals_created} approval(s)"
            ),
            actor_type="system",
            actor_id="finding_pipeline",
            organization_id=organization_id,
            resource_type="scan",
            resource_id=str(scan.id),
            metadata=result.to_dict(),
        )

        return result

    async def _process_one(
        self,
        agent_finding: AgentFinding,
        scan: Scan,
        organization_id: uuid.UUID,
        device_id: Optional[uuid.UUID],
        threshold: str,
        auto_remediate: bool,
        result: PipelineResult,
    ) -> "FindingOutcome":
        """
        Persist one finding and, if it qualifies, run its workflow.

        Returns the counters to apply. They are returned rather than mutated so
        that a savepoint rollback cannot leave the result claiming work that was
        undone.
        """
        finding, is_new = await self._upsert_finding(
            agent_finding, scan, organization_id, device_id
        )
        outcome = FindingOutcome(finding_id=finding.id)

        if not is_new:
            outcome.deduplicated = True
            # Deduplication assumes a workflow is already in flight for this
            # issue, and creating a second one would put duplicate approvals in
            # the queue. That assumption fails once the earlier approval lapses:
            # nothing is in flight any more, the finding is still present on the
            # host — it just recurred — and suppressing it forever means an
            # unreviewed risk silently leaves the queue for good. So a recurring
            # finding with no live decision is raised again.
            if not await self._has_open_decision(finding):
                logger.info(
                    "Finding %s recurred with no open approval; raising a new one",
                    finding.id,
                )
                if self._qualifies_for_workflow(finding, threshold, outcome):
                    if await self._run_workflow(
                        finding, organization_id, auto_remediate, result
                    ):
                        outcome.workflow_created = True
            return outcome

        outcome.ingested = True

        if not self._qualifies_for_workflow(finding, threshold, outcome):
            return outcome

        if await self._run_workflow(finding, organization_id, auto_remediate, result):
            outcome.workflow_created = True
        return outcome

    def _qualifies_for_workflow(
        self, finding: Finding, threshold: str, outcome: "FindingOutcome"
    ) -> bool:
        """
        Whether this finding is worth a human decision.

        Shared by the new and recurring paths so a re-raised finding faces
        exactly the same bar as a first sighting — a lower one would let expiry
        become a way to smuggle noise into the queue.
        """
        if not self._meets_threshold(finding.severity, threshold):
            logger.debug(
                "Finding %s (%s) below workflow threshold '%s'; recorded only",
                finding.id,
                finding.severity,
                threshold,
            )
            return False

        # Severity alone over-admits: a medium finding detected at 40%
        # confidence scores as minimal risk, and asking a human to decide on
        # it is exactly the queue noise that causes real alerts to be missed.
        # Risk score already folds in confidence, so it gets the final say.
        if finding.risk_score < settings.workflow_min_risk_score:
            logger.debug(
                "Finding %s scored %.1f, below the risk floor of %.1f; recorded only",
                finding.id,
                finding.risk_score,
                settings.workflow_min_risk_score,
            )
            outcome.below_risk_floor = True
            return False

        return True

    async def _upsert_analysis(self, model, finding_id: uuid.UUID, **values: Any) -> None:
        """
        Write the one-to-one analysis row for a finding, replacing any existing one.

        AIExplanation and Recommendation are unique per finding. A re-raised
        finding runs the workflow a second time, and inserting blindly failed on
        that constraint — which aborted the savepoint and took the whole
        re-raise down with it. Refreshing is also the behavior you want: the
        newer analysis reflects the current state of the host.
        """
        existing = await self._db.scalar(
            select(model).where(model.finding_id == finding_id)
        )
        if existing is None:
            self._db.add(model(finding_id=finding_id, **values))
        else:
            for column, value in values.items():
                setattr(existing, column, value)
        await self._db.flush()

    async def _has_open_decision(self, finding: Finding) -> bool:
        """
        True while some approval for this finding can still be acted on.

        'pending' alone is not enough — a lapsed request is still stored as
        pending until someone tries to decide it, and treating that as open is
        what kept recurring findings suppressed behind a dead approval.
        """
        now = datetime.now(timezone.utc)
        open_request = await self._db.execute(
            select(ApprovalRequest.id)
            .where(
                ApprovalRequest.finding_id == finding.id,
                ApprovalRequest.status == "pending",
                or_(
                    ApprovalRequest.expires_at.is_(None),
                    ApprovalRequest.expires_at > now,
                ),
            )
            .limit(1)
        )
        if open_request.scalar_one_or_none() is not None:
            return True

        # Already decided and moving through remediation — not a lapsed one.
        return finding.remediation_status in _IN_FLIGHT_REMEDIATION_STATUSES

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    async def _create_scan(
        self,
        organization_id: uuid.UUID,
        agent_type: str,
        scan_type: str,
        device_id: Optional[uuid.UUID],
        initiated_by: Optional[uuid.UUID],
    ) -> Scan:
        scan = Scan(
            organization_id=organization_id,
            device_id=device_id,
            agent_type=agent_type,
            scan_type=scan_type,
            status="running",
            started_at=datetime.now(timezone.utc),
            initiated_by=initiated_by,
        )
        self._db.add(scan)
        await self._db.flush()
        return scan

    async def _finalize_scan(
        self, scan: Scan, result: PipelineResult, findings: list[AgentFinding]
    ) -> None:
        completed = datetime.now(timezone.utc)
        scan.status = "completed"
        scan.completed_at = completed
        if scan.started_at:
            scan.duration_seconds = max(0, int((completed - scan.started_at).total_seconds()))
        scan.findings_count = len(findings)
        scan.critical_count = sum(1 for f in findings if f.severity == "critical")
        scan.high_count = sum(1 for f in findings if f.severity == "high")
        scan.medium_count = sum(1 for f in findings if f.severity == "medium")
        scan.low_count = sum(1 for f in findings if f.severity == "low")

    async def _upsert_finding(
        self,
        agent_finding: AgentFinding,
        scan: Scan,
        organization_id: uuid.UUID,
        device_id: Optional[uuid.UUID],
    ) -> tuple[Finding, bool]:
        fingerprint = compute_fingerprint(agent_finding)
        now = datetime.now(timezone.utc)

        existing = await self._db.execute(
            select(Finding).where(
                Finding.organization_id == organization_id,
                Finding.fingerprint == fingerprint,
                Finding.remediation_status.notin_(["resolved", "false_positive"]),
            )
        )
        record = existing.scalars().first()

        if record is not None:
            record.occurrence_count += 1
            record.last_seen_at = now
            # Refresh volatile evidence (PIDs, command lines) so the analyst sees
            # the most recent occurrence rather than the first.
            record.raw_data = agent_finding.raw_data
            await self._db.flush()
            return record, False

        assessment = score_finding(
            severity=agent_finding.severity,
            confidence_score=agent_finding.confidence_score,
            tags=agent_finding.tags,
            mitre_technique=agent_finding.mitre_technique,
            cvss_score=agent_finding.cvss_score,
        )

        record = Finding(
            scan_id=scan.id,
            organization_id=organization_id,
            device_id=device_id,
            finding_type=agent_finding.finding_type,
            severity=agent_finding.severity,
            title=agent_finding.title[:512],
            description=agent_finding.description,
            raw_data=agent_finding.raw_data,
            mitre_tactic=agent_finding.mitre_tactic,
            mitre_technique=agent_finding.mitre_technique,
            cve_id=agent_finding.cve_id,
            cvss_score=agent_finding.cvss_score,
            asset_path=(agent_finding.asset_path or None),
            confidence_score=agent_finding.confidence_score,
            tags=agent_finding.tags,
            fingerprint=fingerprint,
            occurrence_count=1,
            first_seen_at=now,
            last_seen_at=now,
            risk_score=assessment.score,
            remediation_status="open",
        )
        self._db.add(record)
        await self._db.flush()
        return record, True

    # ------------------------------------------------------------------
    # Workflow orchestration
    # ------------------------------------------------------------------

    async def _run_workflow(
        self,
        finding: Finding,
        organization_id: uuid.UUID,
        auto_remediate: bool,
        result: PipelineResult,
    ) -> bool:
        workflow = await self._workflows.create_workflow(
            finding_id=finding.id,
            organization_id=organization_id,
            auto_remediate=auto_remediate,
        )
        finding.remediation_status = "in_workflow"

        explanation_text = ""
        recommendation = None
        assessment: Optional[RiskAssessment] = None

        for stage in _AUTOMATED_STAGES:
            try:
                stage_data = await self._build_stage_data(
                    stage, finding, explanation_text, recommendation, assessment
                )
            except Exception as exc:
                logger.error(
                    "Stage %s failed for finding %s: %s", stage.value, finding.id, exc, exc_info=True
                )
                await self._workflows.fail(workflow.id, str(exc), "finding_pipeline")
                finding.remediation_status = "open"
                result.workflows_failed += 1
                return False

            # Carry results forward — later stages build on earlier output.
            if stage is WorkflowStage.EXPLAIN:
                explanation_text = stage_data.get("explanation", "")
                if stage_data.get("llm_used"):
                    result.llm_used = True
                if stage_data.get("degraded_reason"):
                    result.degraded_reasons.append(stage_data["degraded_reason"])
            elif stage is WorkflowStage.RECOMMEND:
                recommendation = stage_data.get("_recommendation")
                stage_data = {k: v for k, v in stage_data.items() if not k.startswith("_")}
            elif stage is WorkflowStage.RISK_ASSESSMENT:
                assessment = stage_data.get("_assessment")
                stage_data = {k: v for k, v in stage_data.items() if not k.startswith("_")}

            try:
                workflow = await self._workflows.advance(
                    workflow_id=workflow.id,
                    to_stage=stage,
                    triggered_by="finding_pipeline",
                    stage_data=stage_data,
                )
            except WorkflowError as exc:
                logger.error("Transition to %s rejected: %s", stage.value, exc)
                result.workflows_failed += 1
                return False

            await self._audit.log_workflow_transition(
                workflow_id=workflow.id,
                finding_id=finding.id,
                from_stage=workflow.previous_stage or "",
                to_stage=stage.value,
                triggered_by="finding_pipeline",
                organization_id=organization_id,
            )

        await self._create_approval(finding, workflow, recommendation, assessment, result)

        await self._events.publish(
            Event(
                topic="workflow.approval.pending",
                payload={
                    "workflow_id": str(workflow.id),
                    "finding_id": str(finding.id),
                    "severity": finding.severity,
                    "risk_score": finding.risk_score,
                    "title": finding.title,
                },
                source="finding_pipeline",
                priority=(
                    EventPriority.CRITICAL
                    if finding.severity == "critical"
                    else EventPriority.HIGH
                ),
            )
        )
        return True

    async def _build_stage_data(
        self,
        stage: WorkflowStage,
        finding: Finding,
        explanation_text: str,
        recommendation: Any,
        assessment: Optional[RiskAssessment],
    ) -> dict[str, Any]:
        if stage is WorkflowStage.CLASSIFY:
            return {
                "finding_type": finding.finding_type,
                "severity": finding.severity,
                "mitre_tactic": finding.mitre_tactic,
                "mitre_technique": finding.mitre_technique,
                "confidence_score": finding.confidence_score,
                "fingerprint": finding.fingerprint,
            }

        if stage is WorkflowStage.EXPLAIN:
            analysis = await self._analysis.explain(finding)
            await self._upsert_analysis(
                AIExplanation,
                finding.id,
                explanation=analysis.explanation,
                root_cause=analysis.root_cause,
                attack_chain=analysis.attack_chain,
                business_impact=analysis.business_impact,
                # Bounded column fed by an external model; truncated rather
                # than trusted, since an overlong value fails the insert.
                model_used=(analysis.model_used or "unknown")[:100],
                prompt_tokens=analysis.prompt_tokens,
                completion_tokens=analysis.completion_tokens,
                latency_ms=analysis.latency_ms,
            )
            return {
                "explanation": analysis.explanation,
                "model_used": analysis.model_used,
                "llm_used": analysis.llm_used,
                "degraded_reason": analysis.degraded_reason,
            }

        if stage is WorkflowStage.RECOMMEND:
            rec = await self._analysis.recommend(finding, explanation_text)
            await self._upsert_analysis(
                Recommendation,
                finding.id,
                summary=rec.summary,
                steps=rec.steps,
                risk_assessment=rec.risk_assessment,
                impact_analysis=rec.impact_analysis,
                rollback_plan=rec.rollback_plan,
                effort_estimate=(rec.effort_estimate or "")[:50] or None,
                requires_approval=True,
            )
            return {
                "summary": rec.summary,
                "steps": rec.steps,
                "effort_estimate": rec.effort_estimate,
                "llm_used": rec.llm_used,
                "_recommendation": rec,
            }

        if stage is WorkflowStage.RISK_ASSESSMENT:
            computed = score_finding(
                severity=finding.severity,
                confidence_score=finding.confidence_score,
                false_positive_score=finding.false_positive_score,
                tags=finding.tags,
                mitre_technique=finding.mitre_technique,
                cvss_score=finding.cvss_score,
                occurrence_count=finding.occurrence_count,
            )
            finding.risk_score = computed.score
            return {**computed.to_dict(), "_assessment": computed}

        if stage is WorkflowStage.IMPACT_ANALYSIS:
            return {
                "impact_analysis": (
                    recommendation.impact_analysis if recommendation else "Not assessed."
                ),
                "affected_asset": finding.asset_path,
                "device_id": str(finding.device_id) if finding.device_id else None,
            }

        if stage is WorkflowStage.ROLLBACK_PLAN:
            return {
                "rollback_plan": (
                    recommendation.rollback_plan if recommendation else "No rollback plan available."
                ),
                "is_reversible": bool(recommendation and recommendation.rollback_plan),
            }

        if stage is WorkflowStage.USER_APPROVAL:
            return {
                "awaiting_human_decision": True,
                "risk_band": assessment.band if assessment else "unknown",
                "risk_score": assessment.score if assessment else finding.risk_score,
            }

        return {}

    async def _create_approval(
        self,
        finding: Finding,
        workflow: WorkflowState,
        recommendation: Any,
        assessment: Optional[RiskAssessment],
        result: PipelineResult,
    ) -> None:
        steps = recommendation.steps if recommendation else []
        action_summary = recommendation.summary if recommendation else "Review and remediate."
        if steps:
            action_summary += "\n\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1))
        if recommendation and recommendation.rollback_plan:
            action_summary += f"\n\nRollback: {recommendation.rollback_plan}"

        request = await self._workflows.create_approval_request(
            workflow_id=workflow.id,
            finding_id=finding.id,
            organization_id=finding.organization_id,
            title=f"[{finding.severity.upper()}] {finding.title}"[:512],
            description=finding.description,
            action_summary=action_summary,
            risk_level=assessment.band if assessment else finding.severity,
        )
        result.approvals_created += 1

        await self._audit.log(
            action="approval.request.created",
            description=f"Approval requested for finding: {finding.title}",
            actor_type="system",
            actor_id="finding_pipeline",
            organization_id=finding.organization_id,
            resource_type="approval_request",
            resource_id=str(request.id),
            severity="warning" if finding.severity in ("critical", "high") else "info",
            metadata={
                "finding_id": str(finding.id),
                "workflow_id": str(workflow.id),
                "risk_score": assessment.score if assessment else finding.risk_score,
            },
        )

    # ------------------------------------------------------------------
    # Policy
    # ------------------------------------------------------------------

    @staticmethod
    def _min_workflow_severity() -> str:
        configured = getattr(settings, "workflow_min_severity", "medium")
        return configured if configured in _SEVERITY_ORDER else "medium"

    @staticmethod
    def _meets_threshold(severity: str, threshold: str) -> bool:
        try:
            return _SEVERITY_ORDER.index(severity) >= _SEVERITY_ORDER.index(threshold)
        except ValueError:
            return False

    async def _auto_remediate_policy(self, organization_id: uuid.UUID) -> bool:
        """
        Auto-remediation is off unless an enabled organization policy turns it on.

        The global setting can only ever be a ceiling, never an override: an org
        that has not opted in must not inherit auto-remediation from config.
        """
        if not settings.workflow_auto_remediate:
            return False

        rows = await self._db.execute(
            select(Policy).where(
                Policy.organization_id == organization_id,
                Policy.policy_type == "auto_remediate",
                Policy.is_enabled.is_(True),
            )
        )
        policy = rows.scalars().first()
        if policy is None:
            return False
        return bool((policy.rules or {}).get("enabled", False))

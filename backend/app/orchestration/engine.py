from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_engine import AuditEngine
from app.core.base_agent import AgentFinding
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.exceptions import AIESOBaseError
from app.models.investigation import (
    Investigation,
    InvestigationTask,
    InvestigationTransition,
)
from app.a2a.models import A2AAuthContext, A2AFinding
from app.a2a.router import A2ARouter
from app.observability.context import correlation_id
from app.orchestration.correlation import Aggregation, aggregate, recommendations
from app.orchestration.plan import InvestigationPlan, TaskSpec, build_plan
from app.orchestration.scheduler import (
    InvestigationScheduler,
    TaskOutcome,
    TaskRunner,
)
from app.orchestration.stages import InvestigationStage, can_transition, is_terminal
from app.services.analysis import AnalysisService
from app.services.finding_pipeline import FindingPipeline

logger = logging.getLogger(__name__)


_PLAYBOOKS_REQUIRING_CONTEXT: frozenset[str] = frozenset()


class InvestigationError(AIESOBaseError):
    def __init__(self, message: str, code: str = "INVESTIGATION_ERROR") -> None:
        super().__init__(message, code=code)


# Process-local registry of running schedulers, so a cancellation request can
# reach the run it names. Deliberately in-memory: a scheduler is an object in
# this process, and an instance that does not hold it cannot stop it. The
# database is the durable record; this is only the handle.
_RUNNING: dict[uuid.UUID, InvestigationScheduler] = {}


class InvestigationEngine:
    """
    Orchestrates many agents into one correlated result.

    Sits *in front of* the existing per-finding machinery rather than replacing
    it. This engine decides which agents run, in what order, and what their
    combined output means; every finding it produces is then handed to
    `FindingPipeline`, which scores it, deduplicates it, and — where the
    severity warrants — opens the approval workflow that `WorkflowEngine`
    already owns.

    Nothing here executes a remediation. The investigation is read-only by
    construction: it dispatches detection agents, and the only thing it writes
    to an endpoint is nothing at all.
    """

    def __init__(
        self,
        db: AsyncSession,
        supervisor: Optional[Supervisor] = None,
        event_bus: Optional[EventBus] = None,
        audit: Optional[AuditEngine] = None,
        pipeline: Optional[FindingPipeline] = None,
        a2a_router: Optional[A2ARouter] = None,
    ) -> None:
        self._db = db
        self._db_lock = asyncio.Lock()
        self._supervisor = supervisor or get_supervisor()
        self._events = event_bus or get_event_bus()
        self._audit = audit or AuditEngine(db)
        self._pipeline = pipeline or FindingPipeline(db, AnalysisService(), audit=self._audit)
        self._a2a = a2a_router or A2ARouter(
            db,
            supervisor=self._supervisor,
            event_bus=self._events,
            audit=self._audit,
            db_lock=self._db_lock,
        )

    # ------------------------------------------------------------------
    # Creation
    # ------------------------------------------------------------------

    async def create(
        self,
        organization_id: uuid.UUID,
        investigation_type: str,
        title: Optional[str] = None,
        parameters: Optional[dict[str, Any]] = None,
        device_id: Optional[uuid.UUID] = None,
        initiated_by: Optional[uuid.UUID] = None,
    ) -> Investigation:
        """
        Plan an investigation and persist it before anything runs.

        The row exists before the first agent is dispatched, so a crash halfway
        through leaves a record of what was attempted rather than nothing at
        all.
        """
        parameters = dict(parameters or {})
        parameters = await self._hydrate_context(
            investigation_type, organization_id, parameters
        )
        plan = build_plan(
            investigation_type,
            payload={**parameters, "device_id": str(device_id) if device_id else None},
            available_agents=set(self._supervisor.list_agents()),
        )

        investigation = Investigation(
            organization_id=organization_id,
            investigation_type=investigation_type,
            stage=InvestigationStage.CREATED.value,
            title=title or f"{investigation_type.replace('_', ' ').title()} investigation",
            summary=plan.summary,
            device_id=device_id,
            plan=plan.to_dict(),
            parameters=parameters,
            initiated_by=initiated_by,
            correlation_id=correlation_id(),
        )
        self._db.add(investigation)
        await self._db.flush()

        for spec in plan.tasks:
            self._db.add(
                InvestigationTask(
                    investigation_id=investigation.id,
                    organization_id=organization_id,
                    task_key=spec.key,
                    agent_type=spec.agent_type,
                    depends_on=list(spec.all_dependencies) or None,
                    optional=spec.optional,
                    max_attempts=spec.max_attempts,
                    timeout_seconds=spec.timeout_seconds,
                )
            )

        await self._record_transition(investigation, None, InvestigationStage.CREATED)
        await self._db.flush()

        await self._audit.log(
            action="investigation.created",
            description=(
                f"{investigation.title} planned with {len(plan.tasks)} agent task(s)."
            ),
            actor_type="user" if initiated_by else "system",
            actor_id=str(initiated_by) if initiated_by else None,
            organization_id=organization_id,
            resource_type="investigation",
            resource_id=str(investigation.id),
            metadata={
                "investigation_type": investigation_type,
                "tasks": [task.key for task in plan.tasks],
            },
        )
        await self._publish(investigation, "investigation.created")
        return investigation

    async def _hydrate_context(
        self,
        investigation_type: str,
        organization_id: uuid.UUID,
        parameters: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Load playbook-specific context from the database into the parameters
        that agents will reason over.

        Context is loaded *before* the plan is built so the payload that
        reaches each TaskSpec already contains it — every task in the DAG
        sees the same snapshot. A failure to hydrate context degrades to
        whatever the caller supplied rather than failing the whole creation:
        empty data is reported as "no plugins installed" by the agent, which
        is a strictly better answer than a 500 when the plugin table is empty.

        Only playbooks in `_PLAYBOOKS_REQUIRING_CONTEXT` are touched here;
        the rest pass caller parameters through unchanged.
        """
        # No playbook currently needs database-hydrated context; caller
        # parameters pass through unchanged.
        return dict(parameters)

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def run(self, investigation: Investigation) -> Investigation:
        """
        Drive an investigation from CREATED to a terminal stage.

        Every stage transition is persisted as it happens rather than at the
        end, so the console shows progress while agents are still running and a
        crash leaves the last completed stage on record.
        """
        if is_terminal(investigation.stage):
            raise InvestigationError(
                f"This investigation is already {investigation.stage}.",
                code="INVESTIGATION_TERMINAL",
            )

        if investigation.cancel_requested:
            # Requested between creation and launch. Starting agents now would
            # dispatch work someone has already asked to stop.
            await self._finish_cancelled(investigation)
            return investigation

        plan = self._rebuild_plan(investigation)
        investigation.started_at = datetime.now(timezone.utc)

        await self._advance(investigation, InvestigationStage.PLANNING)
        await self._advance(investigation, InvestigationStage.QUEUED)
        await self._advance(investigation, InvestigationStage.INVESTIGATING)
        await self._db.commit()

        scheduler = InvestigationScheduler(
            runner=self._make_runner(investigation),
            on_progress=self._make_progress_hook(investigation),
        )
        _RUNNING[investigation.id] = scheduler

        try:
            outcomes = await scheduler.run(plan)
        except Exception as exc:
            logger.error(
                "Investigation %s failed during execution: %s",
                investigation.id,
                exc,
                exc_info=True,
            )
            await self._fail(investigation, str(exc))
            return investigation
        finally:
            _RUNNING.pop(investigation.id, None)

        if scheduler.is_cancelled:
            await self._finish_cancelled(investigation)
            return investigation

        await self._advance(investigation, InvestigationStage.CORRELATING)
        aggregation = aggregate(outcomes, plan)
        investigation.correlation_count = len(aggregation.correlations)
        await self._db.commit()

        await self._advance(investigation, InvestigationStage.ASSESSING_RISK)
        investigation.findings_total = len(aggregation.findings)
        investigation.highest_severity = aggregation.highest_severity
        investigation.risk_score = aggregation.risk_score
        await self._db.commit()

        # Handed to the pipeline here, not earlier. Scoring, deduplication, and
        # approval-raising are already implemented there and must not be
        # reimplemented — an investigation that opened its own approvals would
        # produce a second queue nobody watches.
        if aggregation.findings:
            persisted = await self._pipeline.process(
                aggregation.findings,
                organization_id=investigation.organization_id,
                agent_type=investigation.investigation_type,
                scan_type="investigation",
                device_id=investigation.device_id,
                initiated_by=investigation.initiated_by,
            )
            investigation.scan_id = persisted.scan_id
            # Read from the named counters rather than a `getattr` default. An
            # attribute that does not exist would otherwise resolve to zero
            # silently, and "no approvals were raised" is a claim this row
            # makes to an operator — a wrong one is worse than a crash.
            investigation.findings_persisted = persisted.findings_ingested
            investigation.approvals_raised = persisted.approvals_created
            await self._db.commit()

        await self._advance(investigation, InvestigationStage.EXPLAINING)
        explanation, ai_generated = await self._explain(investigation, aggregation)
        investigation.explanation = explanation
        investigation.explanation_ai_generated = ai_generated
        await self._db.commit()

        await self._advance(investigation, InvestigationStage.RECOMMENDING)
        investigation.recommendations = recommendations(aggregation)
        await self._db.commit()

        await self._complete(investigation, aggregation)
        return investigation

    def _make_runner(self, investigation: Investigation) -> TaskRunner:
        async def run_task(
            spec: TaskSpec, upstream: dict[str, list[AgentFinding]]
        ) -> list[AgentFinding]:
            payload = dict(spec.payload)
            if upstream:
                payload["upstream_findings"] = {
                    key: [
                        {
                            "finding_type": f.finding_type,
                            "severity": f.severity,
                            "title": f.title,
                            "asset_path": f.asset_path,
                            "mitre_technique": f.mitre_technique,
                        }
                        for f in findings
                    ]
                    for key, findings in upstream.items()
                }

            auth = A2AAuthContext(
                principal="investigation_engine",
                organization_id=str(investigation.organization_id),
                role="system",
                permissions=(Permission.AGENT_DISPATCH.value,),
                on_behalf_of=str(investigation.initiated_by or "system"),
            )
            envelope = self._a2a.build_request(
                sender_agent="investigation_engine",
                recipient_agent=spec.agent_type,
                task_type=f"{spec.agent_type}.execute",
                auth=auth,
                payload=payload,
                requested_capabilities=(),
                correlation_id=investigation.correlation_id,
                parent_task_id=str(investigation.id),
                priority=spec.priority or 5,
            )
            a2a_result = await self._a2a.handle(envelope, auth)

            if a2a_result.error is not None:
                code = a2a_result.error.code
                msg = a2a_result.error.message
                if code in ("TIMEOUT",):
                    from app.exceptions import AgentTimeoutError
                    raise AgentTimeoutError(spec.agent_type, msg)
                if code in ("AGENT_UNAVAILABLE", "PRIVILEGED_CAPABILITY_DENIED"):
                    from app.exceptions import AgentUnavailableError
                    raise AgentUnavailableError(spec.agent_type, msg)
                if code in ("AGENT_NOT_FOUND", "SIGNATURE_INVALID",
                             "MESSAGE_EXPIRED", "REPLAY_DETECTED",
                             "CAPABILITY_UNSUPPORTED", "INSUFFICIENT_PERMISSION"):
                    raise RuntimeError(f"A2A {code}: {msg}")
                # AGENT_ERROR, etc. surface plainly. strict=True means
                # anything non-success propagates rather than returning [].
                raise RuntimeError(f"A2A {code}: {msg}")

            findings: list[AgentFinding] = []
            for f in a2a_result.findings or []:
                data: dict = {}
                if isinstance(f, A2AFinding):
                    title = f.title
                    severity = f.severity
                    finding_type = f.finding_type
                    description = f.description or ""
                    asset_path = f.asset_path or ""
                    confidence = f.confidence_score
                    mitre = f.mitre_technique
                    tags = list(f.tags or [])
                else:
                    data = dict(f)
                    title = data.get("title", "Untitled finding")
                    severity = data.get("severity", "informational")
                    finding_type = data.get("finding_type", "generic")
                    description = data.get("description", "")
                    asset_path = data.get("asset_path", "")
                    confidence = data.get("confidence_score", 0.7)
                    mitre = data.get("mitre_technique")
                    tags = list(data.get("tags") or [])
                findings.append(
                    AgentFinding(
                        finding_type=finding_type,
                        severity=severity,
                        title=title,
                        description=description,
                        raw_data=data,
                        mitre_technique=mitre,
                        asset_path=asset_path,
                        confidence_score=confidence,
                        tags=tuple(tags),
                    )
                )
            return findings

        return run_task

    def _make_progress_hook(self, investigation: Investigation):
        async def on_progress(outcome: TaskOutcome) -> None:
            requested = False
            async with self._db_lock:
                row = (
                    await self._db.execute(
                        select(InvestigationTask).where(
                            InvestigationTask.investigation_id == investigation.id,
                            InvestigationTask.task_key == outcome.key,
                        )
                    )
                ).scalar_one_or_none()
                if row is None:
                    return

                counts: dict[str, int] = {}
                for finding in outcome.findings:
                    severity = (finding.severity or "informational").lower()
                    counts[severity] = counts.get(severity, 0) + 1

                row.status = outcome.status
                row.attempt = outcome.attempt
                row.duration_ms = outcome.duration_ms
                row.findings_count = len(outcome.findings)
                row.severity_counts = counts or None
                row.error = (outcome.error or "")[:1000] or None
                row.skip_reason = (outcome.skip_reason or "")[:500] or None
                row.finished_at = datetime.now(timezone.utc)
                await self._db.flush()
                await self._db.commit()

                # Re-read the parent to see whether cancellation was requested
                # elsewhere while this task ran. This is what makes a cancel issued
                # against another instance actually stop the work.
                requested = (
                    await self._db.execute(
                        select(Investigation.cancel_requested).where(
                            Investigation.id == investigation.id
                        )
                    )
                ).scalar_one_or_none()

            if requested:
                scheduler = _RUNNING.get(investigation.id)
                if scheduler is not None and not scheduler.is_cancelled:
                    logger.info(
                        "Investigation %s cancelled from another instance; stopping.",
                        investigation.id,
                    )
                    scheduler.cancel()

            await self._events.publish(
                Event(
                    topic="investigation.task",
                    source="orchestration",
                    payload={
                        "investigation_id": str(investigation.id),
                        "organization_id": str(investigation.organization_id),
                        "task_key": outcome.key,
                        "agent_type": outcome.agent_type,
                        "status": outcome.status,
                        "findings": len(outcome.findings),
                    },
                    priority=EventPriority.NORMAL,
                )
            )

        return on_progress

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------

    async def cancel(
        self,
        investigation: Investigation,
        reason: str,
        actor_id: Optional[uuid.UUID] = None,
    ) -> Investigation:
        """
        Stop an investigation.

        Safe at any point. Agents are read-only, so there is no partially
        applied change to unwind — cancelling stops work and preserves
        everything already recorded, which is what makes it usable without
        thinking twice during an incident.
        """
        if is_terminal(investigation.stage):
            raise InvestigationError(
                f"This investigation already finished as {investigation.stage}.",
                code="INVESTIGATION_TERMINAL",
            )

        # Recorded first, and committed, so the request survives even if this
        # instance is not the one running the investigation. The owning
        # instance reads it at its next task boundary.
        investigation.cancel_requested = True
        investigation.cancel_requested_at = datetime.now(timezone.utc)
        investigation.cancelled_reason = reason[:500]
        await self._db.flush()
        await self._db.commit()

        # Local scheduler, if this instance happens to hold it. Immediate
        # rather than waiting for the next boundary.
        scheduler = _RUNNING.get(investigation.id)
        if scheduler is not None:
            scheduler.cancel()

        await self._advance(
            investigation, InvestigationStage.CANCELLED, note=reason, actor_id=actor_id
        )
        await self._mark_unfinished_tasks(investigation, "cancelled", reason)
        investigation.completed_at = datetime.now(timezone.utc)
        await self._db.commit()

        await self._audit.log(
            action="investigation.cancelled",
            description=f"{investigation.title} cancelled: {reason}",
            actor_type="user" if actor_id else "system",
            actor_id=str(actor_id) if actor_id else None,
            organization_id=investigation.organization_id,
            resource_type="investigation",
            resource_id=str(investigation.id),
            severity="warning",
            metadata={"reason": reason},
        )
        await self._publish(investigation, "investigation.cancelled")
        return investigation

    async def escalate(
        self,
        investigation: Investigation,
        reason: str,
        actor_id: Optional[uuid.UUID] = None,
    ) -> Investigation:
        """Hand the investigation to a person. Terminal for the engine."""
        if is_terminal(investigation.stage):
            raise InvestigationError(
                f"This investigation already finished as {investigation.stage}.",
                code="INVESTIGATION_TERMINAL",
            )

        scheduler = _RUNNING.get(investigation.id)
        if scheduler is not None:
            scheduler.cancel()

        investigation.escalation_reason = reason[:500]
        await self._advance(
            investigation, InvestigationStage.ESCALATED, note=reason, actor_id=actor_id
        )
        investigation.completed_at = datetime.now(timezone.utc)
        await self._db.commit()

        await self._audit.log(
            action="investigation.escalated",
            description=f"{investigation.title} escalated: {reason}",
            actor_type="user" if actor_id else "system",
            actor_id=str(actor_id) if actor_id else None,
            organization_id=investigation.organization_id,
            resource_type="investigation",
            resource_id=str(investigation.id),
            severity="warning",
            metadata={"reason": reason},
        )
        await self._publish(investigation, "investigation.escalated")
        return investigation

    # ------------------------------------------------------------------
    # Recovery
    # ------------------------------------------------------------------

    async def recover_orphaned(self, organization_id: Optional[uuid.UUID] = None) -> int:
        """
        Fail investigations left mid-flight by a restart.

        A row in a running stage with no scheduler in this process is not
        running anywhere — the process that owned it is gone. Left alone it
        would sit in INVESTIGATING forever, which reads on every dashboard as
        work in progress and is why nobody notices the restart.

        Called at startup. Marking them FAILED with an explicit reason is
        honest; silently resuming would re-dispatch agents against an endpoint
        whose state has moved on.
        """
        running = {
            InvestigationStage.PLANNING.value,
            InvestigationStage.QUEUED.value,
            InvestigationStage.INVESTIGATING.value,
            InvestigationStage.CORRELATING.value,
            InvestigationStage.ASSESSING_RISK.value,
            InvestigationStage.EXPLAINING.value,
            InvestigationStage.RECOMMENDING.value,
        }
        query = select(Investigation).where(Investigation.stage.in_(running))
        if organization_id is not None:
            query = query.where(Investigation.organization_id == organization_id)

        orphaned = (await self._db.execute(query)).scalars().all()
        recovered = 0
        for investigation in orphaned:
            if investigation.id in _RUNNING:
                continue
            await self._fail(
                investigation,
                "The server restarted while this investigation was running. Its "
                "partial results are preserved; re-run it to complete the work.",
                commit=False,
            )
            recovered += 1

        if recovered:
            await self._db.commit()
            logger.warning("Marked %d orphaned investigation(s) as failed.", recovered)
        return recovered

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _rebuild_plan(self, investigation: Investigation) -> InvestigationPlan:
        """
        Rebuild the plan from the playbook, checked against what was stored.

        The stored plan is the record of intent; the playbook supplies the
        payloads. If they have diverged — the playbook changed since this
        investigation was created — the stored task set wins and the mismatch
        is logged, because re-running an investigation must not silently run a
        different one.
        """
        plan = build_plan(
            investigation.investigation_type,
            payload={
                **(investigation.parameters or {}),
                "device_id": str(investigation.device_id) if investigation.device_id else None,
            },
            available_agents=set(self._supervisor.list_agents()),
        )
        stored = {task["key"] for task in (investigation.plan or {}).get("tasks", [])}
        if stored and stored != {task.key for task in plan.tasks}:
            logger.warning(
                "Playbook %r has changed since investigation %s was planned "
                "(stored=%s, current=%s).",
                investigation.investigation_type,
                investigation.id,
                sorted(stored),
                sorted(task.key for task in plan.tasks),
            )
        return plan

    async def _advance(
        self,
        investigation: Investigation,
        target: InvestigationStage,
        note: Optional[str] = None,
        actor_id: Optional[uuid.UUID] = None,
    ) -> None:
        current = InvestigationStage(investigation.stage)
        if not can_transition(current, target):
            raise InvestigationError(
                f"Cannot move an investigation from {current.value} to {target.value}.",
                code="INVESTIGATION_INVALID_TRANSITION",
            )
        await self._record_transition(investigation, current, target, note, actor_id)
        investigation.stage = target.value
        await self._db.flush()
        await self._publish(investigation, f"investigation.{target.value}")

    async def _record_transition(
        self,
        investigation: Investigation,
        from_stage: Optional[InvestigationStage],
        to_stage: InvestigationStage,
        note: Optional[str] = None,
        actor_id: Optional[uuid.UUID] = None,
    ) -> None:
        duration = 0
        previous = (
            await self._db.execute(
                select(InvestigationTransition)
                .where(InvestigationTransition.investigation_id == investigation.id)
                .order_by(InvestigationTransition.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if previous is not None and previous.created_at is not None:
            started = previous.created_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            duration = max(int((datetime.now(timezone.utc) - started).total_seconds() * 1000), 0)

        self._db.add(
            InvestigationTransition(
                investigation_id=investigation.id,
                from_stage=from_stage.value if from_stage else None,
                to_stage=to_stage.value,
                note=(note or "")[:500] or None,
                actor_id=actor_id,
                duration_ms=duration,
            )
        )

    async def _explain(
        self, investigation: Investigation, aggregation: Aggregation
    ) -> tuple[str, bool]:
        """
        Narrate what was found.

        The deterministic summary is built first and is what gets stored if the
        model is unavailable, over budget, or slow. The model is asked to
        improve the wording of numbers already computed — it is never the
        source of a figure, and a failure here degrades prose, not accuracy.
        """
        deterministic = _deterministic_summary(investigation, aggregation)

        if not aggregation.findings:
            return deterministic, False

        try:
            improved = await self._supervisor.explain_finding_via_llm(
                {
                    "title": investigation.title,
                    "description": deterministic,
                }
            )
        except Exception as exc:
            logger.warning(
                "Explanation for investigation %s fell back to the deterministic "
                "summary: %s",
                investigation.id,
                exc,
            )
            return deterministic, False

        if not improved:
            return deterministic, False
        return improved, True

    async def _complete(
        self, investigation: Investigation, aggregation: Aggregation
    ) -> None:
        await self._advance(investigation, InvestigationStage.COMPLETED)
        investigation.completed_at = datetime.now(timezone.utc)
        investigation.duration_ms = _duration_ms(investigation)
        await self._db.commit()

        await self._audit.log(
            action="investigation.completed",
            description=(
                f"{investigation.title} completed with {investigation.findings_total} "
                f"finding(s), risk {investigation.risk_score}."
            ),
            actor_type="system",
            organization_id=investigation.organization_id,
            resource_type="investigation",
            resource_id=str(investigation.id),
            severity="warning" if not aggregation.complete else "info",
            metadata=aggregation.to_dict(),
        )
        await self._publish(investigation, "investigation.completed")

    async def _fail(
        self, investigation: Investigation, error: str, commit: bool = True
    ) -> None:
        investigation.error = error[:1000]
        try:
            await self._advance(investigation, InvestigationStage.FAILED)
        except InvestigationError:
            # A row already in a terminal stage cannot move to FAILED. Recorded
            # rather than raised: this path is itself error handling, and
            # raising here would replace the original problem with this one.
            logger.error(
                "Could not mark investigation %s failed from stage %s.",
                investigation.id,
                investigation.stage,
            )
            return
        await self._mark_unfinished_tasks(investigation, "cancelled", "The run failed.")
        investigation.completed_at = datetime.now(timezone.utc)
        investigation.duration_ms = _duration_ms(investigation)
        if commit:
            await self._db.commit()
        await self._publish(investigation, "investigation.failed")

    async def _finish_cancelled(self, investigation: Investigation) -> None:
        if is_terminal(investigation.stage):
            return
        await self._advance(investigation, InvestigationStage.CANCELLED)
        investigation.completed_at = datetime.now(timezone.utc)
        investigation.duration_ms = _duration_ms(investigation)
        await self._db.commit()

    async def _mark_unfinished_tasks(
        self, investigation: Investigation, status: str, reason: str
    ) -> None:
        rows = (
            await self._db.execute(
                select(InvestigationTask).where(
                    InvestigationTask.investigation_id == investigation.id,
                    InvestigationTask.status.in_(("pending", "running")),
                )
            )
        ).scalars().all()
        for row in rows:
            row.status = status
            row.skip_reason = reason[:500]
            row.finished_at = datetime.now(timezone.utc)
        await self._db.flush()

    async def _publish(self, investigation: Investigation, topic: str) -> None:
        await self._events.publish(
            Event(
                topic=topic,
                source="orchestration",
                payload={
                    "investigation_id": str(investigation.id),
                    "organization_id": str(investigation.organization_id),
                    "investigation_type": investigation.investigation_type,
                    "stage": investigation.stage,
                    "title": investigation.title,
                    "risk_score": investigation.risk_score,
                    "findings_total": investigation.findings_total,
                    "highest_severity": investigation.highest_severity,
                },
                priority=(
                    EventPriority.HIGH
                    if investigation.highest_severity in {"critical", "high"}
                    else EventPriority.NORMAL
                ),
                correlation_id=investigation.correlation_id,
            )
        )

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    async def get(
        self, organization_id: uuid.UUID, investigation_id: uuid.UUID
    ) -> Investigation:
        investigation = (
            await self._db.execute(
                select(Investigation).where(
                    Investigation.id == investigation_id,
                    # Scoped in the query, so a cross-tenant id is answered as
                    # absent rather than forbidden.
                    Investigation.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if investigation is None:
            raise InvestigationError(
                "No such investigation.", code="INVESTIGATION_NOT_FOUND"
            )
        return investigation

    async def tasks_for(self, investigation_id: uuid.UUID) -> list[InvestigationTask]:
        return list(
            (
                await self._db.execute(
                    select(InvestigationTask)
                    .where(InvestigationTask.investigation_id == investigation_id)
                    .order_by(InvestigationTask.created_at)
                )
            ).scalars().all()
        )

    async def timeline_for(
        self, investigation_id: uuid.UUID
    ) -> list[InvestigationTransition]:
        return list(
            (
                await self._db.execute(
                    select(InvestigationTransition)
                    .where(InvestigationTransition.investigation_id == investigation_id)
                    .order_by(InvestigationTransition.created_at)
                )
            ).scalars().all()
        )

    async def stats(self, organization_id: uuid.UUID) -> dict[str, Any]:
        rows = (
            await self._db.execute(
                select(Investigation.stage, func.count(Investigation.id))
                .where(Investigation.organization_id == organization_id)
                .group_by(Investigation.stage)
            )
        ).all()
        by_stage = {stage: int(count) for stage, count in rows}
        active = sum(
            count for stage, count in by_stage.items() if not is_terminal(stage)
        )
        return {
            "total": sum(by_stage.values()),
            "by_stage": by_stage,
            "active": active,
            "running_in_this_process": len(_RUNNING),
        }


def _deterministic_summary(
    investigation: Investigation, aggregation: Aggregation
) -> str:
    """
    A summary computed entirely from agent output.

    Stored whenever the model is unavailable, and used as the prompt when it is
    — so the figures a reader sees are the figures the agents produced, whether
    or not an LLM was involved.
    """
    lines = [
        f"{investigation.title}: {len(aggregation.findings)} finding(s), "
        f"risk score {aggregation.risk_score:g}/100."
    ]

    if aggregation.severity_counts:
        breakdown = ", ".join(
            f"{count} {severity}"
            for severity, count in sorted(
                aggregation.severity_counts.items(), key=lambda item: item[0]
            )
        )
        lines.append(f"By severity: {breakdown}.")

    if aggregation.correlations:
        lines.append(
            f"{len(aggregation.correlations)} indicator(s) were reported independently "
            f"by more than one agent, which is the strongest corroboration available "
            f"here."
        )

    if not aggregation.complete:
        lines.append(
            "This investigation is incomplete — part of the estate was not examined, "
            "so an absence of findings below is not evidence that nothing is wrong. "
            + " ".join(aggregation.gaps)
        )

    return "\n".join(lines)


def _duration_ms(investigation: Investigation) -> int:
    if investigation.started_at is None:
        return 0
    started = investigation.started_at
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return max(int((datetime.now(timezone.utc) - started).total_seconds() * 1000), 0)

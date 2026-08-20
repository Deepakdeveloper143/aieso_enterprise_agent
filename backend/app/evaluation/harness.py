from __future__ import annotations

import asyncio
import logging
import platform
import time
import uuid
from datetime import datetime, timezone
from typing import Optional, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.compliance import ComplianceAgent
from app.agents.github import GitHubAgent
from app.agents.network import NetworkAgent
from app.agents.quantum import QuantumAgent
from app.agents.security import SecurityAgent
from app.config import get_settings
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.evaluation.cases import EvaluationCase, get_suite
from app.evaluation.fixtures import FixtureWindowsAPI
from app.evaluation.scoring import CaseScore, SuiteScore, score_case
from app.exceptions import EvaluationError
from app.models.evaluation import EvaluationCaseResult, EvaluationRun
from app.observability.context import request_context
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# A regression is a drop against the previous run large enough not to be noise.
# Two points of overall score: below that, ordinary variation in a fixture with
# a handful of expectations would raise an alert every time, and an alert that
# fires constantly stops being read.
_REGRESSION_DELTA = 0.02


class AgentEvaluationHarness:
    """
    Runs evaluation suites against real agent code with synthetic hosts.

    The agents under test are the production classes, not stand-ins. Only the
    host they inspect is substituted — through the `WindowsAPI` seam every
    scanner already queries — so what is being measured is the detection logic
    that actually ships, including the scanner registry, the per-scanner
    timeouts, and the agent's own error handling.

    Nothing here is written to the endpoint. The suite exercises detection
    only; remediation stays behind the workflow's approval gate, and an
    evaluation that could change host state would be a way to bypass it.
    """

    # Constructed fresh for each case rather than reused. Agents carry
    # per-instance metrics and status, and a shared instance would let one
    # case's timeout leave the next one starting from AgentStatus.ERROR.
    _AGENT_FACTORIES = {
        "security": SecurityAgent,
        "network": NetworkAgent,
        "quantum": QuantumAgent,
        "github": GitHubAgent,
        # Compliance is included because it reads host state through the same
        # WindowsAPI seam, so its controls can be evaluated against fixtures.
        # The other analysis agents are not: they reason over findings and
        # documents rather than a host, so a synthetic host tells us nothing
        # about them and their own test suites cover them directly.
        "compliance": ComplianceAgent,
    }

    def __init__(self, db: Optional[AsyncSession] = None) -> None:
        self._db = db
        self._settings = get_settings()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def run_suite(
        self,
        suite: str,
        organization_id: Optional[uuid.UUID] = None,
        triggered_by: Optional[uuid.UUID] = None,
        persist: bool = True,
    ) -> tuple[SuiteScore, Optional[EvaluationRun]]:
        """
        Execute every case in `suite` and score the result.

        Cases run sequentially rather than concurrently. They are cheap, and
        running them in parallel would make each case's measured duration
        depend on what else happened to be running — which would make the p95
        latency figure, the whole point of recording duration, meaningless.
        """
        if not self._settings.evaluation_enabled:
            raise EvaluationError(
                "The agent evaluation suite is disabled for this deployment.",
                code="EVALUATION_DISABLED",
            )

        cases = get_suite(suite)
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        run: Optional[EvaluationRun] = None
        if persist and self._db is not None:
            run = EvaluationRun(
                organization_id=organization_id,
                triggered_by=triggered_by,
                suite=suite,
                agent_type=self._dominant_agent(cases),
                status="running",
                total_cases=len(cases),
                threshold=self._settings.evaluation_min_passing_score,
                started_at=started_at,
                environment=self._environment(),
            )
            self._db.add(run)
            await self._db.flush()

        score = SuiteScore(suite=suite)

        try:
            for case in cases:
                score.cases.append(await self.run_case(case))
        except Exception as exc:
            logger.error("Evaluation suite %s aborted: %s", suite, exc, exc_info=True)
            if run is not None:
                run.status = "failed"
                run.failure_reason = str(exc)[:500]
                run.completed_at = datetime.now(timezone.utc)
                await self._db.flush()
            self._instruments.evaluation_runs.inc(suite=suite, outcome="failed")
            raise

        score.duration_ms = int((time.perf_counter() - t0) * 1000)

        if run is not None:
            await self._finalize(run, score)

        self._publish_metrics(score)
        logger.info(
            "Evaluation suite %s: score=%.3f precision=%.3f recall=%.3f "
            "(%d passed, %d failed, %d errored)",
            suite,
            score.overall_score,
            score.precision,
            score.recall,
            score.passed_cases,
            score.failed_cases,
            score.errored_cases,
        )
        return score, run

    async def run_case(self, case: EvaluationCase) -> CaseScore:
        """
        Execute one case against its fixture.

        An agent that raises produces an errored case rather than aborting the
        suite: knowing that three of eight cases still pass is more useful than
        a single traceback, and an exception is itself a result worth scoring.
        """
        agent = self._build_agent(case)
        task = AgentTask(
            agent_type=case.agent_type,
            payload=case.build_payload(),
            timeout_seconds=case.timeout_seconds,
        )

        findings: list[AgentFinding] = []
        error: Optional[str] = None
        t0 = time.perf_counter()

        # A correlation id per case, so the log lines a failing case produced
        # can be found without knowing when it ran.
        with request_context(component=f"evaluation:{case.name}"):
            try:
                async with asyncio.timeout(case.timeout_seconds):
                    async for finding in agent.execute(task):
                        findings.append(finding)
            except TimeoutError:
                error = f"The case exceeded its {case.timeout_seconds}s budget."
                logger.warning("Evaluation case %s timed out.", case.name)
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                logger.error("Evaluation case %s raised: %s", case.name, exc, exc_info=True)

        duration_ms = int((time.perf_counter() - t0) * 1000)

        score = score_case(
            case_name=case.name,
            agent_type=case.agent_type,
            expectations=case.expectations,
            findings=findings,
            duration_ms=duration_ms,
            category=case.category,
            allow_extra_findings=case.allow_extra_findings,
        )

        if error is not None:
            score.error = error
            score.status = "errored"

        return score

    # ------------------------------------------------------------------
    # Persistence and reporting
    # ------------------------------------------------------------------

    async def _finalize(self, run: EvaluationRun, score: SuiteScore) -> None:
        previous = await self._previous_score(run.suite, exclude_id=run.id)

        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        run.passed_cases = score.passed_cases
        run.failed_cases = score.failed_cases
        run.errored_cases = score.errored_cases
        run.precision = score.precision
        run.recall = score.recall
        run.f1_score = score.f1_score
        run.severity_accuracy = score.severity_accuracy
        run.overall_score = score.overall_score
        run.duration_ms = score.duration_ms
        run.p95_case_duration_ms = score.p95_case_duration_ms
        run.passed_threshold = score.overall_score >= run.threshold
        run.previous_score = previous
        run.is_regression = (
            previous is not None and (previous - score.overall_score) > _REGRESSION_DELTA
        )

        for case_score in score.cases:
            self._db.add(
                EvaluationCaseResult(
                    run_id=run.id,
                    case_name=case_score.case_name,
                    agent_type=case_score.agent_type,
                    category=case_score.category,
                    status=case_score.status,
                    expected_count=case_score.expected_count,
                    detected_count=case_score.detected_count,
                    true_positives=case_score.true_positives,
                    false_positives=case_score.false_positives,
                    false_negatives=case_score.false_negatives,
                    severity_matches=case_score.severity_matches,
                    duration_ms=case_score.duration_ms,
                    missed_expectations=case_score.missed or None,
                    unexpected_findings=case_score.unexpected or None,
                    error=case_score.error,
                )
            )

        await self._db.flush()

        if run.is_regression:
            logger.warning(
                "Evaluation regression in suite %s: %.3f, down from %.3f.",
                run.suite,
                score.overall_score,
                previous,
            )

    async def _previous_score(
        self, suite: str, exclude_id: Optional[uuid.UUID]
    ) -> Optional[float]:
        if self._db is None:
            return None
        query = (
            select(EvaluationRun.overall_score)
            .where(
                EvaluationRun.suite == suite,
                EvaluationRun.status == "completed",
            )
            .order_by(EvaluationRun.created_at.desc())
            .limit(1)
        )
        if exclude_id is not None:
            query = query.where(EvaluationRun.id != exclude_id)
        result = await self._db.execute(query)
        value = result.scalar_one_or_none()
        return float(value) if value is not None else None

    def _publish_metrics(self, score: SuiteScore) -> None:
        try:
            self._instruments.evaluation_runs.inc(
                suite=score.suite,
                outcome="passed"
                if score.overall_score >= self._settings.evaluation_min_passing_score
                else "below_threshold",
            )
            for metric, value in (
                ("precision", score.precision),
                ("recall", score.recall),
                ("f1", score.f1_score),
                ("severity_accuracy", score.severity_accuracy),
                ("overall", score.overall_score),
            ):
                self._instruments.evaluation_score.set(
                    value, suite=score.suite, metric=metric
                )
        except Exception as exc:  # pragma: no cover - instrumentation is never fatal
            logger.debug("Evaluation metric publication failed: %s", exc)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _build_agent(self, case: EvaluationCase) -> BaseAgent:
        factory = self._AGENT_FACTORIES.get(case.agent_type)
        if factory is None:
            raise EvaluationError(
                f"No agent registered for type {case.agent_type!r}.",
                code="EVALUATION_AGENT_UNKNOWN",
            )
        windows_api = FixtureWindowsAPI(case.fixture_factory())
        return factory(windows_api=windows_api)

    @staticmethod
    def _dominant_agent(cases: Sequence[EvaluationCase]) -> Optional[str]:
        agents = {case.agent_type for case in cases}
        return next(iter(agents)) if len(agents) == 1 else None

    @staticmethod
    def _environment() -> dict[str, str]:
        """
        What the run happened on.

        Recorded because a score is not comparable across environments: a drop
        after an agent change and a drop after a Python or OS upgrade call for
        entirely different investigations, and without this the run cannot
        distinguish them.
        """
        settings = get_settings()
        return {
            "app_version": settings.app_version,
            "python": platform.python_version(),
            "platform": platform.system(),
            "platform_release": platform.release(),
        }

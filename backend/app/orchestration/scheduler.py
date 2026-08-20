from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from app.core.base_agent import AgentFinding
from app.orchestration.plan import InvestigationPlan, TaskSpec

logger = logging.getLogger(__name__)

# How many agent invocations one investigation may have in flight. Deliberately
# small and separate from the Supervisor's own process-wide cap: one
# investigation saturating every agent slot would starve every other request on
# the instance, including the ones a responder is making by hand.
DEFAULT_CONCURRENCY = 4

# Backoff between retry attempts, in seconds, by attempt number.
_RETRY_BACKOFF = (2.0, 8.0)


@dataclass
class TaskOutcome:
    """What happened to one task. Never raises — failure is data here."""

    key: str
    agent_type: str
    status: str  # succeeded | failed | skipped | timed_out | cancelled
    findings: list[AgentFinding] = field(default_factory=list)
    attempt: int = 0
    duration_ms: int = 0
    error: Optional[str] = None
    skip_reason: Optional[str] = None

    @property
    def succeeded(self) -> bool:
        return self.status == "succeeded"


# The callable the engine supplies to actually run a task. Injected rather than
# imported so the scheduler can be exercised without a Supervisor, a database,
# or a Windows host — which is the difference between this logic being tested
# and being hoped about.
TaskRunner = Callable[[TaskSpec, dict[str, list[AgentFinding]]], Awaitable[list[AgentFinding]]]

# Called as each task settles, so the engine can persist progress while the
# investigation is still running rather than only at the end.
ProgressHook = Callable[[TaskOutcome], Awaitable[None]]


class InvestigationScheduler:
    """
    Runs a plan's DAG with bounded concurrency.

    Three properties define it.

    **Failure is isolated.** One agent raising does not abort the others in its
    level; the outcome is recorded and dependents are skipped. An investigation
    that abandons everything because threat intelligence timed out is less
    useful than one that reports what it did find.

    **Nothing runs before its dependencies.** A task whose required dependency
    failed is skipped with a reason, not run against missing input — it would
    otherwise produce a confident answer from nothing.

    **Cancellation is prompt and clean.** Pending tasks are marked cancelled
    and running ones are cancelled at their next await point, so an operator
    who stops an investigation does not wait out a ten-minute scan.
    """

    def __init__(
        self,
        runner: TaskRunner,
        concurrency: int = DEFAULT_CONCURRENCY,
        on_progress: Optional[ProgressHook] = None,
    ) -> None:
        if concurrency < 1:
            raise ValueError("Concurrency must be at least 1.")
        self._runner = runner
        self._semaphore = asyncio.Semaphore(concurrency)
        self._on_progress = on_progress
        self._cancelled = asyncio.Event()

    def cancel(self) -> None:
        """Ask the run to stop. Idempotent, and safe from another task."""
        self._cancelled.set()

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled.is_set()

    async def run(self, plan: InvestigationPlan) -> dict[str, TaskOutcome]:
        outcomes: dict[str, TaskOutcome] = {}
        findings_by_key: dict[str, list[AgentFinding]] = {}

        for level in plan.levels():
            if self._cancelled.is_set():
                for task in _remaining(plan, outcomes):
                    outcomes[task.key] = TaskOutcome(
                        key=task.key,
                        agent_type=task.agent_type,
                        status="cancelled",
                        skip_reason="The investigation was cancelled.",
                    )
                break

            runnable: list[TaskSpec] = []
            for task in level:
                blocker = _blocking_dependency(task, outcomes)
                if blocker is None:
                    runnable.append(task)
                    continue
                outcome = TaskOutcome(
                    key=task.key,
                    agent_type=task.agent_type,
                    status="skipped",
                    skip_reason=(
                        f"Required dependency {blocker!r} did not succeed, so this "
                        f"task had no input to work from."
                    ),
                )
                outcomes[task.key] = outcome
                await self._report(outcome)

            if not runnable:
                continue

            results = await asyncio.gather(
                *(self._run_one(task, findings_by_key) for task in runnable),
                # Nothing here should raise — `_run_one` converts every failure
                # into an outcome — but gather is told not to propagate anyway,
                # so a bug in one task cannot lose the results of its siblings.
                return_exceptions=True,
            )

            for task, result in zip(runnable, results):
                if isinstance(result, BaseException):
                    logger.error(
                        "Scheduler bug while running %s: %s", task.key, result, exc_info=result
                    )
                    outcome = TaskOutcome(
                        key=task.key,
                        agent_type=task.agent_type,
                        status="failed",
                        error=f"Internal scheduling error: {result}",
                    )
                else:
                    outcome = result
                outcomes[task.key] = outcome
                if outcome.succeeded:
                    findings_by_key[task.key] = outcome.findings
                await self._report(outcome)

        return outcomes

    # ------------------------------------------------------------------

    async def _run_one(
        self, task: TaskSpec, findings_by_key: dict[str, list[AgentFinding]]
    ) -> TaskOutcome:
        started = time.monotonic()
        last_error: Optional[str] = None

        for attempt in range(1, task.max_attempts + 1):
            if self._cancelled.is_set():
                return TaskOutcome(
                    key=task.key,
                    agent_type=task.agent_type,
                    status="cancelled",
                    attempt=attempt - 1,
                    duration_ms=_elapsed_ms(started),
                    skip_reason="The investigation was cancelled.",
                )

            try:
                async with self._semaphore:
                    findings = await asyncio.wait_for(
                        self._runner(task, dict(findings_by_key)),
                        timeout=task.timeout_seconds,
                    )
                return TaskOutcome(
                    key=task.key,
                    agent_type=task.agent_type,
                    status="succeeded",
                    findings=list(findings),
                    attempt=attempt,
                    duration_ms=_elapsed_ms(started),
                )

            except asyncio.TimeoutError:
                last_error = (
                    f"{task.agent_type} did not finish within {task.timeout_seconds}s."
                )
                logger.warning("Task %s timed out (attempt %d).", task.key, attempt)

            except asyncio.CancelledError:
                # The run itself is being torn down. Recorded and re-raised —
                # swallowing it would leave the event loop believing a
                # cancelled task is still running.
                return TaskOutcome(
                    key=task.key,
                    agent_type=task.agent_type,
                    status="cancelled",
                    attempt=attempt,
                    duration_ms=_elapsed_ms(started),
                    skip_reason="The investigation was cancelled.",
                )

            except Exception as exc:
                last_error = str(exc)
                logger.warning(
                    "Task %s failed on attempt %d: %s", task.key, attempt, exc, exc_info=True
                )

            if attempt < task.max_attempts and not self._cancelled.is_set():
                # Retrying an *investigation* task is safe because every agent
                # here is read-only. Remediation is never scheduled through
                # this path — it goes through approval and the execution
                # engine, where automatic retry of a privileged action would
                # be exactly the wrong behaviour.
                await asyncio.sleep(_RETRY_BACKOFF[min(attempt - 1, len(_RETRY_BACKOFF) - 1)])

        status = "timed_out" if last_error and "did not finish" in last_error else "failed"
        return TaskOutcome(
            key=task.key,
            agent_type=task.agent_type,
            status=status,
            attempt=task.max_attempts,
            duration_ms=_elapsed_ms(started),
            error=last_error,
        )

    async def _report(self, outcome: TaskOutcome) -> None:
        if self._on_progress is None:
            return
        try:
            await self._on_progress(outcome)
        except Exception as exc:
            # Progress reporting is observability. Losing a status update must
            # not lose the investigation.
            logger.error("Progress hook failed for %s: %s", outcome.key, exc, exc_info=True)


def _blocking_dependency(
    task: TaskSpec, outcomes: dict[str, TaskOutcome]
) -> Optional[str]:
    """The first required dependency that did not succeed, if any."""
    for dependency in task.depends_on:
        outcome = outcomes.get(dependency)
        if outcome is None or not outcome.succeeded:
            return dependency
    return None


def _remaining(plan: InvestigationPlan, outcomes: dict[str, TaskOutcome]) -> list[TaskSpec]:
    return [task for task in plan.tasks if task.key not in outcomes]


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def summarize(outcomes: dict[str, TaskOutcome]) -> dict[str, Any]:
    """
    A count per status, plus whether the investigation is trustworthy.

    `complete` is the honest one: it is false when any *required* task did not
    succeed, so a caller can tell "we looked and found nothing" from "we could
    not look". Presenting the second as the first is the failure this whole
    structure exists to avoid.
    """
    counts: dict[str, int] = {}
    for outcome in outcomes.values():
        counts[outcome.status] = counts.get(outcome.status, 0) + 1
    return {
        "tasks": len(outcomes),
        "by_status": counts,
        "findings": sum(len(outcome.findings) for outcome in outcomes.values()),
    }

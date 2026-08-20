from __future__ import annotations

import asyncio
import logging
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, AsyncIterator, Optional

from app.core.audit_engine import AuditEngine
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.prompt_purify import PromptPurify, get_prompt_purify
from app.exceptions import AgentTimeoutError

logger = logging.getLogger(__name__)


class AgentStatus(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    ERROR = "error"
    STOPPED = "stopped"


@dataclass
class AgentMetrics:
    tasks_started: int = 0
    tasks_completed: int = 0
    tasks_failed: int = 0
    total_findings: int = 0
    avg_duration_ms: float = 0.0
    last_run_at: Optional[datetime] = None
    error_count: int = 0

    def record_completion(self, duration_ms: float, findings: int) -> None:
        self.tasks_completed += 1
        self.total_findings += findings
        self.last_run_at = datetime.now(timezone.utc)
        n = self.tasks_completed
        self.avg_duration_ms = self.avg_duration_ms * ((n - 1) / n) + duration_ms / n

    def record_failure(self) -> None:
        self.tasks_failed += 1
        self.error_count += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "tasks_started": self.tasks_started,
            "tasks_completed": self.tasks_completed,
            "tasks_failed": self.tasks_failed,
            "total_findings": self.total_findings,
            "avg_duration_ms": round(self.avg_duration_ms, 2),
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "error_count": self.error_count,
        }


@dataclass
class AgentTask:
    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    agent_type: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    organization_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    scan_id: Optional[uuid.UUID] = None
    priority: int = 5  # 1=highest, 10=lowest
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    timeout_seconds: int = 300


@dataclass
class AgentFinding:
    finding_type: str
    severity: str  # critical | high | medium | low | informational
    title: str
    description: str
    raw_data: dict[str, Any] = field(default_factory=dict)
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    asset_path: Optional[str] = None
    confidence_score: float = 1.0
    tags: list[str] = field(default_factory=list)


class BaseAgent(ABC):
    """
    Abstract base class for all AI-ESO agents.

    Contract:
    - Single responsibility: each agent handles exactly one security domain
    - Agents DETECT and REPORT findings; they never execute remediation
    - All LLM interactions are routed through PromptPurify
    - Every action is logged to the audit engine
    - Health status is reported via emit_heartbeat()
    """

    agent_type: str = "base"
    version: str = "1.0.0"
    capabilities: list[str] = []

    def __init__(self) -> None:
        self._status = AgentStatus.IDLE
        self._metrics = AgentMetrics()
        self._current_task: Optional[AgentTask] = None
        self._event_bus: EventBus = get_event_bus()
        self._prompt_purify: PromptPurify = get_prompt_purify()
        self._stop_event = asyncio.Event()

    @abstractmethod
    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        """
        Core agent logic. Yields findings as they are discovered.
        Must be implemented by every concrete agent.
        The implementation MUST NOT perform system modifications.
        """
        ...

    @abstractmethod
    async def health_check(self) -> dict[str, Any]:
        """Return a dict describing the agent's current health."""
        ...

    async def run(
        self,
        task: AgentTask,
        audit: Optional[AuditEngine] = None,
        strict: bool = False,
    ) -> list[AgentFinding]:
        """
        Execute a task with lifecycle management:
        start → execute (with timeout) → collect findings → stop.

        `strict` decides what a failure looks like to the caller.

        By default a crashed agent returns whatever it managed to yield, which
        makes "the agent failed" and "the agent found nothing" identical to the
        caller — for a security tool that is the worst possible ambiguity, since
        it renders a broken scan as a clean one. The default is kept for
        backward compatibility with callers that already handle it, but any
        caller that reports completeness must pass `strict=True` and get the
        exception. The orchestration layer does.
        """
        import time

        self._current_task = task
        self._status = AgentStatus.RUNNING
        self._metrics.tasks_started += 1
        findings: list[AgentFinding] = []
        t0 = time.monotonic()

        await self._emit_event(
            "agent.task.started",
            {"task_id": task.task_id, "agent_type": self.agent_type},
            EventPriority.NORMAL,
        )

        if audit:
            await audit.log_agent_action(
                agent_type=self.agent_type,
                action="agent.task.started",
                description=f"Agent {self.agent_type} started task {task.task_id}",
                organization_id=task.organization_id,
                resource_type="scan",
                resource_id=str(task.scan_id) if task.scan_id else None,
            )

        try:
            async with asyncio.timeout(task.timeout_seconds):
                async for finding in self.execute(task):
                    findings.append(finding)
                    await self._emit_event(
                        "finding.new",
                        {
                            "finding_type": finding.finding_type,
                            "severity": finding.severity,
                            "title": finding.title,
                            "task_id": task.task_id,
                            "agent_type": self.agent_type,
                        },
                        EventPriority.HIGH if finding.severity in ("critical", "high") else EventPriority.NORMAL,
                    )
        except TimeoutError:
            self._status = AgentStatus.ERROR
            self._metrics.record_failure()
            logger.error("Agent %s timed out after %ds", self.agent_type, task.timeout_seconds)
            await self._emit_event(
                "agent.task.timeout",
                {"task_id": task.task_id, "agent_type": self.agent_type},
                EventPriority.HIGH,
            )
            if strict:
                raise AgentTimeoutError(
                    f"{self.agent_type} did not finish within {task.timeout_seconds}s."
                )
            return findings
        except Exception as exc:
            self._status = AgentStatus.ERROR
            self._metrics.record_failure()
            logger.error("Agent %s failed: %s", self.agent_type, exc, exc_info=True)
            await self._emit_event(
                "agent.task.failed",
                {"task_id": task.task_id, "agent_type": self.agent_type, "error": str(exc)},
                EventPriority.HIGH,
            )
            if audit:
                await audit.log_agent_action(
                    agent_type=self.agent_type,
                    action="agent.task.failed",
                    description=f"Agent {self.agent_type} failed: {exc}",
                    outcome="failure",
                    severity="error",
                    organization_id=task.organization_id,
                )
            if strict:
                raise
            return findings

        duration_ms = (time.monotonic() - t0) * 1000
        self._metrics.record_completion(duration_ms, len(findings))
        self._status = AgentStatus.IDLE
        self._current_task = None

        await self._emit_event(
            "agent.task.completed",
            {
                "task_id": task.task_id,
                "agent_type": self.agent_type,
                "findings_count": len(findings),
                "duration_ms": round(duration_ms, 2),
            },
            EventPriority.NORMAL,
        )

        if audit:
            await audit.log_agent_action(
                agent_type=self.agent_type,
                action="agent.task.completed",
                description=(
                    f"Agent {self.agent_type} completed task {task.task_id}: "
                    f"{len(findings)} findings in {duration_ms:.0f}ms"
                ),
                organization_id=task.organization_id,
                metadata={"findings_count": len(findings), "duration_ms": duration_ms},
            )

        return findings

    async def emit_heartbeat(self) -> None:
        await self._emit_event(
            "agent.heartbeat",
            {
                "agent_type": self.agent_type,
                "status": self._status.value,
                "metrics": self._metrics.to_dict(),
                "current_task": self._current_task.task_id if self._current_task else None,
            },
            EventPriority.LOW,
        )

    async def _emit_event(
        self,
        topic: str,
        payload: dict[str, Any],
        priority: EventPriority = EventPriority.NORMAL,
    ) -> None:
        event = Event(
            topic=topic,
            payload=payload,
            source=self.agent_type,
            priority=priority,
        )
        await self._event_bus.publish(event)

    async def _safe_llm_complete(
        self,
        prompt: str,
        llm_client: Any,
        context: Optional[dict[str, Any]] = None,
    ) -> Optional[Any]:
        """Route an LLM request through PromptPurify before sending."""
        analysis = await self._prompt_purify.analyze(prompt, context)
        if analysis.is_blocked:
            logger.warning(
                "Agent %s LLM request blocked by PromptPurify: %s",
                self.agent_type,
                analysis.detections,
            )
            await self._emit_event(
                "prompt_purify.blocked",
                {
                    "agent_type": self.agent_type,
                    "risk_level": analysis.risk_level.value,
                    "detections": analysis.detections,
                },
                EventPriority.HIGH,
            )
            return None
        return await llm_client.complete(analysis.sanitized_prompt)

    @property
    def status(self) -> AgentStatus:
        return self._status

    @property
    def metrics(self) -> AgentMetrics:
        return self._metrics

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} type={self.agent_type!r} status={self._status.value!r}>"

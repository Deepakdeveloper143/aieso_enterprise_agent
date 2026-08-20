from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from app.config import get_settings
from app.core.base_agent import AgentFinding, AgentStatus, AgentTask, BaseAgent
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.llm import LLMClient, get_llm_client
from app.core.prompt_purify import get_prompt_purify
from app.exceptions import AgentNotFoundError, AgentTimeoutError, AgentUnavailableError

logger = logging.getLogger(__name__)
settings = get_settings()


class AgentRegistration:
    """Metadata for a registered agent instance."""

    def __init__(self, agent: BaseAgent) -> None:
        self.agent = agent
        self.registered_at = datetime.now(timezone.utc)
        self.last_heartbeat_at: Optional[datetime] = None
        self.is_healthy: bool = True
        self.load: int = 0  # active tasks

    def record_heartbeat(self) -> None:
        self.last_heartbeat_at = datetime.now(timezone.utc)

    @property
    def is_available(self) -> bool:
        return (
            self.is_healthy
            and self.agent.status == AgentStatus.IDLE
            and self.load < 1
        )


class Supervisor:
    """
    Central orchestration layer for all AI-ESO agents.

    Responsibilities:
    - Agent registry and lifecycle management
    - Task routing to capable agents
    - Parallel execution coordination
    - Health monitoring
    - LLM orchestration (via PromptPurify)
    - Workflow state advancement signaling
    - Risk correlation and executive reporting

    The supervisor NEVER performs security scanning directly.
    All detection work is delegated to specialized agents.
    """

    def __init__(self) -> None:
        self._registry: dict[str, list[AgentRegistration]] = {}
        self._active_tasks: dict[str, asyncio.Task] = {}
        self._event_bus: EventBus = get_event_bus()
        self._llm: LLMClient = get_llm_client()
        self._prompt_purify = get_prompt_purify()
        self._max_parallel = settings.supervisor_max_parallel_agents
        self._task_timeout = settings.supervisor_task_timeout_seconds
        self._health_check_interval = settings.supervisor_health_check_interval
        self._health_monitor_task: Optional[asyncio.Task] = None
        self._running = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def start(self) -> None:
        self._running = True
        await self._event_bus.subscribe("agent.heartbeat", self._handle_heartbeat)
        await self._event_bus.subscribe("agent.task.*", self._handle_task_event)
        await self._event_bus.subscribe("finding.new", self._handle_new_finding)
        self._health_monitor_task = asyncio.create_task(self._health_monitor_loop())
        logger.info("Supervisor started with max_parallel=%d", self._max_parallel)

    async def stop(self) -> None:
        self._running = False
        if self._health_monitor_task:
            self._health_monitor_task.cancel()
            try:
                await self._health_monitor_task
            except asyncio.CancelledError:
                pass
        for task in self._active_tasks.values():
            task.cancel()
        logger.info("Supervisor stopped. Active tasks cancelled.")

    # ------------------------------------------------------------------
    # Agent Registry
    # ------------------------------------------------------------------

    def register_agent(self, agent: BaseAgent) -> None:
        reg = AgentRegistration(agent)
        self._registry.setdefault(agent.agent_type, []).append(reg)
        logger.info("Agent registered: %s v%s", agent.agent_type, agent.version)

    def unregister_agent(self, agent_type: str, agent: BaseAgent) -> None:
        registrations = self._registry.get(agent_type, [])
        self._registry[agent_type] = [r for r in registrations if r.agent is not agent]
        logger.info("Agent unregistered: %s", agent_type)

    def get_available_agent(self, agent_type: str) -> AgentRegistration:
        registrations = self._registry.get(agent_type, [])
        for reg in registrations:
            if reg.is_available:
                return reg
        if not registrations:
            raise AgentNotFoundError(agent_type)
        raise AgentUnavailableError(agent_type)

    def list_agents(self) -> dict[str, list[dict[str, Any]]]:
        result: dict[str, list[dict[str, Any]]] = {}
        for agent_type, regs in self._registry.items():
            result[agent_type] = [
                {
                    "status": r.agent.status.value,
                    "is_healthy": r.is_healthy,
                    "is_available": r.is_available,
                    "load": r.load,
                    "metrics": r.agent.metrics.to_dict(),
                    "registered_at": r.registered_at.isoformat(),
                    "last_heartbeat_at": r.last_heartbeat_at.isoformat() if r.last_heartbeat_at else None,
                }
                for r in regs
            ]
        return result

    def list_agent_instances(self) -> dict[str, list[BaseAgent]]:
        """
        The registered agent objects, by type.

        A read-only view for callers that need the agents themselves rather
        than their metadata — the A2A layer builds capability cards from them.
        Returns copies of the lists so a caller cannot mutate the registry.
        """
        return {
            agent_type: [reg.agent for reg in regs]
            for agent_type, regs in self._registry.items()
        }

    # ------------------------------------------------------------------
    # Task Dispatch
    # ------------------------------------------------------------------

    async def dispatch(
        self,
        agent_type: str,
        payload: dict[str, Any],
        organization_id: Optional[uuid.UUID] = None,
        device_id: Optional[uuid.UUID] = None,
        scan_id: Optional[uuid.UUID] = None,
        priority: int = 5,
        timeout_seconds: Optional[int] = None,
        strict: bool = False,
    ) -> list[AgentFinding]:
        """
        Route a task to an available agent and return findings.

        `strict` propagates an agent failure instead of returning whatever it
        managed to yield first. Off by default so existing callers keep their
        behaviour; on for any caller that reports whether a scan was complete,
        because otherwise a crashed agent is indistinguishable from a clean
        result.
        """
        if len(self._active_tasks) >= self._max_parallel:
            raise AgentUnavailableError(f"Max parallel tasks ({self._max_parallel}) reached")

        reg = self.get_available_agent(agent_type)

        task = AgentTask(
            agent_type=agent_type,
            payload=payload,
            organization_id=organization_id,
            device_id=device_id,
            scan_id=scan_id,
            priority=priority,
            timeout_seconds=timeout_seconds or self._task_timeout,
        )

        reg.load += 1
        try:
            findings = await reg.agent.run(task, strict=strict)
        except Exception as exc:
            logger.error("Dispatch to %s failed: %s", agent_type, exc, exc_info=True)
            raise
        finally:
            reg.load -= 1

        return findings

    async def dispatch_parallel(
        self,
        tasks: list[dict[str, Any]],
        organization_id: Optional[uuid.UUID] = None,
    ) -> dict[str, list[AgentFinding]]:
        """
        Dispatch multiple tasks to different agent types concurrently.
        tasks: [{"agent_type": str, "payload": dict, ...}, ...]
        Returns: {agent_type: [findings]}
        """
        coroutines = []
        agent_types = []
        for t in tasks:
            agent_types.append(t["agent_type"])
            coroutines.append(
                self.dispatch(
                    agent_type=t["agent_type"],
                    payload=t.get("payload", {}),
                    organization_id=organization_id,
                    device_id=t.get("device_id"),
                    scan_id=t.get("scan_id"),
                    priority=t.get("priority", 5),
                )
            )

        results = await asyncio.gather(*coroutines, return_exceptions=True)
        return {
            agent_type: (result if not isinstance(result, Exception) else [])
            for agent_type, result in zip(agent_types, results)
        }

    # ------------------------------------------------------------------
    # LLM Orchestration
    # ------------------------------------------------------------------

    async def explain_finding_via_llm(self, finding_context: dict[str, Any]) -> Optional[str]:
        """Route a finding explanation request through PromptPurify → LLM."""
        prompt = (
            f"Explain this security finding:\n{finding_context.get('title')}\n"
            f"{finding_context.get('description')}"
        )
        analysis = await self._prompt_purify.analyze(prompt, finding_context)
        if analysis.is_blocked:
            logger.warning("LLM explanation blocked by PromptPurify for finding analysis")
            return None

        try:
            response = await self._llm.explain_finding(finding_context)
            return response.content
        except Exception as exc:
            logger.error("LLM explanation failed: %s", exc)
            return None

    async def generate_executive_report_via_llm(
        self, report_context: dict[str, Any]
    ) -> Optional[str]:
        prompt = f"Generate executive report for: {report_context.get('org_name')}"
        analysis = await self._prompt_purify.analyze(prompt, report_context)
        if analysis.is_blocked:
            return None
        try:
            response = await self._llm.generate_executive_report(report_context)
            return response.content
        except Exception as exc:
            logger.error("Executive report LLM call failed: %s", exc)
            return None

    # ------------------------------------------------------------------
    # Health Monitor
    # ------------------------------------------------------------------

    async def _health_monitor_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._health_check_interval)
            for agent_type, registrations in self._registry.items():
                for reg in registrations:
                    try:
                        health = await asyncio.wait_for(
                            reg.agent.health_check(), timeout=10.0
                        )
                        reg.is_healthy = health.get("healthy", True)
                    except Exception as exc:
                        reg.is_healthy = False
                        logger.warning(
                            "Health check failed for %s: %s", agent_type, exc
                        )

    # ------------------------------------------------------------------
    # Event Handlers
    # ------------------------------------------------------------------

    async def _handle_heartbeat(self, event: Event) -> None:
        agent_type = event.payload.get("agent_type", "")
        registrations = self._registry.get(agent_type, [])
        for reg in registrations:
            if reg.agent.agent_type == agent_type:
                reg.record_heartbeat()
                break

    async def _handle_task_event(self, event: Event) -> None:
        if event.topic == "agent.task.failed":
            logger.warning(
                "Task failure reported by %s: %s",
                event.payload.get("agent_type"),
                event.payload.get("error"),
            )

    async def _handle_new_finding(self, event: Event) -> None:
        severity = event.payload.get("severity", "")
        if severity == "critical":
            await self._event_bus.publish(
                Event(
                    topic="soc.alert.critical",
                    payload=event.payload,
                    source="supervisor",
                    priority=EventPriority.CRITICAL,
                )
            )

    @property
    def active_task_count(self) -> int:
        return sum(
            reg.load
            for regs in self._registry.values()
            for reg in regs
        )

    @property
    def stats(self) -> dict[str, Any]:
        return {
            "registered_agent_types": list(self._registry.keys()),
            "active_tasks": self.active_task_count,
            "max_parallel": self._max_parallel,
            "event_bus_stats": self._event_bus.stats,
        }


_supervisor: Optional[Supervisor] = None


def get_supervisor() -> Supervisor:
    global _supervisor
    if _supervisor is None:
        _supervisor = Supervisor()
    return _supervisor

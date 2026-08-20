from __future__ import annotations

import logging
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.cost.pricing import ModelPricing, get_pricing, micros_to_usd
from app.observability.context import current_context
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)


@dataclass
class LLMUsage:
    """
    One model invocation, priced.

    Constructed by `CostMeter.record` so the pricing lookup and the correlation
    capture happen in exactly one place — a usage record assembled by hand at a
    call site is the one that ends up with no correlation id, which makes it
    unattributable later.
    """

    model: str
    provider: str
    operation: str
    prompt_tokens: int
    completion_tokens: int
    cost_micro_usd: int
    is_estimated_cost: bool
    latency_ms: int
    outcome: str = "success"
    error_code: Optional[str] = None
    organization_id: Optional[uuid.UUID] = None
    user_id: Optional[uuid.UUID] = None
    correlation_id: Optional[str] = None
    request_id: Optional[str] = None
    chat_session_id: Optional[uuid.UUID] = None
    workflow_id: Optional[uuid.UUID] = None
    agent_type: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def cost_usd(self) -> float:
        return float(micros_to_usd(self.cost_micro_usd))

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "provider": self.provider,
            "operation": self.operation,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_micro_usd": self.cost_micro_usd,
            "cost_usd": self.cost_usd,
            "is_estimated_cost": self.is_estimated_cost,
            "latency_ms": self.latency_ms,
            "outcome": self.outcome,
            "error_code": self.error_code,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "user_id": str(self.user_id) if self.user_id else None,
            "correlation_id": self.correlation_id,
            "agent_type": self.agent_type,
            "occurred_at": self.occurred_at.isoformat(),
        }


@dataclass
class _RollingTotals:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_micro_usd: int = 0
    errors: int = 0


class CostMeter:
    """
    Process-local accounting for model spend.

    Exists because the LLM client has no database session and should not
    acquire one: opening a transaction inside a completion call would couple
    every model invocation to database availability, so an unreachable
    database would stop the assistant from answering rather than merely from
    billing.

    So the meter does two things immediately and synchronously — update the
    metrics, and hold the record in a bounded queue — and leaves durable
    persistence to `CostTracker`, which drains the queue where a session
    exists. If the queue overflows because nothing is draining it, the oldest
    records are dropped and the loss is counted rather than hidden: an
    incomplete cost report that says so is usable, one that silently omits
    rows is not.
    """

    def __init__(self, max_pending: int = 10_000) -> None:
        self._pending: deque[LLMUsage] = deque(maxlen=max_pending)
        self._lock = threading.Lock()
        self._totals = _RollingTotals()
        self._by_operation: dict[str, _RollingTotals] = {}
        self._dropped = 0
        self._instruments = get_instruments()

    def record(
        self,
        model: str,
        operation: str,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: int,
        provider: str = "groq",
        outcome: str = "success",
        error_code: Optional[str] = None,
        organization_id: Optional[uuid.UUID] = None,
        user_id: Optional[uuid.UUID] = None,
        chat_session_id: Optional[uuid.UUID] = None,
        workflow_id: Optional[uuid.UUID] = None,
        agent_type: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> LLMUsage:
        """
        Price and record one invocation.

        Correlation identifiers are read from the ambient observability
        context when the caller does not supply them, which is what lets a
        cost be traced to the request that caused it without every call site
        having to thread them through.
        """
        pricing: ModelPricing = get_pricing(model, provider)
        cost_micros = pricing.cost_micros(prompt_tokens, completion_tokens)
        context = current_context()

        usage = LLMUsage(
            model=model,
            provider=pricing.provider or provider,
            operation=operation,
            prompt_tokens=max(0, prompt_tokens),
            completion_tokens=max(0, completion_tokens),
            cost_micro_usd=cost_micros,
            is_estimated_cost=pricing.is_estimate,
            latency_ms=max(0, latency_ms),
            outcome=outcome,
            error_code=error_code,
            organization_id=organization_id or _as_uuid(context.organization_id),
            user_id=user_id or _as_uuid(context.user_id),
            correlation_id=context.correlation_id,
            request_id=context.request_id,
            chat_session_id=chat_session_id,
            workflow_id=workflow_id or _as_uuid(context.workflow_id),
            agent_type=agent_type or context.component,
            metadata=metadata or {},
        )

        self._update_metrics(usage)

        with self._lock:
            if len(self._pending) == self._pending.maxlen:
                self._dropped += 1
                if self._dropped % 100 == 1:
                    logger.error(
                        "Cost meter queue is full (%d records); %d usage records have "
                        "been dropped without being persisted.",
                        self._pending.maxlen,
                        self._dropped,
                    )
            self._pending.append(usage)

            self._totals.calls += 1
            self._totals.prompt_tokens += usage.prompt_tokens
            self._totals.completion_tokens += usage.completion_tokens
            self._totals.cost_micro_usd += usage.cost_micro_usd
            if outcome != "success":
                self._totals.errors += 1

            per_operation = self._by_operation.setdefault(operation, _RollingTotals())
            per_operation.calls += 1
            per_operation.prompt_tokens += usage.prompt_tokens
            per_operation.completion_tokens += usage.completion_tokens
            per_operation.cost_micro_usd += usage.cost_micro_usd
            if outcome != "success":
                per_operation.errors += 1

        return usage

    def _update_metrics(self, usage: LLMUsage) -> None:
        instruments = self._instruments
        try:
            instruments.llm_calls.inc(
                provider=usage.provider, model=usage.model, outcome=usage.outcome
            )
            if usage.latency_ms:
                instruments.llm_latency_ms.observe(
                    usage.latency_ms, provider=usage.provider, model=usage.model
                )
            if usage.prompt_tokens:
                instruments.llm_tokens.inc(
                    usage.prompt_tokens, model=usage.model, direction="prompt"
                )
            if usage.completion_tokens:
                instruments.llm_tokens.inc(
                    usage.completion_tokens, model=usage.model, direction="completion"
                )
            if usage.cost_micro_usd:
                instruments.llm_cost_micros.inc(
                    usage.cost_micro_usd, model=usage.model, operation=usage.operation
                )
        except Exception as exc:  # pragma: no cover - instrumentation is never fatal
            logger.debug("Cost metric update failed: %s", exc)

    def drain(self, limit: Optional[int] = None) -> list[LLMUsage]:
        """
        Remove and return queued records for persistence.

        Records are removed rather than copied, so a caller that takes them is
        responsible for writing them. `CostTracker` re-queues on failure so a
        transient database error does not lose the batch.
        """
        drained: list[LLMUsage] = []
        with self._lock:
            count = len(self._pending) if limit is None else min(limit, len(self._pending))
            for _ in range(count):
                drained.append(self._pending.popleft())
        return drained

    def requeue(self, records: list[LLMUsage]) -> None:
        """Return undrained records to the front of the queue after a failure."""
        with self._lock:
            for usage in reversed(records):
                self._pending.appendleft(usage)

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped

    def snapshot(self) -> dict[str, Any]:
        """Process-lifetime totals, for the health and cost endpoints."""
        with self._lock:
            totals = self._totals
            by_operation = {
                operation: {
                    "calls": item.calls,
                    "prompt_tokens": item.prompt_tokens,
                    "completion_tokens": item.completion_tokens,
                    "cost_usd": float(micros_to_usd(item.cost_micro_usd)),
                    "errors": item.errors,
                }
                for operation, item in sorted(self._by_operation.items())
            }
            pending = len(self._pending)
            dropped = self._dropped

        return {
            "calls": totals.calls,
            "prompt_tokens": totals.prompt_tokens,
            "completion_tokens": totals.completion_tokens,
            "total_tokens": totals.prompt_tokens + totals.completion_tokens,
            "cost_usd": float(micros_to_usd(totals.cost_micro_usd)),
            "errors": totals.errors,
            "pending_persistence": pending,
            "dropped_unpersisted": dropped,
            "by_operation": by_operation,
        }

    def reset(self) -> None:
        """Clear all state. Test-support only."""
        with self._lock:
            self._pending.clear()
            self._totals = _RollingTotals()
            self._by_operation.clear()
            self._dropped = 0


def _as_uuid(value: Optional[str]) -> Optional[uuid.UUID]:
    if not value:
        return None
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return None


_meter: Optional[CostMeter] = None
_meter_lock = threading.Lock()


def get_cost_meter() -> CostMeter:
    global _meter
    if _meter is None:
        with _meter_lock:
            if _meter is None:
                _meter = CostMeter()
    return _meter


def reset_cost_meter() -> None:
    global _meter
    with _meter_lock:
        _meter = None

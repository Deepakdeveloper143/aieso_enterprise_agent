from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Optional

from app.observability.metrics import (
    DEFAULT_DURATION_BUCKETS_MS,
    DEFAULT_SIZE_BUCKETS,
    Counter,
    Gauge,
    Histogram,
    MetricRegistry,
    get_registry,
)

# ----------------------------------------------------------------------
# Every instrument AI-ESO records, declared in one place.
#
# Defining these at the call site instead leads to the same series being
# created with slightly different names and label sets in different modules,
# which is not detectable from a dashboard — the panels simply go empty after
# a refactor. Centralizing them also keeps label cardinality reviewable:
# nothing here is labelled by user id, finding id, or IP address, because a
# metric with unbounded cardinality will eventually take the process down.
# Per-entity detail belongs in the audit log, which is built for it.
# ----------------------------------------------------------------------

_ORG_LABEL = "organization_id"


@dataclass(frozen=True)
class Instruments:
    """The instrument set, resolved once and shared."""

    # --- HTTP / edge --------------------------------------------------
    http_requests: Counter
    http_request_duration_ms: Histogram
    http_requests_in_flight: Gauge
    http_request_bytes: Histogram

    edge_rejections: Counter
    edge_rate_limit_remaining: Gauge

    # --- Authentication / authorization -------------------------------
    auth_attempts: Counter
    authz_denials: Counter

    # --- Agents -------------------------------------------------------
    agent_tasks: Counter
    agent_task_duration_ms: Histogram
    agent_findings: Counter
    agent_findings_per_task: Histogram
    agents_running: Gauge
    agent_health: Gauge

    # --- Workflow / approvals -----------------------------------------
    workflow_transitions: Counter
    workflow_stage_active: Gauge
    approval_decisions: Counter
    approval_wait_seconds: Histogram

    # --- LLM / cost ---------------------------------------------------
    llm_calls: Counter
    llm_latency_ms: Histogram
    llm_tokens: Counter
    llm_cost_micros: Counter
    llm_budget_utilization: Gauge

    # --- PromptPurify --------------------------------------------------
    prompt_purify_verdicts: Counter

    # --- Memory --------------------------------------------------------
    memory_operations: Counter
    memory_context_tokens: Histogram
    memory_summarizations: Counter

    # --- Evaluation ----------------------------------------------------
    evaluation_runs: Counter
    evaluation_score: Gauge

    # --- Event bus ------------------------------------------------------
    events_published: Counter
    event_handler_failures: Counter


def _build(registry: MetricRegistry) -> Instruments:
    return Instruments(
        # HTTP / edge
        http_requests=registry.counter(
            "aieso_http_requests_total",
            "HTTP requests handled, by method, route template, and status class.",
            ("method", "route", "status_class"),
        ),
        http_request_duration_ms=registry.histogram(
            "aieso_http_request_duration_milliseconds",
            "End-to-end HTTP request latency in milliseconds.",
            ("method", "route"),
        ),
        http_requests_in_flight=registry.gauge(
            "aieso_http_requests_in_flight",
            "HTTP requests currently being served.",
        ),
        http_request_bytes=registry.histogram(
            "aieso_http_request_bytes",
            "Declared request body size in bytes.",
            ("route",),
            buckets=DEFAULT_SIZE_BUCKETS,
        ),
        edge_rejections=registry.counter(
            "aieso_edge_rejections_total",
            "Requests refused by the edge layer before reaching a route handler.",
            ("reason",),
        ),
        edge_rate_limit_remaining=registry.gauge(
            "aieso_edge_rate_limit_remaining",
            "Tokens left in the most recently evaluated bucket, by limiter tier.",
            ("tier",),
        ),
        # Auth
        auth_attempts=registry.counter(
            "aieso_auth_attempts_total",
            "Authentication attempts, by outcome.",
            ("outcome",),
        ),
        authz_denials=registry.counter(
            "aieso_authz_denials_total",
            "Authorization denials, by the permission or rule that refused.",
            ("rule",),
        ),
        # Agents
        agent_tasks=registry.counter(
            "aieso_agent_tasks_total",
            "Agent task executions, by agent type and outcome.",
            ("agent_type", "outcome"),
        ),
        agent_task_duration_ms=registry.histogram(
            "aieso_agent_task_duration_milliseconds",
            "Agent task wall-clock duration in milliseconds.",
            ("agent_type",),
        ),
        agent_findings=registry.counter(
            "aieso_agent_findings_total",
            "Findings produced, by agent type and severity.",
            ("agent_type", "severity"),
        ),
        agent_findings_per_task=registry.histogram(
            "aieso_agent_findings_per_task",
            "Findings produced by a single agent task.",
            ("agent_type",),
            buckets=DEFAULT_SIZE_BUCKETS,
        ),
        agents_running=registry.gauge(
            "aieso_agents_running",
            "Agent tasks currently executing, by agent type.",
            ("agent_type",),
        ),
        agent_health=registry.gauge(
            "aieso_agent_healthy",
            "1 when the agent's last health check passed, 0 when it failed.",
            ("agent_type",),
        ),
        # Workflow
        workflow_transitions=registry.counter(
            "aieso_workflow_transitions_total",
            "Workflow state transitions, by source and destination stage.",
            ("from_stage", "to_stage"),
        ),
        workflow_stage_active=registry.gauge(
            "aieso_workflow_stage_active",
            "Non-terminal workflows currently resting at each stage.",
            ("stage",),
        ),
        approval_decisions=registry.counter(
            "aieso_approval_decisions_total",
            "Human approval decisions, by decision and the risk level decided.",
            ("decision", "risk_level"),
        ),
        approval_wait_seconds=registry.histogram(
            "aieso_approval_wait_seconds",
            "Time an approval request waited before a decision, in seconds.",
            ("risk_level",),
            buckets=(30, 60, 300, 900, 1_800, 3_600, 14_400, 43_200, 86_400, 259_200),
        ),
        # LLM / cost
        llm_calls=registry.counter(
            "aieso_llm_calls_total",
            "LLM completions attempted, by provider, model, and outcome.",
            ("provider", "model", "outcome"),
        ),
        llm_latency_ms=registry.histogram(
            "aieso_llm_latency_milliseconds",
            "LLM completion latency in milliseconds.",
            ("provider", "model"),
        ),
        llm_tokens=registry.counter(
            "aieso_llm_tokens_total",
            "Tokens consumed, by model and direction (prompt or completion).",
            ("model", "direction"),
        ),
        llm_cost_micros=registry.counter(
            "aieso_llm_cost_micro_usd_total",
            "Estimated LLM spend in millionths of a US dollar, by model and operation.",
            ("model", "operation"),
        ),
        llm_budget_utilization=registry.gauge(
            "aieso_llm_budget_utilization_ratio",
            "Spend against the active budget as a ratio, by budget period.",
            ("period",),
        ),
        # PromptPurify
        prompt_purify_verdicts=registry.counter(
            "aieso_prompt_purify_verdicts_total",
            "PromptPurify decisions, by risk level and whether the prompt was blocked.",
            ("risk_level", "blocked"),
        ),
        # Memory
        memory_operations=registry.counter(
            "aieso_memory_operations_total",
            "Session memory store operations, by operation and outcome.",
            ("operation", "outcome"),
        ),
        memory_context_tokens=registry.histogram(
            "aieso_memory_context_tokens",
            "Estimated token size of the working context assembled for a turn.",
            (),
            buckets=DEFAULT_SIZE_BUCKETS,
        ),
        memory_summarizations=registry.counter(
            "aieso_memory_summarizations_total",
            "Times older turns were compacted into a summary, by trigger.",
            ("trigger",),
        ),
        # Evaluation
        evaluation_runs=registry.counter(
            "aieso_evaluation_runs_total",
            "Agent evaluation runs completed, by suite and outcome.",
            ("suite", "outcome"),
        ),
        evaluation_score=registry.gauge(
            "aieso_evaluation_score",
            "Most recent evaluation score, by suite and metric.",
            ("suite", "metric"),
        ),
        # Event bus
        events_published=registry.counter(
            "aieso_events_published_total",
            "Events published to the internal bus, by topic prefix.",
            ("topic_prefix",),
        ),
        event_handler_failures=registry.counter(
            "aieso_event_handler_failures_total",
            "Event handler invocations that raised, by topic prefix.",
            ("topic_prefix",),
        ),
    )


_instruments: Optional[Instruments] = None
_lock = threading.Lock()


def get_instruments() -> Instruments:
    """
    The shared instrument set.

    Resolved lazily rather than at import so a test can reset the registry and
    rebuild without import-order surprises.
    """
    global _instruments
    if _instruments is None:
        with _lock:
            if _instruments is None:
                _instruments = _build(get_registry())
    return _instruments


def reset_instruments() -> None:
    """Drop the cached instrument set. Test-support only."""
    global _instruments
    with _lock:
        _instruments = None


def topic_prefix(topic: str) -> str:
    """
    The first two segments of an event topic.

    Event topics embed identifiers in their tail in some call sites, so using
    the whole topic as a metric label would grow the series without bound.
    Two segments keep `agent.task` distinct from `agent.heartbeat` while
    staying finite.
    """
    parts = topic.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else topic


__all__ = [
    "Instruments",
    "get_instruments",
    "reset_instruments",
    "topic_prefix",
    "DEFAULT_DURATION_BUCKETS_MS",
    "DEFAULT_SIZE_BUCKETS",
]

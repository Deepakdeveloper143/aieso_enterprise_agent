"""
AI-ESO Observability Layer.

Three concerns, deliberately separated:

- `context`  — correlation identifiers that follow a unit of work across
               middleware, services, agents, and the event bus.
- `metrics`  — a dependency-free metric registry with Prometheus exposition.
- `registry` — the metric instruments AI-ESO actually records, defined once so
               names and labels cannot drift between call sites.

Nothing here imports FastAPI or SQLAlchemy, so agents and background tasks can
be instrumented without dragging the web layer into them. The ASGI middleware
that binds context lives in `app.observability.middleware`.
"""

from app.observability.context import (
    ObservabilityContext,
    bind_context,
    clear_context,
    correlation_id,
    current_context,
    new_correlation_id,
    request_context,
    request_id,
)
from app.observability.metrics import (
    Counter,
    Gauge,
    Histogram,
    MetricError,
    MetricRegistry,
    get_registry,
)
from app.observability.registry import Instruments, get_instruments

__all__ = [
    "ObservabilityContext",
    "bind_context",
    "clear_context",
    "correlation_id",
    "current_context",
    "new_correlation_id",
    "request_context",
    "request_id",
    "Counter",
    "Gauge",
    "Histogram",
    "MetricError",
    "MetricRegistry",
    "get_registry",
    "Instruments",
    "get_instruments",
]

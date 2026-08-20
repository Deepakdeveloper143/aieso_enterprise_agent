from __future__ import annotations

import uuid
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any, Iterator, Optional

# ----------------------------------------------------------------------
# Correlation context
#
# A single security decision in AI-ESO crosses many components: an HTTP
# request enters the edge layer, the supervisor dispatches four agents
# concurrently, each publishes events, findings open a workflow, and an LLM
# call is billed against an organization. Reconstructing that afterwards from
# logs requires one identifier present on every record.
#
# ContextVars rather than a parameter threaded through every signature:
# asyncio copies the current context into each task it creates, so a value
# bound at the edge is visible inside `asyncio.gather`-ed agent runs without
# any component having to forward it. That property is what makes the
# supervisor's parallel dispatch traceable at all.
# ----------------------------------------------------------------------

_request_id: ContextVar[Optional[str]] = ContextVar("aieso_request_id", default=None)
_correlation_id: ContextVar[Optional[str]] = ContextVar("aieso_correlation_id", default=None)
_organization_id: ContextVar[Optional[str]] = ContextVar("aieso_organization_id", default=None)
_user_id: ContextVar[Optional[str]] = ContextVar("aieso_user_id", default=None)
_actor_role: ContextVar[Optional[str]] = ContextVar("aieso_actor_role", default=None)
_component: ContextVar[Optional[str]] = ContextVar("aieso_component", default=None)
_workflow_id: ContextVar[Optional[str]] = ContextVar("aieso_workflow_id", default=None)
_task_id: ContextVar[Optional[str]] = ContextVar("aieso_task_id", default=None)
_client_ip: ContextVar[Optional[str]] = ContextVar("aieso_client_ip", default=None)

_VARS: dict[str, ContextVar[Optional[str]]] = {
    "request_id": _request_id,
    "correlation_id": _correlation_id,
    "organization_id": _organization_id,
    "user_id": _user_id,
    "actor_role": _actor_role,
    "component": _component,
    "workflow_id": _workflow_id,
    "task_id": _task_id,
    "client_ip": _client_ip,
}


@dataclass(frozen=True)
class ObservabilityContext:
    """An immutable snapshot of the correlation identifiers currently bound."""

    request_id: Optional[str] = None
    correlation_id: Optional[str] = None
    organization_id: Optional[str] = None
    user_id: Optional[str] = None
    actor_role: Optional[str] = None
    component: Optional[str] = None
    workflow_id: Optional[str] = None
    task_id: Optional[str] = None
    client_ip: Optional[str] = None

    def to_dict(self, include_empty: bool = False) -> dict[str, Any]:
        """
        Render as a log/event payload.

        Empty keys are dropped by default so a log line carries only the
        identifiers that were actually known at that point, rather than a wall
        of nulls that makes the real values harder to see.
        """
        raw = {
            "request_id": self.request_id,
            "correlation_id": self.correlation_id,
            "organization_id": self.organization_id,
            "user_id": self.user_id,
            "actor_role": self.actor_role,
            "component": self.component,
            "workflow_id": self.workflow_id,
            "task_id": self.task_id,
            "client_ip": self.client_ip,
        }
        if include_empty:
            return raw
        return {key: value for key, value in raw.items() if value is not None}


def new_correlation_id() -> str:
    """A fresh correlation identifier for a unit of work with no parent."""
    return str(uuid.uuid4())


def current_context() -> ObservabilityContext:
    return ObservabilityContext(
        request_id=_request_id.get(),
        correlation_id=_correlation_id.get(),
        organization_id=_organization_id.get(),
        user_id=_user_id.get(),
        actor_role=_actor_role.get(),
        component=_component.get(),
        workflow_id=_workflow_id.get(),
        task_id=_task_id.get(),
        client_ip=_client_ip.get(),
    )


def request_id() -> Optional[str]:
    return _request_id.get()


def correlation_id() -> Optional[str]:
    return _correlation_id.get()


def organization_id() -> Optional[str]:
    return _organization_id.get()


def user_id() -> Optional[str]:
    return _user_id.get()


def bind_context(**values: Optional[Any]) -> dict[str, Token]:
    """
    Bind correlation values, returning the tokens needed to restore them.

    Only recognized keys are accepted; a typo would otherwise bind a value that
    nothing ever reads, and a correlation identifier that silently goes nowhere
    is worse than one that was never set. `None` values are skipped rather than
    clearing an existing binding, so a partial update (adding a user id once
    authentication resolves) does not erase the request id set before it.
    """
    tokens: dict[str, Token] = {}
    for key, value in values.items():
        var = _VARS.get(key)
        if var is None:
            raise KeyError(
                f"Unknown observability context key {key!r}. "
                f"Known keys: {', '.join(sorted(_VARS))}."
            )
        if value is None:
            continue
        tokens[key] = var.set(str(value))
    return tokens


def reset_context(tokens: dict[str, Token]) -> None:
    """Restore the bindings captured by a matching `bind_context` call."""
    for key, token in tokens.items():
        var = _VARS.get(key)
        if var is not None:
            try:
                var.reset(token)
            except ValueError:
                # The token was created in a different context — which happens
                # when a binding is made inside a task and reset outside it.
                # Falling back to an explicit clear keeps the value from
                # leaking into whatever runs next on this context.
                var.set(None)


def clear_context() -> None:
    """Drop every bound value. Used between unrelated units of work."""
    for var in _VARS.values():
        var.set(None)


@contextmanager
def request_context(**values: Optional[Any]) -> Iterator[ObservabilityContext]:
    """
    Bind correlation values for the duration of a block.

    A correlation id is generated when none is supplied or already bound, so
    every unit of work is traceable even if the caller did not think to
    provide one.
    """
    if not values.get("correlation_id") and _correlation_id.get() is None:
        values = {**values, "correlation_id": new_correlation_id()}
    tokens = bind_context(**values)
    try:
        yield current_context()
    finally:
        reset_context(tokens)


def structlog_context_processor(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """
    structlog processor that merges the bound context into every log record.

    Registered in the application's logging configuration so no call site has
    to remember to pass a correlation id. Values already present on the event
    win: an explicit argument at the call site is more specific than ambient
    context.
    """
    for key, value in current_context().to_dict().items():
        event_dict.setdefault(key, value)
    return event_dict

from __future__ import annotations

import logging
import re
import time
import uuid
from typing import Callable, Optional

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.observability.context import (
    bind_context,
    current_context,
    new_correlation_id,
    reset_context,
)
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Header a caller may set to join an existing trace — a desktop client that
# already opened a correlation id for a user action, or an upstream proxy.
CORRELATION_HEADER = "X-Correlation-ID"
REQUEST_ID_HEADER = "X-Request-ID"

# A correlation id arrives from outside the trust boundary, so it is treated as
# untrusted input: it lands in log records and metric-adjacent context, and an
# unbounded value would let a caller inject newlines into the log stream or
# balloon record size. Anything that does not match is replaced.
_SAFE_CORRELATION = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_SEGMENT = re.compile(r"^\d+$")
_LONG_HEX_SEGMENT = re.compile(r"^[0-9a-fA-F]{16,}$")


def sanitize_correlation_id(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    candidate = raw.strip()
    return candidate if _SAFE_CORRELATION.match(candidate) else None


def route_template(request: Request) -> str:
    """
    A low-cardinality label for the path.

    The matched route's path template is used when routing has resolved one.
    Otherwise — a 404, or a rejection that happened before routing — the raw
    path is normalized by replacing identifier-looking segments, so a scan of
    random URLs cannot create one metric series per probe.
    """
    route = request.scope.get("route")
    path_format = getattr(route, "path_format", None) or getattr(route, "path", None)
    if isinstance(path_format, str) and path_format:
        return path_format

    segments = request.url.path.split("/")
    normalized = [
        ":id"
        if (
            _UUID_SEGMENT.match(segment)
            or _NUMERIC_SEGMENT.match(segment)
            or _LONG_HEX_SEGMENT.match(segment)
        )
        else segment
        for segment in segments
    ]
    return "/".join(normalized) or "/"


def _status_class(status_code: int) -> str:
    return f"{status_code // 100}xx"


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """
    Binds correlation context and records HTTP metrics.

    Installed outermost so the identifiers it binds are available to every
    other middleware and to every handler, including the exception handlers
    that run when a request fails — a failed request is exactly the one whose
    correlation id someone needs.
    """

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)
        self._instruments = get_instruments()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        instruments = self._instruments

        request_id = str(uuid.uuid4())
        correlation = (
            sanitize_correlation_id(request.headers.get(CORRELATION_HEADER))
            or new_correlation_id()
        )
        resolved_ip = client_ip(request)

        tokens = bind_context(
            request_id=request_id,
            correlation_id=correlation,
            client_ip=resolved_ip,
            component="http",
        )

        # Mirrored onto request.state because the existing audit middleware and
        # several endpoints read them from there. Two sources of the same value
        # is a smell, but changing every reader is a wider change than this
        # layer should make on its own.
        request.state.request_id = request_id
        request.state.correlation_id = correlation
        request.state.client_ip = resolved_ip

        content_length = request.headers.get("content-length")
        started = time.perf_counter()
        status_code = 500
        response: Optional[Response] = None

        try:
            with instruments.http_requests_in_flight.tracking():
                response = await call_next(request)
                status_code = response.status_code
                return response
        except Exception:
            # The metric is recorded in `finally`, but the status has to be set
            # here: an exception escaping the stack becomes a 500 downstream,
            # and without this the sample would be attributed to whatever the
            # initializer happened to be.
            status_code = 500
            raise
        finally:
            duration_ms = (time.perf_counter() - started) * 1000.0
            route = route_template(request)

            try:
                instruments.http_requests.inc(
                    method=request.method,
                    route=route,
                    status_class=_status_class(status_code),
                )
                instruments.http_request_duration_ms.observe(
                    duration_ms, method=request.method, route=route
                )
                if content_length is not None:
                    try:
                        instruments.http_request_bytes.observe(
                            float(content_length), route=route
                        )
                    except ValueError:
                        pass
            except Exception as exc:  # pragma: no cover - instrumentation must not break traffic
                logger.debug("Metric recording failed for %s: %s", route, exc)

            if response is not None:
                response.headers[REQUEST_ID_HEADER] = request_id
                response.headers[CORRELATION_HEADER] = correlation
                response.headers["X-Duration-MS"] = f"{duration_ms:.2f}"

            reset_context(tokens)


def bind_authenticated_context(
    organization_id: Optional[object] = None,
    user_id: Optional[object] = None,
    actor_role: Optional[str] = None,
) -> None:
    """
    Add identity to the already-bound request context.

    Called once authentication resolves, which is necessarily after the
    middleware ran — the token has not been decoded at that point. The tokens
    are intentionally discarded: the values should live for the rest of the
    request, and the middleware's own reset clears them when it ends.
    """
    bind_context(
        organization_id=organization_id,
        user_id=user_id,
        actor_role=actor_role,
    )


def client_ip(request: Request) -> str:
    """
    The caller's address.

    X-Forwarded-For is honoured because AI-ESO is expected to run behind a
    reverse proxy, where the socket address is the proxy's. The leftmost entry
    is used, which is the standard convention but is also client-controlled —
    so this value is suitable for logging and rate limiting, and is not
    treated as an authentication signal anywhere.
    """
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first[:45]
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()[:45]
    if request.client:
        return request.client.host
    return "unknown"


def log_context() -> dict[str, object]:
    """The bound context as keyword arguments for a structured log call."""
    return current_context().to_dict()

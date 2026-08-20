from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user, require_permission
from app.config import get_settings
from app.core.permissions import Permission
from app.cost.meter import get_cost_meter
from app.database import get_db
from app.edge.rate_limit import get_rate_limiter
from app.observability.context import current_context
from app.observability.metrics import get_registry

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/observability", tags=["observability"])
settings = get_settings()

# Prometheus expects this exact content type; a scraper handed text/plain
# without the version parameter falls back to a legacy parser.
_PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


async def _optional_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(
        HTTPBearer(auto_error=False)
    ),
    db: AsyncSession = Depends(get_db),
) -> Optional[CurrentUser]:
    """
    Resolve the caller when a token is present, without demanding one.

    Used only by the scrape endpoint, which has two supported postures:
    authenticated (the default) and open to a scraper already inside the trust
    boundary. A hard dependency on `get_current_user` cannot express the
    second, and duplicating its logic here would mean a future change to token
    validation silently missing this route — so it is delegated.
    """
    if credentials is None:
        return None
    return await get_current_user(request=request, credentials=credentials, db=db)


@router.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics(
    user: Optional[CurrentUser] = Depends(_optional_user),
) -> PlainTextResponse:
    """
    The Prometheus exposition document for this process.

    Authenticated by default. The exposition names internal routes, agent
    types, error rates, and spend — a usable map of the deployment and where
    it is weak. Anonymous access exists for scrapers inside the trust
    boundary, but it has to be enabled deliberately rather than being the
    default nobody noticed.
    """
    if not settings.metrics_enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Metrics are disabled."
        )

    if settings.metrics_require_auth:
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to scrape metrics.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not user.has(Permission.METRICS_READ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Your role '{user.role}' does not grant "
                    f"'{Permission.METRICS_READ.value}'."
                ),
            )

    return PlainTextResponse(
        content=get_registry().render_prometheus(),
        media_type=_PROMETHEUS_CONTENT_TYPE,
    )


@router.get("/metrics.json")
async def metrics_snapshot(
    user: CurrentUser = Depends(require_permission(Permission.METRICS_READ)),
) -> dict[str, Any]:
    """
    The same instruments as JSON, for the desktop dashboard.

    Separate from the Prometheus route because the dashboard should not have to
    parse an exposition format, and because this one is always authenticated
    regardless of how the scrape endpoint is configured.
    """
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "metrics": get_registry().snapshot(),
    }


@router.get("/health")
async def observability_health() -> dict[str, Any]:
    """
    Whether the supporting layers are keeping up.

    Deliberately unauthenticated and deliberately thin: it reports the health
    of the instrumentation itself — is cost accounting falling behind, is the
    rate limiter degraded — without disclosing any measurement.
    """
    meter = get_cost_meter()
    limiter = get_rate_limiter()
    backend = limiter.backend

    pending = meter.pending_count
    dropped = meter.dropped_count
    rate_limit_degraded = bool(getattr(backend, "is_degraded", False))

    # Degraded rather than unhealthy: none of these stop the platform doing its
    # job. They stop it *reporting accurately*, which needs attention without
    # taking the process out of a load balancer.
    degraded = dropped > 0 or pending > 1_000 or rate_limit_degraded

    return {
        "status": "degraded" if degraded else "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "layers": {
            "metrics": {"enabled": settings.metrics_enabled},
            "cost_tracking": {
                "enabled": settings.cost_tracking_enabled,
                "pending_persistence": pending,
                "dropped_unpersisted": dropped,
            },
            "edge": {
                "enabled": settings.edge_security_enabled,
                "rate_limit_backend": type(backend).__name__,
                "rate_limit_degraded": rate_limit_degraded,
            },
            "memory": {"enabled": settings.memory_enabled},
            "evaluation": {"enabled": settings.evaluation_enabled},
        },
    }


@router.get("/context")
async def correlation_context(
    user: CurrentUser = Depends(require_permission(Permission.METRICS_READ)),
) -> dict[str, Any]:
    """
    The correlation identifiers bound to this request.

    A diagnostic for confirming that context propagation is wired correctly —
    if this returns an empty object, the middleware is not installed and every
    log line in the deployment is missing its correlation id.
    """
    return {"context": current_context().to_dict(include_empty=True)}

from __future__ import annotations

import logging
import platform
import sys
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])
settings = get_settings()


def _describe_failure(exc: Exception) -> str:
    """
    A category a monitor can act on, without the detail an attacker can use.

    These endpoints are unauthenticated by design — a probe must work before
    anyone can sign in. A raw exception string here can carry the database
    host, the port, and occasionally the user, so the detail goes to the log
    (which is behind the trust boundary) and the caller gets the class of
    failure.
    """
    name = type(exc).__name__
    message = str(exc).lower()
    if "getaddrinfo" in message or "name or service" in message:
        return "unreachable: host could not be resolved"
    if "refused" in message:
        return "unreachable: connection refused"
    if "timeout" in message or "timed out" in message:
        return "unreachable: connection timed out"
    if "password" in message or "authentication" in message:
        return "rejected: the database refused these credentials"
    return f"unavailable ({name})"


@router.get("/health/live")
async def liveness() -> dict:
    """Kubernetes-style liveness probe. Always returns 200 if process is running."""
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/health")
async def health(
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Detailed health check including database connectivity,
    supervisor status, and agent registry.
    """
    checks: dict[str, str] = {}

    # Database
    try:
        await db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        logger.error("Health check: database unreachable: %s", exc)
        checks["database"] = _describe_failure(exc)

    # Supervisor
    try:
        sup_stats = supervisor.stats
        checks["supervisor"] = "ok"
    except Exception as exc:
        logger.error("Health check: supervisor unavailable: %s", exc)
        sup_stats = {}
        checks["supervisor"] = _describe_failure(exc)

    overall = "ok" if all(v == "ok" for v in checks.values()) else "degraded"

    return {
        "status": overall,
        "version": settings.app_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "python": sys.version,
        "platform": platform.system(),
        "checks": checks,
        "supervisor": sup_stats,
    }

@router.get("/health/ready")
async def readiness(
    response: Response,
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """
    Whether this instance can serve traffic.

    Distinct from `/health/live` in the way that matters to an orchestrator:
    liveness answers "is the process alive" and a false negative gets the
    container killed, while readiness answers "should requests be routed here"
    and a false positive sends traffic to an instance that cannot answer.

    So this returns **503** when a dependency is down. A load balancer reading
    only the status code has to be able to act on it — returning 200 with a
    "not ready" body would keep traffic flowing to an instance that cannot
    serve it.

    Requires the database *and* at least one registered agent: an instance with
    an empty registry can authenticate a user and then fail every scan they
    ask for, which is worse than not being routed to at all.
    """
    checks: dict[str, str] = {}

    try:
        await db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        logger.error("Readiness: database unreachable: %s", exc)
        checks["database"] = _describe_failure(exc)

    try:
        registered = sum(len(v) for v in supervisor.list_agents().values())
        checks["agents"] = "ok" if registered else "no agents registered"
    except Exception as exc:
        logger.error("Readiness: supervisor unavailable: %s", exc)
        registered = 0
        checks["agents"] = _describe_failure(exc)

    ready = all(value == "ok" for value in checks.values())
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": "ready" if ready else "not_ready",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "agents_registered": registered,
    }

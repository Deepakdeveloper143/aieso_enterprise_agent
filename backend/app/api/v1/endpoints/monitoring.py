from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission
from app.core.permissions import Permission, has_permission
from app.core.security import TokenError, TokenType, decode_token
from app.database import get_db, get_session_factory
from app.management.fleet import FleetService
from app.models.management import EndpointEvent
from app.models.user import User
from app.monitoring.hub import (
    MonitoringHub,
    Subscriber,
    get_monitoring_hub,
    heartbeat_envelope,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/monitoring", tags=["monitoring"])

# Sent when the stream has been idle. A WebSocket carrying no traffic is
# indistinguishable from one whose TCP connection died silently — routine
# behind a proxy with an idle timeout — so the client uses the absence of these
# to decide when to reconnect.
_IDLE_PING_SECONDS = 25

# A hard ceiling on connection lifetime. Long-lived sockets outlive the
# authorization that opened them: a user demoted or deactivated an hour ago
# would otherwise keep receiving their old organization's live fleet until they
# chose to disconnect. Reconnecting re-runs the full check.
_MAX_CONNECTION_SECONDS = 3_600


@router.get("/snapshot")
async def snapshot(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    The current fleet state.

    A console loads this once and then follows the stream. The stream carries
    no history by design — everything on it is already durably recorded, so a
    client that missed frames re-reads this rather than replaying a backlog of
    events that have since been superseded.
    """
    fleet = FleetService(db)
    summary = await fleet.summary(user.organization_id)
    devices = await fleet.list_devices(user.organization_id, limit=200)

    recent = (
        await db.execute(
            select(EndpointEvent)
            .where(
                EndpointEvent.organization_id == user.organization_id,
                EndpointEvent.severity.in_(("critical", "high")),
            )
            .order_by(EndpointEvent.last_seen_at.desc())
            .limit(50)
        )
    ).scalars().all()

    hub = get_monitoring_hub()
    return {
        "summary": summary.to_dict(),
        "devices": devices["devices"],
        "device_total": devices["total"],
        "recent_alerts": [
            {
                "id": str(event.id),
                "device_id": str(event.device_id),
                "event_type": event.event_type,
                "severity": event.severity,
                "title": event.title,
                "occurrence_count": event.occurrence_count,
                "last_seen_at": event.last_seen_at.isoformat()
                if event.last_seen_at
                else None,
            }
            for event in recent
        ],
        "stream": {
            "connected_subscribers": await hub.subscriber_count(user.organization_id),
            "idle_ping_seconds": _IDLE_PING_SECONDS,
            "max_connection_seconds": _MAX_CONNECTION_SECONDS,
        },
    }


async def _authorize_socket(token: Optional[str]) -> Optional[tuple[User, str]]:
    """
    Resolve the user behind a WebSocket connection.

    The token arrives as a query parameter because browsers cannot set headers
    on a WebSocket handshake. That is a real weakness — query strings reach
    access logs and proxy logs in a way Authorization headers do not — so it is
    mitigated rather than ignored: the token is short-lived, it is verified
    exactly like an HTTP one, and the account is re-read from the database so a
    deactivated user cannot open a stream with a token minted before it.
    """
    if not token:
        return None
    try:
        claims = decode_token(token, TokenType.ACCESS)
    except TokenError as exc:
        logger.info("WebSocket rejected: %s", exc.message)
        return None

    async with get_session_factory()() as session:
        user = (
            await session.execute(select(User).where(User.id == claims.user_id))
        ).scalar_one_or_none()

        if user is None or not user.is_active:
            return None
        # The database is authoritative, not the token. A demotion or an
        # organization move between issuing and connecting must take effect.
        if user.role != claims.role or user.organization_id != claims.organization_id:
            logger.warning(
                "WebSocket rejected for user %s: token claims are stale.", user.id
            )
            return None
        if not has_permission(user.role, Permission.AGENT_READ):
            return None

        return user, user.role


@router.websocket("/stream")
async def monitoring_stream(
    websocket: WebSocket,
    token: Annotated[Optional[str], Query(max_length=4096)] = None,
    devices: Annotated[Optional[str], Query(max_length=8192)] = None,
    min_severity: Annotated[str, Query(max_length=20)] = "informational",
) -> None:
    """
    The live fleet stream.

    Read-only in both directions that matter: the socket carries events out,
    and nothing a client sends over it can cause anything to happen. Commands
    go through the authenticated HTTP API, where the permission checks, the
    approval gate, and the audit trail already live — accepting them here would
    be a second, thinner control path to the same actions.
    """
    authorized = await _authorize_socket(token)
    if authorized is None:
        # Closed before accepting, so an unauthorized caller never establishes
        # a session at all.
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    user, role = authorized
    await websocket.accept()

    hub: MonitoringHub = get_monitoring_hub()
    subscriber: Optional[Subscriber] = None

    try:
        subscriber = await hub.subscribe(
            organization_id=user.organization_id,
            user_id=user.id,
            role=role,
            device_ids=_parse_device_filter(devices),
            min_severity=min_severity,
        )

        await websocket.send_json(
            {
                "topic": "monitor.connected",
                "payload": {
                    "subscriber_id": subscriber.subscriber_id,
                    "organization_id": str(user.organization_id),
                    "min_severity": subscriber.min_severity,
                    "idle_ping_seconds": _IDLE_PING_SECONDS,
                    "max_connection_seconds": _MAX_CONNECTION_SECONDS,
                },
            }
        )

        # Reads are drained concurrently and discarded. A client that never
        # reads is one thing; a client that sends and is never read is another
        # — its frames accumulate in the transport buffer until the connection
        # stalls. Draining also surfaces a disconnect promptly on an idle
        # stream, where no write would otherwise fail to reveal it.
        reader = asyncio.create_task(_drain(websocket))
        deadline = asyncio.get_running_loop().time() + _MAX_CONNECTION_SECONDS

        try:
            while True:
                if asyncio.get_running_loop().time() >= deadline:
                    await websocket.send_json(
                        {
                            "topic": "monitor.reconnect",
                            "payload": {
                                "reason": "The connection reached its maximum lifetime.",
                            },
                        }
                    )
                    break
                if reader.done():
                    break

                try:
                    message = await asyncio.wait_for(
                        subscriber.queue.get(), timeout=_IDLE_PING_SECONDS
                    )
                except asyncio.TimeoutError:
                    await websocket.send_text(
                        heartbeat_envelope(user.organization_id).serialize()
                    )
                    continue

                await websocket.send_text(message)
        finally:
            reader.cancel()
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass

    except WebSocketDisconnect:
        logger.debug("Monitoring stream closed by the client.")
    except Exception as exc:  # pragma: no cover - transport failures vary
        logger.warning("Monitoring stream ended with an error: %s", exc)
    finally:
        if subscriber is not None:
            await hub.unsubscribe(subscriber.subscriber_id)
        try:
            await websocket.close()
        except Exception:
            # Already closed by the peer — nothing useful left to do.
            pass


async def _drain(websocket: WebSocket) -> None:
    """
    Consume and discard whatever the client sends.

    Deliberately does nothing with the content. This socket is an output
    channel; treating an inbound frame as a command would create a second
    control path that bypasses the HTTP API's permission checks and audit
    trail.
    """
    while True:
        await websocket.receive_text()


def _parse_device_filter(raw: Optional[str]) -> Optional[frozenset[uuid.UUID]]:
    """
    Narrow the stream to specific devices.

    A convenience for a console showing one machine, and *not* a security
    control — the tenant boundary is enforced by the hub from the authenticated
    session, so an unparseable or hostile value here can only ever reduce what
    a subscriber sees, never widen it.
    """
    if not raw:
        return None
    parsed: set[uuid.UUID] = set()
    for candidate in raw.split(",")[:500]:
        try:
            parsed.add(uuid.UUID(candidate.strip()))
        except ValueError:
            continue
    return frozenset(parsed) or None


@router.get("/stream/stats")
async def stream_stats(
    user: CurrentUser = Depends(require_permission(Permission.METRICS_READ)),
) -> dict[str, Any]:
    """Connection counts for the live stream, for operational diagnosis."""
    hub = get_monitoring_hub()
    return {
        "organization_subscribers": await hub.subscriber_count(user.organization_id),
        **hub.stats,
    }

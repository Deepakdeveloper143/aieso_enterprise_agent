from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Per-subscriber queue depth. A console that stops reading — a laptop that
# slept, a tab throttled by the browser — must not make the publisher wait. The
# queue absorbs a burst; past this the subscriber is dropped rather than
# allowed to stall the fan-out for everyone else.
_SUBSCRIBER_QUEUE_SIZE = 256

# A subscriber that has fallen this far behind is disconnected. The console
# reconnects and re-fetches a snapshot, which is both cheaper and more correct
# than replaying a backlog of stale live events.
_SLOW_SUBSCRIBER_DROPS = 32

_HEARTBEAT_TOPIC = "monitor.ping"


@dataclass
class Subscriber:
    """
    One connected console.

    `organization_id` is the tenant boundary and is set from the authenticated
    session, never from anything the client sends. It is the only thing
    standing between a manager and another company's live fleet.
    """

    subscriber_id: str
    organization_id: uuid.UUID
    user_id: uuid.UUID
    role: str
    queue: asyncio.Queue[str] = field(
        default_factory=lambda: asyncio.Queue(maxsize=_SUBSCRIBER_QUEUE_SIZE)
    )
    device_ids: Optional[frozenset[uuid.UUID]] = None
    min_severity: str = "informational"
    connected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    dropped: int = 0

    def wants(self, envelope: "Envelope") -> bool:
        """Whether this subscriber has asked for this event."""
        if envelope.organization_id != self.organization_id:
            return False
        if self.device_ids is not None and envelope.device_id is not None:
            if envelope.device_id not in self.device_ids:
                return False
        return _severity_rank(envelope.severity) >= _severity_rank(self.min_severity)


@dataclass(frozen=True)
class Envelope:
    """One event on the live stream."""

    topic: str
    organization_id: uuid.UUID
    payload: dict[str, Any]
    severity: str = "informational"
    device_id: Optional[uuid.UUID] = None
    correlation_id: Optional[str] = None
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def serialize(self) -> str:
        return json.dumps(
            {
                "topic": self.topic,
                "severity": self.severity,
                "device_id": str(self.device_id) if self.device_id else None,
                "correlation_id": self.correlation_id,
                "occurred_at": self.occurred_at.isoformat(),
                "payload": self.payload,
            },
            default=str,
        )


_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


def _severity_rank(value: str) -> int:
    try:
        return _SEVERITY_ORDER.index((value or "informational").lower())
    except ValueError:
        return 0


class MonitoringHub:
    """
    Fan-out for the live monitoring stream.

    Deliberately not a message broker. Live monitoring is a *view* — if a
    console misses an event because it was disconnected, the answer is to
    reconnect and re-read the current state, not to replay history. Everything
    on this stream is already durably recorded in the database; the stream only
    makes it timely.

    That framing is what allows the two properties that matter under load:
    publishing never blocks on a slow reader, and a subscriber that cannot keep
    up is dropped rather than buffered indefinitely.
    """

    def __init__(self) -> None:
        self._subscribers: dict[str, Subscriber] = {}
        self._by_organization: dict[uuid.UUID, set[str]] = {}
        self._lock = asyncio.Lock()
        self._published = 0
        self._dropped = 0
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Subscription
    # ------------------------------------------------------------------

    async def subscribe(
        self,
        organization_id: uuid.UUID,
        user_id: uuid.UUID,
        role: str,
        device_ids: Optional[frozenset[uuid.UUID]] = None,
        min_severity: str = "informational",
    ) -> Subscriber:
        subscriber = Subscriber(
            subscriber_id=str(uuid.uuid4()),
            organization_id=organization_id,
            user_id=user_id,
            role=role,
            device_ids=device_ids,
            min_severity=min_severity,
        )
        async with self._lock:
            self._subscribers[subscriber.subscriber_id] = subscriber
            self._by_organization.setdefault(organization_id, set()).add(
                subscriber.subscriber_id
            )

        logger.info(
            "Monitoring subscriber %s connected (org=%s, user=%s).",
            subscriber.subscriber_id[:8],
            organization_id,
            user_id,
        )
        return subscriber

    async def unsubscribe(self, subscriber_id: str) -> None:
        async with self._lock:
            subscriber = self._subscribers.pop(subscriber_id, None)
            if subscriber is None:
                return
            peers = self._by_organization.get(subscriber.organization_id)
            if peers is not None:
                peers.discard(subscriber_id)
                if not peers:
                    self._by_organization.pop(subscriber.organization_id, None)

        logger.info(
            "Monitoring subscriber %s disconnected after %s (dropped %d).",
            subscriber_id[:8],
            datetime.now(timezone.utc) - subscriber.connected_at,
            subscriber.dropped,
        )

    # ------------------------------------------------------------------
    # Publishing
    # ------------------------------------------------------------------

    async def publish(self, envelope: Envelope) -> int:
        """
        Deliver an event to every interested subscriber in its organization.

        Only that organization's subscribers are even considered — the lookup
        is keyed by tenant, so a bug in the per-subscriber filter cannot leak
        across tenants, only within one.

        Returns the number of subscribers the event reached.
        """
        async with self._lock:
            candidate_ids = list(self._by_organization.get(envelope.organization_id, ()))
            candidates = [
                self._subscribers[sid]
                for sid in candidate_ids
                if sid in self._subscribers
            ]

        if not candidates:
            return 0

        message = envelope.serialize()
        delivered = 0
        to_drop: list[str] = []

        for subscriber in candidates:
            if not subscriber.wants(envelope):
                continue
            try:
                subscriber.queue.put_nowait(message)
                delivered += 1
            except asyncio.QueueFull:
                subscriber.dropped += 1
                self._dropped += 1
                if subscriber.dropped >= _SLOW_SUBSCRIBER_DROPS:
                    to_drop.append(subscriber.subscriber_id)

        for subscriber_id in to_drop:
            logger.warning(
                "Dropping monitoring subscriber %s: fell too far behind.",
                subscriber_id[:8],
            )
            await self.unsubscribe(subscriber_id)

        self._published += 1
        return delivered

    async def publish_many(self, envelopes: list[Envelope]) -> int:
        total = 0
        for envelope in envelopes:
            total += await self.publish(envelope)
        return total

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    async def subscriber_count(
        self, organization_id: Optional[uuid.UUID] = None
    ) -> int:
        async with self._lock:
            if organization_id is None:
                return len(self._subscribers)
            return len(self._by_organization.get(organization_id, ()))

    @property
    def stats(self) -> dict[str, int]:
        return {
            "subscribers": len(self._subscribers),
            "organizations": len(self._by_organization),
            "published": self._published,
            "dropped": self._dropped,
        }

    async def close(self) -> None:
        """Drop every subscriber. Used at shutdown."""
        async with self._lock:
            subscriber_ids = list(self._subscribers)
        for subscriber_id in subscriber_ids:
            await self.unsubscribe(subscriber_id)


_hub: Optional[MonitoringHub] = None


def get_monitoring_hub() -> MonitoringHub:
    global _hub
    if _hub is None:
        _hub = MonitoringHub()
    return _hub


def reset_monitoring_hub() -> None:
    """Test-support only."""
    global _hub
    _hub = None


def heartbeat_envelope(organization_id: uuid.UUID) -> Envelope:
    """
    A keepalive frame.

    Sent on an idle stream because a WebSocket that carries no traffic is
    indistinguishable from one whose TCP connection died silently — a common
    outcome behind a proxy with an idle timeout. The client uses its absence to
    decide when to reconnect.
    """
    return Envelope(
        topic=_HEARTBEAT_TOPIC,
        organization_id=organization_id,
        payload={"server_time": datetime.now(timezone.utc).isoformat()},
    )

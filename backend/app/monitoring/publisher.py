from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from app.core.event_bus import Event, get_event_bus
from app.monitoring.hub import Envelope, get_monitoring_hub

logger = logging.getLogger(__name__)

# Topics the live stream carries. Named as constants because the console
# subscribes by topic and a typo on either side produces a panel that is simply
# always empty — a failure with no error attached to it.
TOPIC_DEVICE_HEARTBEAT = "device.heartbeat"
TOPIC_DEVICE_STATUS = "device.status"
TOPIC_DEVICE_ENROLLED = "device.enrolled"
TOPIC_ENDPOINT_EVENT = "endpoint.event"
TOPIC_TASK_STATE = "task.state"
TOPIC_FINDING_NEW = "finding.new"
TOPIC_APPROVAL_PENDING = "approval.pending"
TOPIC_FLEET_SUMMARY = "fleet.summary"


async def publish_event(
    topic: str,
    organization_id: uuid.UUID,
    payload: dict[str, Any],
    severity: str = "informational",
    device_id: Optional[uuid.UUID] = None,
    correlation_id: Optional[str] = None,
) -> int:
    """
    Push one event onto the live stream.

    Never allowed to fail the operation that produced it. Live monitoring is a
    view over data that is already durably recorded — losing a frame costs
    timeliness, while raising here would cost the heartbeat, the task result,
    or the finding that the frame was merely describing.
    """
    try:
        return await get_monitoring_hub().publish(
            Envelope(
                topic=topic,
                organization_id=organization_id,
                payload=payload,
                severity=severity,
                device_id=device_id,
                correlation_id=correlation_id,
                occurred_at=datetime.now(timezone.utc),
            )
        )
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Could not publish %s to the live stream: %s", topic, exc)
        return 0


class EventBusBridge:
    """
    Forwards internal agent events onto the live stream.

    The in-process `EventBus` is how agents, the supervisor, and the workflow
    engine already talk to each other. Rather than making each of them aware of
    the monitoring hub, this subscribes once and republishes what is relevant.

    An event without an organization is dropped rather than broadcast. Most
    internal events are process-scoped — an agent heartbeat, a scanner timeout
    — and have no tenant; sending one to every connected console would put one
    customer's operational detail on another's screen. Silence is the correct
    behaviour for an event that cannot be attributed.
    """

    # Only these are forwarded. A wildcard would put every internal event —
    # including ones whose payloads were never written with an external reader
    # in mind — onto a customer-facing socket.
    _FORWARDED: dict[str, tuple[str, str]] = {
        "finding.new": (TOPIC_FINDING_NEW, "payload"),
        "soc.alert.critical": (TOPIC_FINDING_NEW, "critical"),
        "approval.request.created": (TOPIC_APPROVAL_PENDING, "high"),
        "workflow.stage.transitioned": (TOPIC_TASK_STATE, "informational"),
        # A2A agent-to-agent activity, so the console can render a live
        # Supervisor -> Agent -> Agent chain from real events.
        "a2a.task.running": (TOPIC_TASK_STATE, "informational"),
        "a2a.task.completed": (TOPIC_TASK_STATE, "informational"),
        "a2a.task.failed": (TOPIC_TASK_STATE, "high"),
        "a2a.message.rejected": (TOPIC_TASK_STATE, "high"),
    }

    def __init__(self) -> None:
        self._bus = get_event_bus()
        self._started = False

    async def start(self) -> None:
        if self._started:
            return
        for topic in self._FORWARDED:
            await self._bus.subscribe(topic, self._forward)
        self._started = True
        logger.info(
            "Monitoring bridge subscribed to %d internal topic(s).", len(self._FORWARDED)
        )

    async def stop(self) -> None:
        """
        Detach from the event bus.

        Necessary because the bus is a process-wide singleton and holds handler
        references indefinitely. Without an explicit detach, a bridge that is
        rebuilt — a lifespan that runs twice, a reload, a test that constructs
        its own — leaves the previous instance subscribed. Both then forward
        the same event, and every connected console receives it twice, which
        looks to an analyst like the alert genuinely fired again.
        """
        if not self._started:
            return
        for topic in self._FORWARDED:
            await self._bus.unsubscribe(topic, self._forward)
        self._started = False
        logger.info("Monitoring bridge detached from the event bus.")

    async def _forward(self, event: Event) -> None:
        mapping = self._FORWARDED.get(event.topic)
        if mapping is None:
            return
        topic, severity_source = mapping

        organization_id = _as_uuid(event.payload.get("organization_id"))
        if organization_id is None:
            logger.debug(
                "Not forwarding %s to the live stream: no organization attributed.",
                event.topic,
            )
            return

        severity = (
            str(event.payload.get("severity") or "informational")
            if severity_source == "payload"
            else severity_source
        )

        await publish_event(
            topic=topic,
            organization_id=organization_id,
            payload=_safe_payload(event.payload),
            severity=severity,
            device_id=_as_uuid(event.payload.get("device_id")),
            correlation_id=event.correlation_id,
        )

    @property
    def is_started(self) -> bool:
        return self._started


# Fields that must never reach a browser, whatever an internal publisher put in
# the payload. Internal events are written for other Python code, and a future
# one carrying evidence or a raw command should not silently become visible in
# a console because it happened to be on a forwarded topic.
_REDACTED_KEYS = frozenset(
    {
        "raw_data",
        "evidence",
        "command",
        "cmdline",
        "token",
        "secret",
        "password",
        "credential",
        "api_key",
    }
)


def _safe_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in payload.items()
        if key.lower() not in _REDACTED_KEYS
    }


def _as_uuid(value: Any) -> Optional[uuid.UUID]:
    if not value:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


_bridge: Optional[EventBusBridge] = None


def get_event_bridge() -> EventBusBridge:
    global _bridge
    if _bridge is None:
        _bridge = EventBusBridge()
    return _bridge


def reset_event_bridge() -> None:
    """Test-support only."""
    global _bridge
    _bridge = None

"""
AI-ESO Live Monitoring.

Real-time fan-out of fleet activity to connected consoles.

Deliberately a *view*, not a message broker. Everything on this stream is
already durably recorded — heartbeats, endpoint events, task transitions,
findings — so the stream only makes it timely. A console that misses frames
re-reads the snapshot rather than replaying a backlog, and that framing is what
permits the two properties that matter under load: publishing never blocks on a
slow reader, and a subscriber that cannot keep up is dropped rather than
buffered without bound.

The tenant boundary is enforced in the hub, from the authenticated session.
Subscribers are indexed by organization, so a fan-out only ever considers one
tenant's consoles — a bug in the per-subscriber filter can leak within an
organization, never across one.
"""

from app.monitoring.hub import (
    Envelope,
    MonitoringHub,
    Subscriber,
    get_monitoring_hub,
    heartbeat_envelope,
    reset_monitoring_hub,
)
from app.monitoring.publisher import (
    TOPIC_APPROVAL_PENDING,
    TOPIC_DEVICE_ENROLLED,
    TOPIC_DEVICE_HEARTBEAT,
    TOPIC_DEVICE_STATUS,
    TOPIC_ENDPOINT_EVENT,
    TOPIC_FINDING_NEW,
    TOPIC_FLEET_SUMMARY,
    TOPIC_TASK_STATE,
    EventBusBridge,
    get_event_bridge,
    publish_event,
    reset_event_bridge,
)

__all__ = [
    "Envelope",
    "MonitoringHub",
    "Subscriber",
    "get_monitoring_hub",
    "heartbeat_envelope",
    "reset_monitoring_hub",
    "TOPIC_APPROVAL_PENDING",
    "TOPIC_DEVICE_ENROLLED",
    "TOPIC_DEVICE_HEARTBEAT",
    "TOPIC_DEVICE_STATUS",
    "TOPIC_ENDPOINT_EVENT",
    "TOPIC_FINDING_NEW",
    "TOPIC_FLEET_SUMMARY",
    "TOPIC_TASK_STATE",
    "EventBusBridge",
    "get_event_bridge",
    "publish_event",
    "reset_event_bridge",
]

from __future__ import annotations

import asyncio
import json
import uuid

import pytest

from app.core.event_bus import Event, get_event_bus
from app.monitoring.hub import (
    Envelope,
    MonitoringHub,
    heartbeat_envelope,
    reset_monitoring_hub,
)
from app.monitoring.publisher import (
    TOPIC_FINDING_NEW,
    EventBusBridge,
    publish_event,
    reset_event_bridge,
)


@pytest.fixture(autouse=True)
def _clean_hub():
    """
    Isolate each test from the process-wide singletons.

    The event bus outlives any one test and holds handler references
    indefinitely, so a bridge started in one test would keep forwarding in the
    next — which is exactly the leak `EventBusBridge.stop` exists to prevent.
    Resetting the bus itself keeps that failure attributable to the code rather
    than to test ordering.
    """
    import app.core.event_bus as event_bus_module

    reset_monitoring_hub()
    reset_event_bridge()
    event_bus_module._bus = None
    yield
    reset_monitoring_hub()
    reset_event_bridge()
    event_bus_module._bus = None


def _envelope(org: uuid.UUID, **kwargs) -> Envelope:
    return Envelope(
        topic=kwargs.pop("topic", "device.heartbeat"),
        organization_id=org,
        payload=kwargs.pop("payload", {"hostname": "LAPTOP-001"}),
        **kwargs,
    )


# ======================================================================
# Fan-out and tenant isolation
# ======================================================================

async def test_an_event_reaches_every_subscriber_in_its_organization():
    hub = MonitoringHub()
    org = uuid.uuid4()

    first = await hub.subscribe(org, uuid.uuid4(), "analyst")
    second = await hub.subscribe(org, uuid.uuid4(), "soc_manager")

    assert await hub.publish(_envelope(org)) == 2
    assert first.queue.qsize() == 1
    assert second.queue.qsize() == 1


async def test_an_event_never_crosses_organizations():
    """
    The tenant boundary is enforced by the index, not by a per-subscriber
    filter: a fan-out only ever considers one organization's consoles.
    """
    hub = MonitoringHub()
    acme, globex = uuid.uuid4(), uuid.uuid4()

    insider = await hub.subscribe(acme, uuid.uuid4(), "analyst")
    outsider = await hub.subscribe(globex, uuid.uuid4(), "admin")

    assert await hub.publish(_envelope(acme)) == 1
    assert insider.queue.qsize() == 1
    assert outsider.queue.qsize() == 0


async def test_publishing_to_an_organization_with_no_consoles_is_a_no_op():
    hub = MonitoringHub()
    assert await hub.publish(_envelope(uuid.uuid4())) == 0


async def test_a_severity_floor_filters_the_stream():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst", min_severity="high")

    await hub.publish(_envelope(org, severity="low"))
    await hub.publish(_envelope(org, severity="medium"))
    assert subscriber.queue.qsize() == 0

    await hub.publish(_envelope(org, severity="high"))
    await hub.publish(_envelope(org, severity="critical"))
    assert subscriber.queue.qsize() == 2


async def test_a_device_filter_narrows_but_cannot_widen():
    """
    The filter is a convenience for a single-device view. It can only reduce
    what a subscriber sees — the tenant boundary is elsewhere.
    """
    hub = MonitoringHub()
    org = uuid.uuid4()
    wanted, unwanted = uuid.uuid4(), uuid.uuid4()

    subscriber = await hub.subscribe(
        org, uuid.uuid4(), "analyst", device_ids=frozenset({wanted})
    )

    await hub.publish(_envelope(org, device_id=wanted))
    await hub.publish(_envelope(org, device_id=unwanted))

    assert subscriber.queue.qsize() == 1


async def test_an_event_without_a_device_reaches_a_device_filtered_subscriber():
    """A fleet-wide event is not about any one device and must not be filtered out."""
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(
        org, uuid.uuid4(), "analyst", device_ids=frozenset({uuid.uuid4()})
    )

    await hub.publish(_envelope(org, device_id=None))
    assert subscriber.queue.qsize() == 1


async def test_unsubscribing_stops_delivery_and_clears_the_index():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    await hub.unsubscribe(subscriber.subscriber_id)

    assert await hub.publish(_envelope(org)) == 0
    assert await hub.subscriber_count(org) == 0
    assert hub.stats["organizations"] == 0


async def test_unsubscribing_twice_is_harmless():
    hub = MonitoringHub()
    subscriber = await hub.subscribe(uuid.uuid4(), uuid.uuid4(), "analyst")
    await hub.unsubscribe(subscriber.subscriber_id)
    await hub.unsubscribe(subscriber.subscriber_id)


async def test_closing_the_hub_drops_every_subscriber():
    hub = MonitoringHub()
    for _ in range(3):
        await hub.subscribe(uuid.uuid4(), uuid.uuid4(), "analyst")

    await hub.close()
    assert hub.stats["subscribers"] == 0


# ======================================================================
# Backpressure
# ======================================================================

async def test_a_slow_subscriber_never_blocks_the_publisher():
    """
    A console that stops reading — a slept laptop, a throttled tab — must not
    stall the fan-out for everyone else.
    """
    hub = MonitoringHub()
    org = uuid.uuid4()
    slow = await hub.subscribe(org, uuid.uuid4(), "analyst")
    healthy = await hub.subscribe(org, uuid.uuid4(), "analyst")

    # Fill the slow subscriber's queue without ever draining it.
    for _ in range(slow.queue.maxsize):
        slow.queue.put_nowait("backlog")

    delivered = await asyncio.wait_for(hub.publish(_envelope(org)), timeout=1.0)

    assert delivered == 1
    assert healthy.queue.qsize() == 1
    assert slow.dropped == 1


async def test_a_persistently_slow_subscriber_is_disconnected():
    """
    Reconnecting and re-reading the snapshot is cheaper and more correct than
    replaying a backlog of events that have since been superseded.
    """
    hub = MonitoringHub()
    org = uuid.uuid4()
    slow = await hub.subscribe(org, uuid.uuid4(), "analyst")
    for _ in range(slow.queue.maxsize):
        slow.queue.put_nowait("backlog")

    for _ in range(40):
        await hub.publish(_envelope(org))

    assert await hub.subscriber_count(org) == 0
    assert hub.stats["dropped"] > 0


# ======================================================================
# Serialization
# ======================================================================

def test_an_envelope_serializes_to_the_documented_frame():
    org, device = uuid.uuid4(), uuid.uuid4()
    frame = json.loads(
        Envelope(
            topic="device.heartbeat",
            organization_id=org,
            payload={"cpu_percent": 42.5},
            severity="low",
            device_id=device,
            correlation_id="trace-1",
        ).serialize()
    )

    assert frame["topic"] == "device.heartbeat"
    assert frame["severity"] == "low"
    assert frame["device_id"] == str(device)
    assert frame["correlation_id"] == "trace-1"
    assert frame["payload"] == {"cpu_percent": 42.5}
    # The organization is never on the wire: a console is already scoped to one
    # by its session, and echoing it back adds nothing but a leak surface.
    assert "organization_id" not in frame


def test_a_frame_survives_values_json_cannot_natively_encode():
    frame = json.loads(
        Envelope(
            topic="task.state",
            organization_id=uuid.uuid4(),
            payload={"task_id": uuid.uuid4()},
        ).serialize()
    )
    assert isinstance(frame["payload"]["task_id"], str)


def test_the_keepalive_frame_carries_no_measurement():
    """
    A socket with no traffic is indistinguishable from one whose connection
    died silently, so an idle stream still has to say something.
    """
    frame = json.loads(heartbeat_envelope(uuid.uuid4()).serialize())
    assert frame["topic"] == "monitor.ping"
    assert set(frame["payload"]) == {"server_time"}


# ======================================================================
# Event bus bridge
# ======================================================================

async def test_the_bridge_forwards_an_attributed_internal_event():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()

    await get_event_bus().publish(
        Event(
            topic="finding.new",
            payload={
                "organization_id": str(org),
                "severity": "critical",
                "title": "Ransomware behaviour detected",
            },
            source="security",
        )
    )

    assert subscriber.queue.qsize() == 1
    frame = json.loads(subscriber.queue.get_nowait())
    assert frame["topic"] == TOPIC_FINDING_NEW
    assert frame["severity"] == "critical"


async def test_an_unattributed_internal_event_is_dropped_rather_than_broadcast():
    """
    Most internal events are process-scoped and have no tenant. Sending one to
    every console would put one customer's operational detail on another's
    screen — silence is the correct behaviour for what cannot be attributed.
    """
    hub = MonitoringHub()
    subscriber = await hub.subscribe(uuid.uuid4(), uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()

    await get_event_bus().publish(
        Event(topic="finding.new", payload={"severity": "critical"}, source="security")
    )

    assert subscriber.queue.qsize() == 0


async def test_the_bridge_ignores_topics_it_was_not_told_to_forward():
    """
    A wildcard would put every internal event — including payloads never
    written with an external reader in mind — onto a customer-facing socket.
    """
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()

    await get_event_bus().publish(
        Event(
            topic="agent.heartbeat",
            payload={"organization_id": str(org), "metrics": {"secret": "internal"}},
            source="supervisor",
        )
    )

    assert subscriber.queue.qsize() == 0


async def test_forwarded_payloads_are_stripped_of_evidence_and_credentials():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()

    await get_event_bus().publish(
        Event(
            topic="finding.new",
            payload={
                "organization_id": str(org),
                "severity": "high",
                "title": "Suspicious process",
                "raw_data": {"memory": "dump"},
                "cmdline": "powershell -enc ...",
                "api_key": "gsk_secret",
            },
            source="security",
        )
    )

    frame = json.loads(subscriber.queue.get_nowait())
    assert frame["payload"]["title"] == "Suspicious process"
    assert "raw_data" not in frame["payload"]
    assert "cmdline" not in frame["payload"]
    assert "api_key" not in frame["payload"]


async def test_starting_the_bridge_twice_does_not_duplicate_delivery():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()
    await bridge.start()

    await get_event_bus().publish(
        Event(
            topic="finding.new",
            payload={"organization_id": str(org), "severity": "high"},
            source="security",
        )
    )

    assert subscriber.queue.qsize() == 1


async def test_a_stopped_bridge_stops_forwarding():
    """
    The bus holds handler references indefinitely, so a bridge that cannot
    detach would keep forwarding after being replaced — and both instances
    would deliver, showing every alert twice.
    """
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    bridge = EventBusBridge()
    await bridge.start()
    await bridge.stop()
    assert bridge.is_started is False

    await get_event_bus().publish(
        Event(
            topic="finding.new",
            payload={"organization_id": str(org), "severity": "high"},
            source="security",
        )
    )
    assert subscriber.queue.qsize() == 0


async def test_replacing_a_bridge_does_not_double_deliver():
    hub = MonitoringHub()
    org = uuid.uuid4()
    subscriber = await hub.subscribe(org, uuid.uuid4(), "analyst")

    from app.monitoring import hub as hub_module

    hub_module._hub = hub

    first = EventBusBridge()
    await first.start()
    await first.stop()

    second = EventBusBridge()
    await second.start()

    await get_event_bus().publish(
        Event(
            topic="finding.new",
            payload={"organization_id": str(org), "severity": "high"},
            source="security",
        )
    )
    assert subscriber.queue.qsize() == 1


# ======================================================================
# Publish helper
# ======================================================================

async def test_publish_event_never_raises_into_its_caller():
    """
    Live monitoring is a view over data already durably recorded. Losing a
    frame costs timeliness; raising would cost the heartbeat, task result, or
    finding the frame was merely describing.
    """

    class _Broken:
        async def publish(self, envelope):
            raise RuntimeError("transport is gone")

    from app.monitoring import publisher as publisher_module

    original = publisher_module.get_monitoring_hub
    publisher_module.get_monitoring_hub = lambda: _Broken()
    try:
        assert await publish_event("device.heartbeat", uuid.uuid4(), {"x": 1}) == 0
    finally:
        publisher_module.get_monitoring_hub = original


# ======================================================================
# WebSocket authorization
#
# `_authorize_socket` runs before the socket is accepted, outside any request
# scope, so it opens its own session rather than using the `get_db` dependency.
# These exercise it directly — it is the only thing standing between a query
# string and another tenant's live fleet.
# ======================================================================

@pytest.fixture
def _socket_session(db_session, monkeypatch):
    """Point the endpoint's own session factory at the test database."""
    from contextlib import asynccontextmanager

    import app.api.v1.endpoints.monitoring as monitoring_module

    @asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr(monitoring_module, "get_session_factory", lambda: _session)
    return db_session


async def test_a_socket_without_a_token_is_refused(_socket_session):
    from app.api.v1.endpoints.monitoring import _authorize_socket

    assert await _authorize_socket(None) is None
    assert await _authorize_socket("") is None
    assert await _authorize_socket("not-a-jwt") is None


async def test_a_valid_token_authorizes_a_socket(_socket_session, monkeypatch):
    from app.api.v1.endpoints.monitoring import _authorize_socket
    from app.core.security import create_access_token
    from tests.factories import seed_org, seed_user

    monkeypatch.setattr(
        __import__("app.config", fromlist=["get_settings"]).get_settings(),
        "secret_key",
        "a-signing-key-long-enough-for-the-production-guard",
    )

    org = await seed_org(_socket_session, "Acme", "acme")
    user = await seed_user(_socket_session, org, "analyst@acme.test", "analyst")
    token, _, _ = create_access_token(user.id, org.id, user.role, user.email)

    authorized = await _authorize_socket(token)
    assert authorized is not None
    assert authorized[0].id == user.id


async def test_a_deactivated_account_cannot_open_a_socket(_socket_session, monkeypatch):
    """
    The database is authoritative, not the token: a token minted before the
    account was disabled must not still open a live stream.
    """
    from app.api.v1.endpoints.monitoring import _authorize_socket
    from app.core.security import create_access_token
    from tests.factories import seed_org, seed_user

    monkeypatch.setattr(
        __import__("app.config", fromlist=["get_settings"]).get_settings(),
        "secret_key",
        "a-signing-key-long-enough-for-the-production-guard",
    )

    org = await seed_org(_socket_session, "Acme", "acme")
    user = await seed_user(_socket_session, org, "analyst@acme.test", "analyst")
    token, _, _ = create_access_token(user.id, org.id, user.role, user.email)

    user.is_active = False
    await _socket_session.flush()

    assert await _authorize_socket(token) is None


async def test_stale_token_claims_are_refused(_socket_session, monkeypatch):
    """A demotion between issuing and connecting has to take effect."""
    from app.api.v1.endpoints.monitoring import _authorize_socket
    from app.core.security import create_access_token
    from tests.factories import seed_org, seed_user

    monkeypatch.setattr(
        __import__("app.config", fromlist=["get_settings"]).get_settings(),
        "secret_key",
        "a-signing-key-long-enough-for-the-production-guard",
    )

    org = await seed_org(_socket_session, "Acme", "acme")
    user = await seed_user(_socket_session, org, "manager@acme.test", "soc_manager")
    token, _, _ = create_access_token(user.id, org.id, "soc_manager", user.email)

    user.role = "readonly"
    await _socket_session.flush()

    assert await _authorize_socket(token) is None


def test_a_hostile_device_filter_can_only_narrow_the_stream():
    """
    The tenant boundary is enforced by the hub from the authenticated session,
    so a malformed filter can reduce what a subscriber sees, never widen it.
    """
    from app.api.v1.endpoints.monitoring import _parse_device_filter

    wanted = uuid.uuid4()
    parsed = _parse_device_filter(f"{wanted},not-a-uuid,../../etc/passwd")

    assert parsed == frozenset({wanted})
    assert _parse_device_filter("garbage-only") is None
    assert _parse_device_filter(None) is None

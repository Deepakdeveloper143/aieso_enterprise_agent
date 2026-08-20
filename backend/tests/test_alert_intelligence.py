"""
Alert intelligence: correlation, triage, metrics.

What these pin is that the layer adds no alert facts and never fabricates a
relationship. Alerts correlate only on a real shared identifier; a lone alert
is never a "correlated event"; the recommended next action is always a read or
an acknowledgement; untracked metrics report as unavailable; and one tenant
never sees another's alerts.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from app.models.notification import Notification
from app.services.alert_intelligence import AlertIntelligenceService
from tests.factories import PASSWORD, seed_org, seed_user


def _note(org_id, *, severity="high", category="finding", title="Alert",
          correlation_id=None, finding_id=None, device_id=None,
          occurrence_count=1, acknowledged=False, minutes_ago=1):
    now = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return Notification(
        organization_id=org_id, severity=severity, category=category, title=title,
        body="evidence", first_seen_at=now, last_seen_at=now,
        correlation_id=correlation_id, finding_id=finding_id, device_id=device_id,
        occurrence_count=occurrence_count,
        acknowledged_at=datetime.now(timezone.utc) if acknowledged else None,
    )


# ----------------------------------------------------------------------
# Correlation (service level)
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_alerts_sharing_a_correlation_id_group_together(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    cid = "run-123"
    db_session.add_all([
        _note(org.id, title="listener", correlation_id=cid),
        _note(org.id, title="process", correlation_id=cid, severity="critical"),
        _note(org.id, title="ti match", correlation_id=cid),
        _note(org.id, title="unrelated", correlation_id="run-999"),  # lone → not a group
    ])
    await db_session.flush()

    result = await AlertIntelligenceService(db_session).correlate(org.id)
    assert result["correlated_count"] == 1
    group = result["correlated_events"][0]
    assert group["member_count"] == 3
    assert group["severity"] == "critical"  # max across members
    assert group["correlation_type"] == "correlation_id"
    # The lone correlation id is counted as ungrouped, not fabricated into a group.
    assert result["ungrouped_count"] == 1


@pytest.mark.asyncio
async def test_correlation_by_finding_and_by_device(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    fid = uuid.uuid4()
    did = uuid.uuid4()
    db_session.add_all([
        _note(org.id, finding_id=fid), _note(org.id, finding_id=fid),
        _note(org.id, device_id=did), _note(org.id, device_id=did), _note(org.id, device_id=did),
    ])
    await db_session.flush()
    result = await AlertIntelligenceService(db_session).correlate(org.id)
    types = {g["correlation_type"]: g["member_count"] for g in result["correlated_events"]}
    assert types.get("finding") == 2
    assert types.get("device") == 3


@pytest.mark.asyncio
async def test_no_shared_key_means_no_correlation(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    db_session.add_all([_note(org.id, title="a"), _note(org.id, title="b")])  # no keys
    await db_session.flush()
    result = await AlertIntelligenceService(db_session).correlate(org.id)
    assert result["correlated_count"] == 0
    assert result["ungrouped_count"] == 2


# ----------------------------------------------------------------------
# Triage / next action
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_triage_recommends_acknowledge_for_unacked_high(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    n = _note(org.id, severity="critical", acknowledged=False)
    db_session.add(n)
    await db_session.flush()
    t = await AlertIntelligenceService(db_session).triage(org.id, n.id)
    assert t["next_action"]["action"] == "ACKNOWLEDGE"


@pytest.mark.asyncio
async def test_triage_points_to_finding_when_acknowledged(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    fid = uuid.uuid4()
    n = _note(org.id, severity="high", acknowledged=True, finding_id=fid)
    db_session.add(n)
    await db_session.flush()
    t = await AlertIntelligenceService(db_session).triage(org.id, n.id)
    assert t["next_action"]["action"] == "VIEW_FINDING"
    assert t["linked_finding"]["path"] == f"/findings/{fid}"


@pytest.mark.asyncio
async def test_triage_lists_related_alerts_by_shared_key(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    did = uuid.uuid4()
    primary = _note(org.id, device_id=did, acknowledged=True)
    db_session.add_all([primary, _note(org.id, device_id=did), _note(org.id, device_id=did)])
    await db_session.flush()
    t = await AlertIntelligenceService(db_session).triage(org.id, primary.id)
    assert t["related_count"] == 2


@pytest.mark.asyncio
async def test_triage_missing_asset_is_not_available_not_unknown(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    n = _note(org.id, acknowledged=True)  # no device, no finding
    db_session.add(n)
    await db_session.flush()
    t = await AlertIntelligenceService(db_session).triage(org.id, n.id)
    assert t["affected_asset"]["source"] == "NOT_AVAILABLE"
    assert t["linked_finding"]["source"] == "NOT_AVAILABLE"


# ----------------------------------------------------------------------
# Metrics
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_metrics_count_real_signals_and_flag_the_untracked(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    db_session.add_all([
        _note(org.id, severity="critical", occurrence_count=100),  # deduplicated
        _note(org.id, severity="low", acknowledged=True),
    ])
    await db_session.flush()
    m = await AlertIntelligenceService(db_session).metrics(org.id)
    assert m["by_severity"]["critical"] == 1
    assert m["deduplicated_alerts"] == 1
    assert m["noise_reduced"] == 99  # 100 occurrences folded into 1 + 1 = 101 - 2
    assert m["unacknowledged"] == 1
    assert "mean_time_to_acknowledge" in m["unavailable_metrics"]
    assert m["false_positive_rate"] is None


# ----------------------------------------------------------------------
# API + RBAC + isolation
# ----------------------------------------------------------------------


@pytest_asyncio.fixture
async def db_override(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(db_override) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.mark.asyncio
async def test_endpoints_require_authentication(client):
    for path in ("/api/v1/notifications/correlated", "/api/v1/notifications/metrics", "/api/v1/notifications/health"):
        r = await client.get(path)
        assert r.status_code == 401, f"{path} -> {r.status_code}"


@pytest.mark.asyncio
async def test_one_tenant_never_sees_anothers_alerts(client, db_session):
    acme = await seed_org(db_session, "Acme", "acme")
    other = await seed_org(db_session, "Other", "other")
    await seed_user(db_session, acme, "analyst@acme.test", "analyst")
    cid = "shared"
    db_session.add_all([
        _note(acme.id, correlation_id=cid), _note(acme.id, correlation_id=cid),
        _note(other.id, correlation_id=cid), _note(other.id, correlation_id=cid),
    ])
    await db_session.commit()

    token = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/notifications/correlated", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    # Only Acme's two alerts are correlated; Other's are never mixed in.
    assert r.json()["alerts_reviewed"] == 2
    assert r.json()["correlated_events"][0]["member_count"] == 2


@pytest.mark.asyncio
async def test_health_reports_real_counters(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    token = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/notifications/health", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "event_ingestion" in body and "delivery" in body
    assert body["event_ingestion"]["source"] == "event_bus"

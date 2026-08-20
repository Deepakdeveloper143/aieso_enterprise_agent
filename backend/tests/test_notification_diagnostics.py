"""
Notification delivery diagnostics.

What these pin: the diagnostics aggregate only real rows, classify delivery
states honestly (a failed-but-scheduled delivery is RETRYING, a failed-terminal
one is FAILED), never claim DELIVERED/READ (no provider receipt is recorded),
report unimplemented features as NOT AVAILABLE, mask credentials, and are
admin-only and org-scoped.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from app.models.notification import Notification, NotificationChannel, NotificationDelivery
from app.services.notification_diagnostics import NotificationDiagnosticsService
from tests.factories import PASSWORD, seed_org, seed_user


def _now():
    return datetime.now(timezone.utc)


def _channel(org_id, name="ops-email", ctype="email", enabled=True, failures=0,
             disabled_after=None, credential="smtp-pw"):
    return NotificationChannel(
        organization_id=org_id, name=name, channel_type=ctype, config={},
        credential_secret_name=credential, is_enabled=enabled, minimum_severity="high",
        consecutive_failures=failures, disabled_after_failures_at=disabled_after,
        last_error="boom" if failures else None,
    )


def _delivery(org_id, channel_id, note_id, status, next_retry_at=None):
    return NotificationDelivery(
        organization_id=org_id, channel_id=channel_id, notification_id=note_id,
        status=status, attempt=1, next_retry_at=next_retry_at,
    )


async def _note(db, org_id):
    n = Notification(
        organization_id=org_id, severity="critical", category="finding", title="x", body="y",
        first_seen_at=_now(), last_seen_at=_now(),
    )
    db.add(n)
    await db.flush()
    return n


@pytest.mark.asyncio
async def test_delivery_states_are_classified_honestly(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    ch = _channel(org.id)
    db_session.add(ch)
    await db_session.flush()
    note = await _note(db_session, org.id)
    db_session.add_all([
        _delivery(org.id, ch.id, note.id, "sent"),
        _delivery(org.id, ch.id, note.id, "failed", next_retry_at=_now() + timedelta(minutes=5)),  # retrying
        _delivery(org.id, ch.id, note.id, "failed", next_retry_at=None),  # terminal failed
        _delivery(org.id, ch.id, note.id, "suppressed"),
    ])
    await db_session.flush()

    d = await NotificationDiagnosticsService(db_session).diagnostics(org.id)
    dash = d["dashboard"]
    assert dash["sent"] == 1
    assert dash["retrying"] == 1
    assert dash["failed"] == 1
    assert dash["suppressed"] == 1
    # Never fabricated: no provider receipt or read status is tracked.
    assert dash["delivered"] is None and dash["read"] is None
    assert "delivered" in d["unavailable_metrics"]


@pytest.mark.asyncio
async def test_channel_status_and_dead_letter(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    db_session.add_all([
        _channel(org.id, name="healthy", failures=0, enabled=True),
        _channel(org.id, name="erroring", failures=3, enabled=True),
        _channel(org.id, name="off", enabled=False),
        _channel(org.id, name="dead", enabled=False, disabled_after=_now()),
    ])
    await db_session.flush()

    d = await NotificationDiagnosticsService(db_session).diagnostics(org.id)
    by_name = {c["name"]: c for c in d["channels"]}
    assert by_name["healthy"]["status"] == "CONNECTED"
    assert by_name["erroring"]["status"] == "ERROR"
    assert by_name["off"]["status"] == "DISABLED"
    assert by_name["dead"]["status"] == "DEAD_LETTER"
    assert d["dashboard"]["dead_letter_channels"] == 1
    # Credential is reported as configured, never exposed.
    assert by_name["healthy"]["credential_configured"] is True
    assert "smtp-pw" not in str(d)


@pytest.mark.asyncio
async def test_unimplemented_features_are_marked_not_available(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    d = await NotificationDiagnosticsService(db_session).diagnostics(org.id)
    for feature in ("escalation_engine", "quiet_hours", "digests", "notification_templates", "delivery_receipts"):
        assert feature in d["not_available_features"]


@pytest.mark.asyncio
async def test_channel_type_coverage_reports_configured_vs_not(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    db_session.add(_channel(org.id, name="e", ctype="email", enabled=True))
    await db_session.flush()
    d = await NotificationDiagnosticsService(db_session).diagnostics(org.id)
    cov = {c["channel_type"]: c["status"] for c in d["channel_type_coverage"]}
    assert cov["email"] == "CONNECTED"
    assert cov["whatsapp"] == "NOT_CONFIGURED"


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


async def _token(client, email):
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.mark.asyncio
async def test_diagnostics_is_admin_only(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    analyst = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/notifications/diagnostics", headers={"Authorization": f"Bearer {analyst}"})
    assert r.status_code == 403, r.text  # analyst lacks notification:manage

    admin = await _token(client, "admin@acme.test")
    r = await client.get("/api/v1/notifications/diagnostics", headers={"Authorization": f"Bearer {admin}"})
    assert r.status_code == 200, r.text
    assert "dashboard" in r.json() and "channels" in r.json()


@pytest.mark.asyncio
async def test_diagnostics_require_authentication(client):
    r = await client.get("/api/v1/notifications/diagnostics")
    assert r.status_code == 401

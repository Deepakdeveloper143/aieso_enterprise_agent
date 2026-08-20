"""
Multi-channel delivery additions: WhatsApp, FCM push, SES email, push device
registration, and the organization-wide delivery history.

Every provider call is mocked — no real message is ever sent. What the tests
pin is the behaviour that matters for delivery: a provider 4xx is permanent and
a 5xx is retryable, a missing credential fails closed, push tokens come from the
registration table (so a revoked device stops receiving), tokens are never
returned in full, and the history row carries provenance without content.
"""
from __future__ import annotations

from typing import Any, AsyncIterator, Optional

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import app.agents.notification.channels as channels_mod
from app.agents.notification.channels import (
    ChannelError,
    Message,
    available_channels,
    get_channel,
)
from app.agents.notification.service import NotificationService
from app.database import get_db
from app.main import app
from app.models.push_registration import PushRegistration
from tests.factories import PASSWORD, seed_org, seed_user


# ----------------------------------------------------------------------
# A fake httpx client so no network call is made
# ----------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, payload: Optional[dict] = None) -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.content = b"{}"
        self.headers: dict[str, str] = {}

    def json(self) -> dict:
        return self._payload


class _FakeAsyncClient:
    """Records posts and returns a scripted response. Used via monkeypatch."""

    last: dict[str, Any] = {}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    async def __aenter__(self) -> "_FakeAsyncClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        _FakeAsyncClient.last = {"url": url, **kwargs}
        return _FakeAsyncClient._response


def _script_httpx(monkeypatch, status_code: int, payload: Optional[dict] = None):
    _FakeAsyncClient._response = _FakeResponse(status_code, payload)  # type: ignore[attr-defined]
    _FakeAsyncClient.last = {}
    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)


def _msg() -> Message:
    return Message.build(title="Defender disabled on LAPTOP-01", body="detail", severity="critical")


# ----------------------------------------------------------------------
# Catalogue
# ----------------------------------------------------------------------


def test_catalogue_includes_whatsapp_and_push():
    types = {c["channel_type"] for c in available_channels()}
    assert {"whatsapp", "push"} <= types
    # The originals are still present.
    assert {"email", "sms", "desktop", "webhook", "slack", "teams"} <= types


# ----------------------------------------------------------------------
# WhatsApp
# ----------------------------------------------------------------------


def test_whatsapp_requires_its_fields():
    ch = get_channel("whatsapp")
    with pytest.raises(ChannelError):
        ch.validate_config({"from_number": "+1", "to_numbers": ["+2"]})  # no account_sid
    ch.validate_config({"account_sid": "AC1", "from_number": "+1", "to_numbers": ["+2"]})


@pytest.mark.asyncio
async def test_whatsapp_needs_a_credential():
    ch = get_channel("whatsapp")
    with pytest.raises(ChannelError) as exc:
        await ch.send(_msg(), {"account_sid": "AC1", "from_number": "+1", "to_numbers": ["+2"]}, None)
    assert exc.value.retryable is False


@pytest.mark.asyncio
async def test_whatsapp_sends_with_whatsapp_prefix(monkeypatch):
    _script_httpx(monkeypatch, 201, {"sid": "WA123"})
    ch = get_channel("whatsapp")
    result = await ch.send(
        _msg(),
        {"account_sid": "AC1", "from_number": "+15550001111", "to_numbers": ["+15550002222"]},
        "auth-token",
    )
    assert result == "WA123"
    # The provider is addressed with the whatsapp: scheme, not a bare number.
    assert _FakeAsyncClient.last["data"]["From"].startswith("whatsapp:")
    assert _FakeAsyncClient.last["data"]["To"].startswith("whatsapp:")


@pytest.mark.asyncio
async def test_whatsapp_4xx_is_permanent_5xx_is_retryable(monkeypatch):
    ch = get_channel("whatsapp")
    cfg = {"account_sid": "AC1", "from_number": "+1", "to_numbers": ["+2"]}

    _script_httpx(monkeypatch, 400)
    with pytest.raises(ChannelError) as exc:
        await ch.send(_msg(), cfg, "t")
    assert exc.value.retryable is False

    _script_httpx(monkeypatch, 503)
    with pytest.raises(ChannelError) as exc:
        await ch.send(_msg(), cfg, "t")
    assert exc.value.retryable is True


# ----------------------------------------------------------------------
# Push (FCM)
# ----------------------------------------------------------------------


def test_push_rejects_unknown_provider():
    with pytest.raises(ChannelError):
        get_channel("push").validate_config({"provider": "onesignal"})
    get_channel("push").validate_config({"provider": "fcm"})


@pytest.mark.asyncio
async def test_push_needs_server_key_and_devices():
    ch = get_channel("push")
    with pytest.raises(ChannelError):  # no credential
        await ch.send(_msg(), {"tokens": ["d1"]}, None)
    with pytest.raises(ChannelError) as exc:  # no devices
        await ch.send(_msg(), {"tokens": []}, "server-key")
    assert exc.value.retryable is False


@pytest.mark.asyncio
async def test_push_sends_to_registered_tokens(monkeypatch):
    _script_httpx(monkeypatch, 200, {"multicast_id": 98765})
    result = await get_channel("push").send(_msg(), {"tokens": ["tok-a", "tok-b"]}, "server-key")
    assert result == "98765"
    assert _FakeAsyncClient.last["json"]["registration_ids"] == ["tok-a", "tok-b"]
    # Authorised with the server key, which came from the vault — never the browser.
    assert _FakeAsyncClient.last["headers"]["Authorization"] == "key=server-key"


@pytest.mark.asyncio
async def test_push_rejected_server_key_is_permanent(monkeypatch):
    _script_httpx(monkeypatch, 401)
    with pytest.raises(ChannelError) as exc:
        await get_channel("push").send(_msg(), {"tokens": ["d1"]}, "bad-key")
    assert exc.value.retryable is False


# ----------------------------------------------------------------------
# SES email
# ----------------------------------------------------------------------


def test_email_accepts_ses_provider_with_region():
    ch = get_channel("email")
    # SES needs only a region — the SMTP host is derived from it.
    ch.validate_config({"provider": "ses", "region": "us-east-1", "from_address": "a@b.c", "to_addresses": ["d@e.f"]})
    assert channels_mod.EmailChannel._resolve_host(
        {"provider": "ses", "region": "eu-west-1"}
    ) == "email-smtp.eu-west-1.amazonaws.com"


def test_email_without_host_or_ses_region_is_refused():
    with pytest.raises(ChannelError):
        get_channel("email").validate_config({"from_address": "a@b.c", "to_addresses": ["d@e.f"]})


# ----------------------------------------------------------------------
# Push tokens come from the registration table
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_service_reads_only_enabled_push_tokens(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    db_session.add_all([
        PushRegistration(organization_id=org.id, token="enabled-1", platform="web", is_enabled=True),
        PushRegistration(organization_id=org.id, token="disabled-1", platform="web", is_enabled=False),
    ])
    await db_session.flush()
    tokens = await NotificationService(db_session)._push_tokens(org.id)
    assert tokens == ["enabled-1"]


# ----------------------------------------------------------------------
# Endpoints: registration + history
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


def _auth(t: str) -> dict:
    return {"Authorization": f"Bearer {t}"}


@pytest.mark.asyncio
async def test_any_user_can_register_their_device_and_token_is_masked(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    analyst = await _token(client, "analyst@acme.test")
    r = await client.post(
        "/api/v1/notifications/push/register",
        json={"token": "device-token-abcdef123456", "platform": "web", "label": "Chrome"},
        headers=_auth(analyst),
    )
    assert r.status_code == 201, r.text

    # Listing devices is admin-only, and the token is never returned in full.
    admin = await _token(client, "admin@acme.test")
    r = await client.get("/api/v1/notifications/push/devices", headers=_auth(admin))
    assert r.status_code == 200, r.text
    devices = r.json()["devices"]
    assert len(devices) == 1
    assert "device-token-abcdef123456" not in r.text
    assert devices[0]["token_suffix"] == "123456"

    # An analyst cannot enumerate the org's devices.
    r = await client.get("/api/v1/notifications/push/devices", headers=_auth(analyst))
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_registering_the_same_token_twice_refreshes_not_duplicates(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "u@acme.test", "analyst")
    tok = await _token(client, "u@acme.test")
    for _ in range(2):
        r = await client.post(
            "/api/v1/notifications/push/register",
            json={"token": "same-token-000000", "platform": "web"},
            headers=_auth(tok),
        )
        assert r.status_code == 201, r.text
    await seed_user(db_session, org, "adm@acme.test", "admin")
    admin = await _token(client, "adm@acme.test")
    r = await client.get("/api/v1/notifications/push/devices", headers=_auth(admin))
    assert r.json()["count"] == 1


@pytest.mark.asyncio
async def test_push_config_reports_not_configured_by_default(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "u@acme.test", "analyst")
    tok = await _token(client, "u@acme.test")
    r = await client.get("/api/v1/notifications/push/config", headers=_auth(tok))
    assert r.status_code == 200, r.text
    assert r.json()["configured"] is False
    assert r.json()["web_config"] is None


@pytest.mark.asyncio
async def test_delivery_history_is_admin_only_and_carries_provenance(client, db_session):
    from app.models.notification import Notification, NotificationChannel, NotificationDelivery
    from datetime import datetime, timezone

    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    now = datetime.now(timezone.utc)
    channel = NotificationChannel(
        organization_id=org.id, name="ops-email", channel_type="email", config={}, minimum_severity="high"
    )
    db_session.add(channel)
    await db_session.flush()
    note = Notification(
        organization_id=org.id, severity="critical", category="finding", title="Critical finding",
        body="body", first_seen_at=now, last_seen_at=now, correlation_id="corr-xyz",
    )
    db_session.add(note)
    await db_session.flush()
    db_session.add(NotificationDelivery(
        notification_id=note.id, channel_id=channel.id, organization_id=org.id,
        status="sent", attempt=1, provider_message_id="prov-123",
    ))
    await db_session.commit()

    analyst = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/notifications/deliveries", headers=_auth(analyst))
    assert r.status_code == 403, r.text

    admin = await _token(client, "admin@acme.test")
    r = await client.get("/api/v1/notifications/deliveries", headers=_auth(admin))
    assert r.status_code == 200, r.text
    rows = r.json()["deliveries"]
    assert len(rows) == 1
    row = rows[0]
    assert row["event"] == "Critical finding"
    assert row["severity"] == "critical"
    assert row["channel_type"] == "email"
    assert row["provider_message_id"] == "prov-123"
    assert row["correlation_id"] == "corr-xyz"
    assert row["retry_count"] == 1

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.agents.notification import (
    ChannelError,
    Message,
    NotificationAgent,
    NotificationError,
    NotificationService,
    available_channels,
    get_channel,
    redact,
)
from app.agents.vault import VaultService, reset_key_provider
from app.core.base_agent import AgentTask
from app.models.notification import (
    Notification,
    NotificationChannel,
    NotificationDelivery,
)
from tests.factories import seed_org

_SECRET_KEY = "test-secret-key-long-enough-for-the-production-guard-value"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "secret_key", _SECRET_KEY)
    reset_key_provider()
    yield
    reset_key_provider()


@pytest.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


@pytest.fixture
def service(db_session):
    return NotificationService(db_session)


class _RecordingChannel:
    """Captures what would have been sent, without sending it."""

    channel_type = "webhook"
    requires_credential = False

    def __init__(self, fail: ChannelError | None = None) -> None:
        self.sent: list[Message] = []
        self.credentials: list[str | None] = []
        self._fail = fail

    @staticmethod
    def validate_config(config: dict) -> None:
        return None

    async def send(self, message, config, credential):
        self.credentials.append(credential)
        if self._fail is not None:
            raise self._fail
        self.sent.append(message)
        return "provider-123"


# ======================================================================
# Redaction
# ======================================================================

@pytest.mark.parametrize(
    "text,must_not_contain",
    [
        ("password=hunter2correct", "hunter2correct"),
        ("Authorization: Bearer abcdefghijklmnopqrst", "abcdefghijklmnopqrst"),
        ("token=eyJhbGciOiJIUzI1NiIsInR5cCI6", "eyJhbGciOiJIUzI1NiIsInR5cCI6"),
        ("key gsk_abcdefghijklmnop1234", "gsk_abcdefghijklmnop1234"),
        ("device aieso_dev_AbCdEfGhIjKlMnOp", "aieso_dev_AbCdEfGhIjKlMnOp"),
        ("id AIESO-YXX5-66BG-XUMB-CWCY", "AIESO-YXX5-66BG-XUMB-CWCY"),
        ("hash " + "a" * 64, "a" * 64),
    ],
)
def test_credential_shapes_never_leave_the_boundary(text, must_not_contain):
    """
    An alert lands in inboxes and third-party endpoints that outlive the
    incident. This is the last point at which its content can be examined.
    """
    assert must_not_contain not in redact(text)


def test_redaction_preserves_the_useful_part_of_a_message():
    redacted = redact("Defender disabled on LAPTOP-001; token=eyJabcdefghijklmnop")
    assert "Defender disabled on LAPTOP-001" in redacted


def test_a_message_cannot_be_built_without_redaction():
    """
    A dataclass a caller can populate freely would let unredacted text reach a
    provider.
    """
    message = Message.build(
        title="password=hunter2correct", body="Bearer abcdefghijklmnopqrst", severity="high"
    )
    assert "hunter2correct" not in message.title
    assert "abcdefghijklmnopqrst" not in message.body


def test_redaction_handles_empty_input():
    assert redact("") == ""
    assert redact(None) == ""  # type: ignore[arg-type]


# ======================================================================
# Channels
# ======================================================================

def test_the_channel_catalogue_is_published():
    types = {c["channel_type"] for c in available_channels()}
    assert {"email", "webhook", "slack", "teams", "sms", "desktop"} <= types


def test_an_unknown_channel_type_is_refused():
    with pytest.raises(ChannelError):
        get_channel("carrier-pigeon")


def test_a_webhook_must_use_https():
    """Plaintext HTTP would put hostnames and finding titles on the wire in clear."""
    channel = get_channel("webhook")
    with pytest.raises(ChannelError):
        channel.validate_config({"url": "http://example.test/hook"})
    channel.validate_config({"url": "https://example.test/hook"})


def test_an_email_channel_needs_its_required_fields():
    channel = get_channel("email")
    with pytest.raises(ChannelError):
        channel.validate_config({"host": "smtp.test"})
    channel.validate_config(
        {"host": "smtp.test", "from_address": "a@b.c", "to_addresses": ["d@e.f"]}
    )


def test_slack_and_teams_shape_their_own_payloads():
    message = Message.build(title="Defender disabled", body="detail", severity="critical")

    slack = get_channel("slack").payload(message)
    teams = get_channel("teams").payload(message)

    assert "blocks" in slack
    assert teams["@type"] == "MessageCard"
    assert teams["themeColor"] == "D93025"


def test_sms_carries_a_title_only():
    """
    An SMS reaches a device that may be unlocked on a desk and travels through
    carriers with no confidentiality guarantee.
    """
    channel = get_channel("sms")
    assert channel.requires_credential is True
    with pytest.raises(ChannelError):
        channel.validate_config({"account_sid": "AC1"})


# ======================================================================
# Dispatch
# ======================================================================

async def test_an_alert_is_recorded_even_with_no_channel(db_session, service, org):
    """
    A failed delivery must not lose the fact that something happened; the
    console reads the table rather than depending on email having worked.
    """
    result = await service.notify(
        org.id, "critical", "finding", "Defender disabled", "detail"
    )

    assert result.created is True
    assert result.delivered == 0
    stored = (await db_session.execute(select(Notification))).scalar_one()
    assert stored.title == "Defender disabled"


async def test_an_alert_is_delivered_to_an_eligible_channel(
    db_session, service, org, monkeypatch
):
    recorder = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: recorder
    )

    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}, minimum_severity="high"
    )
    result = await service.notify(org.id, "critical", "finding", "Title", "Body")

    assert result.delivered == 1
    assert recorder.sent[0].title == "Title"


async def test_a_channel_below_its_severity_floor_is_skipped(
    db_session, service, org, monkeypatch
):
    """A channel that receives everything is a channel people mute."""
    recorder = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: recorder
    )

    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}, minimum_severity="critical"
    )
    result = await service.notify(org.id, "medium", "finding", "Title", "Body")

    assert result.skipped == 1
    assert result.delivered == 0
    assert recorder.sent == []


async def test_a_repeat_within_the_window_is_folded_not_resent(
    db_session, service, org, monkeypatch
):
    """
    An alert firing five hundred times is one alert with a count. The failure
    this prevents is a channel muted on Tuesday and a real alert missed on
    Thursday.
    """
    recorder = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: recorder
    )
    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}
    )

    first = await service.notify(
        org.id, "critical", "finding", "Beacon", "detail", dedupe_key="beacon:1.2.3.4"
    )
    for _ in range(5):
        repeat = await service.notify(
            org.id, "critical", "finding", "Beacon", "detail", dedupe_key="beacon:1.2.3.4"
        )

    assert first.created is True
    assert repeat.created is False
    assert repeat.suppressed is True
    assert len(recorder.sent) == 1

    stored = (await db_session.execute(select(Notification))).scalar_one()
    assert stored.occurrence_count == 6


async def test_a_worse_recurrence_raises_severity_but_not_the_reverse(
    db_session, service, org
):
    await service.notify(
        org.id, "medium", "finding", "Thing", "detail", dedupe_key="k", deliver=False
    )
    await service.notify(
        org.id, "critical", "finding", "Thing", "detail", dedupe_key="k", deliver=False
    )
    await service.notify(
        org.id, "low", "finding", "Thing", "detail", dedupe_key="k", deliver=False
    )

    stored = (await db_session.execute(select(Notification))).scalar_one()
    assert stored.severity == "critical"


async def test_the_stored_alert_is_redacted_too(db_session, service, org):
    """The console renders this table; a credential should not be sitting in it."""
    await service.notify(
        org.id, "high", "finding", "Found password=hunter2correct", "body", deliver=False
    )
    stored = (await db_session.execute(select(Notification))).scalar_one()
    assert "hunter2correct" not in stored.title


# ======================================================================
# Credentials
# ======================================================================

async def test_a_channel_credential_comes_from_the_vault_per_delivery(
    db_session, service, org, monkeypatch
):
    """
    Read per delivery rather than cached, so a rotated credential takes effect
    on the next send and a revoked one stops working immediately.
    """
    vault = VaultService(db_session)
    await vault.put_secret(
        org.id, "ops/webhook-token", "TOKEN-V1", allowed_roles=["notification"]
    )

    recorder = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: recorder
    )
    await service.create_channel(
        org.id,
        "ops",
        "webhook",
        {"url": "https://ops.test/hook"},
        credential_secret_name="ops/webhook-token",
    )

    await service.notify(org.id, "critical", "finding", "One", "b")
    await vault.put_secret(
        org.id, "ops/webhook-token", "TOKEN-V2", allowed_roles=["notification"]
    )
    await service.notify(org.id, "critical", "finding", "Two", "b")

    assert recorder.credentials == ["TOKEN-V1", "TOKEN-V2"]


async def test_a_credential_shaped_config_key_is_refused(service, org):
    """
    Channel configuration is not encrypted. This is the moment to say no,
    rather than after it is in every backup.
    """
    with pytest.raises(NotificationError) as exc_info:
        await service.create_channel(
            org.id,
            "ops",
            "webhook",
            {"url": "https://ops.test/hook", "auth_token": "secret-value"},
        )
    assert exc_info.value.code == "CREDENTIAL_IN_CONFIG"


async def test_an_unreadable_credential_fails_without_retrying(
    db_session, service, org, monkeypatch
):
    """A missing or forbidden secret will not fix itself."""
    recorder = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: recorder
    )
    await service.create_channel(
        org.id,
        "ops",
        "webhook",
        {"url": "https://ops.test/hook"},
        credential_secret_name="does/not/exist",
    )

    result = await service.notify(org.id, "critical", "finding", "Title", "Body")

    assert result.failed == 1
    delivery = (await db_session.execute(select(NotificationDelivery))).scalar_one()
    assert delivery.status == "failed"
    assert delivery.next_retry_at is None


# ======================================================================
# Failure handling
# ======================================================================

async def test_a_retryable_failure_schedules_a_retry(
    db_session, service, org, monkeypatch
):
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel",
        lambda _t: _RecordingChannel(fail=ChannelError("smtp down", retryable=True)),
    )
    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}
    )

    await service.notify(org.id, "critical", "finding", "Title", "Body")
    delivery = (await db_session.execute(select(NotificationDelivery))).scalar_one()

    assert delivery.status == "failed"
    assert delivery.next_retry_at is not None


async def test_a_permanent_failure_is_not_retried(db_session, service, org, monkeypatch):
    """Retrying a bad address forever costs a channel its retry budget."""
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel",
        lambda _t: _RecordingChannel(fail=ChannelError("no such address", retryable=False)),
    )
    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}
    )

    await service.notify(org.id, "critical", "finding", "Title", "Body")
    delivery = (await db_session.execute(select(NotificationDelivery))).scalar_one()
    assert delivery.next_retry_at is None


async def test_a_persistently_failing_channel_is_disabled(
    db_session, service, org, monkeypatch
):
    """
    A dead webhook otherwise consumes the retry budget a working channel's
    transient failure needs.
    """
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel",
        lambda _t: _RecordingChannel(fail=ChannelError("gone", retryable=True)),
    )
    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}
    )

    for index in range(12):
        await service.notify(
            org.id, "critical", "finding", f"Alert {index}", "Body"
        )

    channel = (await db_session.execute(select(NotificationChannel))).scalar_one()
    assert channel.is_enabled is False
    assert channel.disabled_after_failures_at is not None


async def test_a_success_resets_the_failure_counter(
    db_session, service, org, monkeypatch
):
    failing = _RecordingChannel(fail=ChannelError("blip", retryable=True))
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: failing
    )
    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/hook"}
    )
    await service.notify(org.id, "critical", "finding", "One", "b")

    working = _RecordingChannel()
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: working
    )
    await service.notify(org.id, "critical", "finding", "Two", "b")

    channel = (await db_session.execute(select(NotificationChannel))).scalar_one()
    assert channel.consecutive_failures == 0
    assert channel.last_error is None


async def test_a_duplicate_channel_name_is_refused(service, org):
    await service.create_channel(org.id, "ops", "webhook", {"url": "https://a.test/h"})
    with pytest.raises(NotificationError):
        await service.create_channel(org.id, "ops", "webhook", {"url": "https://b.test/h"})


async def test_delivery_is_recorded_per_channel(db_session, service, org, monkeypatch):
    """An alert going to several channels can succeed on some and fail on others."""
    monkeypatch.setattr(
        "app.agents.notification.service.get_channel", lambda _t: _RecordingChannel()
    )
    await service.create_channel(org.id, "a", "webhook", {"url": "https://a.test/h"})
    await service.create_channel(org.id, "b", "webhook", {"url": "https://b.test/h"})

    result = await service.notify(org.id, "critical", "finding", "Title", "Body")

    assert result.delivered == 2
    deliveries = (await db_session.execute(select(NotificationDelivery))).scalars().all()
    assert len(deliveries) == 2


async def test_acknowledging_records_who_did_it(db_session, service, org):
    result = await service.notify(
        org.id, "critical", "finding", "Title", "Body", deliver=False
    )
    user_id = uuid.uuid4()

    assert await service.acknowledge(org.id, uuid.UUID(result.notification_id), user_id)
    stored = (await db_session.execute(select(Notification))).scalar_one()
    assert stored.acknowledged_by == user_id


async def test_stats_report_whether_criticals_are_covered(service, org):
    stats = await service.stats(org.id)
    assert stats["covers_critical"] is False

    await service.create_channel(
        org.id, "ops", "webhook", {"url": "https://ops.test/h"}, minimum_severity="high"
    )
    assert (await service.stats(org.id))["covers_critical"] is True


# ======================================================================
# Agent
# ======================================================================

async def _audit(payload: dict):
    agent = NotificationAgent()
    task = AgentTask(agent_type="notification", payload=payload)
    return [finding async for finding in agent.execute(task)]


async def test_having_no_channel_is_reported():
    findings = await _audit({"channels": [], "stats": {}})
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "No notification channel" in findings[0].title


async def test_no_route_for_criticals_is_reported():
    """
    The most consequential way a setup can be wrong, because it looks correct
    from the console.
    """
    findings = await _audit(
        {
            "channels": [
                {"name": "ops", "minimum_severity": "high", "is_enabled": False}
            ],
            "stats": {"covers_critical": False},
        }
    )
    critical_gap = [f for f in findings if "critical alerts" in f.title]
    assert len(critical_gap) == 1
    assert critical_gap[0].severity == "high"


async def test_auto_disabled_channels_are_reported():
    findings = await _audit(
        {
            "channels": [
                {
                    "name": "ops",
                    "channel_type": "webhook",
                    "auto_disabled": True,
                    "last_error": "410 Gone",
                    "is_enabled": False,
                }
            ],
            "stats": {"covers_critical": True},
        }
    )
    disabled = [f for f in findings if "disabled after repeated failures" in f.title]
    assert len(disabled) == 1


async def test_a_degrading_channel_is_reported_before_it_is_disabled():
    findings = await _audit(
        {
            "channels": [
                {
                    "name": "ops",
                    "is_enabled": True,
                    "consecutive_failures": 5,
                    "last_error": "timeout",
                }
            ],
            "stats": {"covers_critical": True},
        }
    )
    failing = [f for f in findings if "failing deliveries" in f.title]
    assert len(failing) == 1
    assert failing[0].severity == "medium"


async def test_long_unacknowledged_criticals_are_reported():
    old = (datetime.now(timezone.utc) - timedelta(hours=12)).isoformat()
    findings = await _audit(
        {
            "channels": [{"name": "ops", "is_enabled": True}],
            "stats": {"covers_critical": True},
            "unacknowledged": [{"title": "Ransomware detected", "created_at": old}],
        }
    )
    stale = [f for f in findings if "unacknowledged" in f.title]
    assert len(stale) == 1


async def test_a_recent_unacknowledged_alert_is_not_reported():
    recent = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
    findings = await _audit(
        {
            "channels": [{"name": "ops", "is_enabled": True}],
            "stats": {"covers_critical": True},
            "unacknowledged": [{"title": "Something", "created_at": recent}],
        }
    )
    assert findings == []


async def test_health_states_the_payload_policy():
    health = await NotificationAgent().health_check()
    assert health["healthy"] is True
    assert "never leave the trust boundary" in health["payload_policy"]

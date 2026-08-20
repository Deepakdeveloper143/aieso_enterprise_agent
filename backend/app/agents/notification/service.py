from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.notification.channels import (
    ChannelError,
    Message,
    available_channels,
    get_channel,
    redact,
)
from app.agents.vault.service import VaultError, VaultService
from app.exceptions import AIESOBaseError
from app.models.notification import (
    Notification,
    NotificationChannel,
    NotificationDelivery,
)
from app.models.push_registration import PushRegistration
from app.observability.context import correlation_id
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")

# How long a repeat of the same alert is folded into the original instead of
# being sent again. A beaconing implant produces an identical alert every thirty
# seconds; without a window, the channel is muted within the hour and the next
# genuine alert is missed.
_SUPPRESSION_WINDOW = timedelta(minutes=30)

# A channel that fails this many times consecutively is disabled. A dead webhook
# otherwise consumes the retry budget a working channel's transient failure
# needs — and keeps failing silently while everyone assumes alerts are landing.
_MAX_CONSECUTIVE_FAILURES = 10

# Retry backoff per attempt, in minutes.
_RETRY_SCHEDULE = (1, 5, 15)


def _rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index((severity or "informational").lower())
    except ValueError:
        return 0


class NotificationError(AIESOBaseError):
    def __init__(self, message: str, code: str = "NOTIFICATION_ERROR") -> None:
        super().__init__(message, code=code)


@dataclass
class DispatchResult:
    """What happened to one alert."""

    notification_id: str
    created: bool
    suppressed: bool = False
    delivered: int = 0
    failed: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "notification_id": self.notification_id,
            "created": self.created,
            "suppressed": self.suppressed,
            "delivered": self.delivered,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
        }


class NotificationService:
    """
    Records alerts and delivers them.

    Three properties define it.

    **The alert is recorded before anything is sent.** A failed delivery must
    not lose the fact that something happened, and the console reads the table
    rather than depending on email having worked.

    **Nothing sensitive leaves the boundary.** `Message.build` redacts, and the
    payload is deliberately thin — what happened, how bad, and a link back into
    the console where the evidence lives behind authentication. An alert lands
    in inboxes and third-party webhook endpoints that outlive the incident.

    **Repeats are folded, not resent.** An alert that fires five hundred times
    is one alert with a count. The failure mode this prevents is not noise for
    its own sake: it is a channel muted by Tuesday and a real alert missed on
    Thursday.
    """

    def __init__(
        self,
        db: AsyncSession,
        vault: Optional[VaultService] = None,
    ) -> None:
        self._db = db
        self._vault = vault or VaultService(db)
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    async def notify(
        self,
        organization_id: uuid.UUID,
        severity: str,
        category: str,
        title: str,
        body: str,
        dedupe_key: Optional[str] = None,
        link_path: Optional[str] = None,
        finding_id: Optional[uuid.UUID] = None,
        device_id: Optional[uuid.UUID] = None,
        approval_request_id: Optional[uuid.UUID] = None,
        deliver: bool = True,
    ) -> DispatchResult:
        """
        Record an alert and deliver it to every eligible channel.

        A repeat inside the suppression window increments the original's count
        and sends nothing. The alert is still visible in the console
        immediately — suppression governs outbound delivery, not whether the
        event is recorded.
        """
        now = datetime.now(timezone.utc)
        existing = None
        if dedupe_key:
            existing = (
                await self._db.execute(
                    select(Notification).where(
                        Notification.organization_id == organization_id,
                        Notification.dedupe_key == dedupe_key,
                    )
                )
            ).scalar_one_or_none()

        if existing is not None:
            existing.occurrence_count += 1
            existing.last_seen_at = now
            # A recurrence that is worse than the original raises severity; the
            # reverse does not lower it, because the peak is what matters.
            if _rank(severity) > _rank(existing.severity):
                existing.severity = severity

            suppressed_until = existing.suppressed_until
            if suppressed_until is not None and suppressed_until.tzinfo is None:
                suppressed_until = suppressed_until.replace(tzinfo=timezone.utc)

            if suppressed_until is not None and suppressed_until > now:
                await self._db.flush()
                return DispatchResult(
                    notification_id=str(existing.id), created=False, suppressed=True
                )

            existing.suppressed_until = now + _SUPPRESSION_WINDOW
            await self._db.flush()
            notification = existing
            created = False
        else:
            notification = Notification(
                organization_id=organization_id,
                severity=severity,
                category=category,
                # Redacted on the way in as well as on the way out. The console
                # renders this table, and a credential quoted in a finding title
                # should not be sitting in it either.
                title=redact(title)[:300],
                body=redact(body),
                link_path=link_path,
                dedupe_key=dedupe_key,
                first_seen_at=now,
                last_seen_at=now,
                suppressed_until=now + _SUPPRESSION_WINDOW if dedupe_key else None,
                finding_id=finding_id,
                device_id=device_id,
                approval_request_id=approval_request_id,
                correlation_id=correlation_id(),
            )
            self._db.add(notification)
            await self._db.flush()
            created = True

        result = DispatchResult(notification_id=str(notification.id), created=created)
        if not deliver:
            return result

        await self._deliver(organization_id, notification, result)
        return result

    async def _deliver(
        self,
        organization_id: uuid.UUID,
        notification: Notification,
        result: DispatchResult,
    ) -> None:
        channels = (
            await self._db.execute(
                select(NotificationChannel).where(
                    NotificationChannel.organization_id == organization_id,
                    NotificationChannel.is_enabled.is_(True),
                )
            )
        ).scalars().all()

        if not channels:
            logger.info(
                "No enabled notification channel for organization %s; the alert is "
                "recorded and visible in the console only.",
                organization_id,
            )
            return

        message = Message.build(
            title=notification.title,
            body=notification.body,
            severity=notification.severity,
            link=notification.link_path,
            category=notification.category,
        )

        for channel in channels:
            if _rank(notification.severity) < _rank(channel.minimum_severity):
                result.skipped += 1
                self._db.add(
                    NotificationDelivery(
                        notification_id=notification.id,
                        channel_id=channel.id,
                        organization_id=organization_id,
                        status="skipped",
                    )
                )
                continue

            await self._send_through(channel, notification, message, result)

        await self._db.flush()

    async def _send_through(
        self,
        channel: NotificationChannel,
        notification: Notification,
        message: Message,
        result: DispatchResult,
    ) -> None:
        delivery = NotificationDelivery(
            notification_id=notification.id,
            channel_id=channel.id,
            organization_id=channel.organization_id,
            status="pending",
            attempt=1,
        )
        self._db.add(delivery)

        started = datetime.now(timezone.utc)
        try:
            implementation = get_channel(channel.channel_type)
            credential = await self._credential_for(channel)
            config = dict(channel.config or {})
            # Push tokens are held in the registration table, not on the channel,
            # so a revoked device stops receiving on its next send. Injected here
            # rather than stored on the channel config.
            if channel.channel_type == "push":
                config["tokens"] = await self._push_tokens(channel.organization_id)
            provider_id = await implementation.send(message, config, credential)
        except ChannelError as exc:
            self._record_failure(channel, delivery, exc, started)
            result.failed += 1
            result.errors.append(f"{channel.name}: {exc.message}")
            return
        except Exception as exc:
            # An unexpected fault is treated as retryable — it is more likely a
            # transient environment problem than a permanent rejection, and the
            # channel's consecutive-failure counter stops an endless retry.
            self._record_failure(
                channel, delivery, ChannelError(str(exc), retryable=True), started
            )
            result.failed += 1
            result.errors.append(f"{channel.name}: {exc}")
            logger.error(
                "Unexpected failure delivering through %s: %s",
                channel.name,
                exc,
                exc_info=True,
            )
            return

        now = datetime.now(timezone.utc)
        delivery.status = "sent"
        delivery.sent_at = now
        delivery.provider_message_id = provider_id
        delivery.latency_ms = int((now - started).total_seconds() * 1000)

        channel.consecutive_failures = 0
        channel.last_success_at = now
        channel.last_error = None
        result.delivered += 1

    def _record_failure(
        self,
        channel: NotificationChannel,
        delivery: NotificationDelivery,
        error: ChannelError,
        started: datetime,
    ) -> None:
        now = datetime.now(timezone.utc)
        delivery.status = "failed"
        delivery.error = error.message[:1000]
        delivery.latency_ms = int((now - started).total_seconds() * 1000)

        if error.retryable and delivery.attempt <= len(_RETRY_SCHEDULE):
            delivery.next_retry_at = now + timedelta(
                minutes=_RETRY_SCHEDULE[delivery.attempt - 1]
            )

        channel.consecutive_failures += 1
        channel.last_error = error.message[:500]

        if channel.consecutive_failures >= _MAX_CONSECUTIVE_FAILURES:
            channel.is_enabled = False
            channel.disabled_after_failures_at = now
            logger.error(
                "Notification channel %r disabled after %d consecutive failures: %s",
                channel.name,
                channel.consecutive_failures,
                error.message,
            )

    async def _credential_for(self, channel: NotificationChannel) -> Optional[str]:
        """
        Fetch this channel's credential from the vault at delivery time.

        Read per delivery rather than cached. A rotated credential then takes
        effect on the next send instead of at the next restart, and a revoked
        one stops working immediately — which is the whole point of revoking it.
        The read is audited with the channel as its purpose.
        """
        if not channel.credential_secret_name:
            return None
        try:
            return await self._vault.read_secret(
                organization_id=channel.organization_id,
                name=channel.credential_secret_name,
                actor_type="service",
                actor_role="notification",
                purpose=f"notification:{channel.name}",
            )
        except VaultError as exc:
            raise ChannelError(
                f"The credential for this channel could not be read: {exc.message}",
                # A missing or forbidden secret will not fix itself.
                retryable=False,
            )

    async def _push_tokens(self, organization_id: uuid.UUID) -> list[str]:
        """Enabled FCM registration tokens for this organization, read fresh."""
        rows = (
            await self._db.execute(
                select(PushRegistration.token).where(
                    PushRegistration.organization_id == organization_id,
                    PushRegistration.is_enabled.is_(True),
                )
            )
        ).scalars().all()
        return [t for t in rows if t]

    # ------------------------------------------------------------------
    # Channels
    # ------------------------------------------------------------------

    async def create_channel(
        self,
        organization_id: uuid.UUID,
        name: str,
        channel_type: str,
        config: dict[str, Any],
        credential_secret_name: Optional[str] = None,
        minimum_severity: str = "high",
        created_by: Optional[uuid.UUID] = None,
    ) -> NotificationChannel:
        """
        Register a delivery route.

        The configuration is validated here rather than at first use, so a
        misconfigured channel is refused while someone is looking at it instead
        of failing silently during the incident it was created for.
        """
        implementation = get_channel(channel_type)
        implementation.validate_config(config)

        if _rank(minimum_severity) == 0 and minimum_severity.lower() != "informational":
            raise NotificationError(
                f"Unknown severity {minimum_severity!r}.", code="INVALID_SEVERITY"
            )

        existing = (
            await self._db.execute(
                select(NotificationChannel).where(
                    NotificationChannel.organization_id == organization_id,
                    NotificationChannel.name == name,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            raise NotificationError(
                f"A channel named {name!r} already exists.", code="CHANNEL_EXISTS"
            )

        # Rejected rather than silently stored: a config dict is a plausible
        # place for someone to paste a password, and this is the moment to say
        # no rather than after it is in every backup.
        for key in config:
            if any(
                marker in key.lower()
                for marker in ("password", "secret", "token", "api_key", "credential")
            ):
                raise NotificationError(
                    f"'{key}' looks like a credential. Store it in the vault and "
                    f"reference it with credential_secret_name — channel "
                    f"configuration is not encrypted.",
                    code="CREDENTIAL_IN_CONFIG",
                )

        channel = NotificationChannel(
            organization_id=organization_id,
            name=name,
            channel_type=channel_type,
            config=config,
            credential_secret_name=credential_secret_name,
            minimum_severity=minimum_severity,
            created_by=created_by,
        )
        self._db.add(channel)
        await self._db.flush()
        logger.info("Notification channel %r (%s) created.", name, channel_type)
        return channel

    async def list_channels(
        self, organization_id: uuid.UUID
    ) -> list[dict[str, Any]]:
        channels = (
            await self._db.execute(
                select(NotificationChannel)
                .where(NotificationChannel.organization_id == organization_id)
                .order_by(NotificationChannel.name)
            )
        ).scalars().all()

        return [
            {
                "id": str(channel.id),
                "name": channel.name,
                "channel_type": channel.channel_type,
                # The config is returned because it holds no secrets by
                # construction — `create_channel` refuses credential-shaped keys.
                "config": channel.config,
                "credential_secret_name": channel.credential_secret_name,
                "is_enabled": channel.is_enabled,
                "minimum_severity": channel.minimum_severity,
                "consecutive_failures": channel.consecutive_failures,
                "last_success_at": (
                    channel.last_success_at.isoformat() if channel.last_success_at else None
                ),
                "last_error": channel.last_error,
                "auto_disabled": channel.disabled_after_failures_at is not None,
            }
            for channel in channels
        ]

    async def retry_pending(
        self, limit: int = 100, organization_id: Optional[uuid.UUID] = None
    ) -> int:
        """
        Re-attempt deliveries whose backoff has elapsed.

        Driven by a background sweep rather than by an in-process timer: a
        retry scheduled in fifteen minutes must survive a restart, and an
        in-memory timer would not.

        `organization_id` narrows the sweep to one tenant. The background job
        leaves it unset and works the whole queue, which is correct for a
        process acting on behalf of the platform; an operator triggering a
        retry by hand must not be able to reach into another tenant's queue,
        so the endpoint always passes it.
        """
        now = datetime.now(timezone.utc)
        query = select(NotificationDelivery).where(
            NotificationDelivery.status == "failed",
            NotificationDelivery.next_retry_at.is_not(None),
            NotificationDelivery.next_retry_at <= now,
        )
        if organization_id is not None:
            query = query.where(
                NotificationDelivery.organization_id == organization_id
            )

        due = (await self._db.execute(query.limit(limit))).scalars().all()

        retried = 0
        for delivery in due:
            channel = (
                await self._db.execute(
                    select(NotificationChannel).where(
                        NotificationChannel.id == delivery.channel_id
                    )
                )
            ).scalar_one_or_none()
            notification = (
                await self._db.execute(
                    select(Notification).where(Notification.id == delivery.notification_id)
                )
            ).scalar_one_or_none()

            if channel is None or notification is None or not channel.is_enabled:
                delivery.next_retry_at = None
                continue

            delivery.attempt += 1
            delivery.next_retry_at = None
            message = Message.build(
                title=notification.title,
                body=notification.body,
                severity=notification.severity,
                link=notification.link_path,
                category=notification.category,
            )
            started = datetime.now(timezone.utc)
            try:
                implementation = get_channel(channel.channel_type)
                credential = await self._credential_for(channel)
                config = dict(channel.config or {})
                if channel.channel_type == "push":
                    config["tokens"] = await self._push_tokens(channel.organization_id)
                delivery.provider_message_id = await implementation.send(
                    message, config, credential
                )
            except ChannelError as exc:
                self._record_failure(channel, delivery, exc, started)
                continue
            except Exception as exc:
                self._record_failure(
                    channel, delivery, ChannelError(str(exc), retryable=True), started
                )
                continue

            delivery.status = "sent"
            delivery.sent_at = datetime.now(timezone.utc)
            channel.consecutive_failures = 0
            channel.last_success_at = delivery.sent_at
            retried += 1

        if due:
            await self._db.flush()
        return retried

    async def acknowledge(
        self, organization_id: uuid.UUID, notification_id: uuid.UUID, user_id: uuid.UUID
    ) -> bool:
        notification = (
            await self._db.execute(
                select(Notification).where(
                    Notification.id == notification_id,
                    Notification.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if notification is None:
            return False
        notification.acknowledged_at = datetime.now(timezone.utc)
        notification.acknowledged_by = user_id
        await self._db.flush()
        return True

    async def stats(self, organization_id: uuid.UUID) -> dict[str, Any]:
        channels = await self.list_channels(organization_id)
        unacknowledged = int(
            (
                await self._db.execute(
                    select(func.count(Notification.id)).where(
                        Notification.organization_id == organization_id,
                        Notification.acknowledged_at.is_(None),
                    )
                )
            ).scalar_one()
            or 0
        )
        failed = int(
            (
                await self._db.execute(
                    select(func.count(NotificationDelivery.id)).where(
                        NotificationDelivery.organization_id == organization_id,
                        NotificationDelivery.status == "failed",
                    )
                )
            ).scalar_one()
            or 0
        )

        return {
            "channels": len(channels),
            "enabled_channels": sum(1 for c in channels if c["is_enabled"]),
            "auto_disabled_channels": sum(1 for c in channels if c["auto_disabled"]),
            "unacknowledged": unacknowledged,
            "failed_deliveries": failed,
            "available_channel_types": available_channels(),
            "covers_critical": any(
                c["is_enabled"] and _rank(c["minimum_severity"]) <= _rank("critical")
                for c in channels
            ),
        }

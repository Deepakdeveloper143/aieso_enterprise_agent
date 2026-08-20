from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class NotificationChannel(AuditableMixin, Base):
    """
    A configured delivery route.

    Credentials are **not** stored here. The channel holds a reference to a
    vault secret name, and the sender reads it at delivery time under an audited
    access. Putting an SMTP password or a Twilio token in this row would put it
    in every backup, every replica, and every `SELECT *` a support engineer runs.
    """

    __tablename__ = "notification_channels"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # email | webhook | slack | teams | sms | whatsapp | desktop
    channel_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)

    # Non-secret configuration: host, port, sender address, room id. Anything
    # that would be embarrassing rather than dangerous to disclose.
    config: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)
    # The vault secret holding this channel's credential, by name.
    credential_secret_name: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )

    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    # Only alerts at or above this severity are delivered here. A channel that
    # receives everything is a channel people mute.
    minimum_severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="high"
    )

    # Consecutive failures. A channel that keeps failing is disabled rather than
    # retried forever, because a dead webhook otherwise consumes the retry
    # budget that a working channel's transient failure needs.
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    disabled_after_failures_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_success_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_notification_channel_name"),
    )

    def __repr__(self) -> str:
        return f"<NotificationChannel name={self.name!r} type={self.channel_type!r}>"


class Notification(AuditableMixin, Base):
    """
    One alert, and what happened to it.

    Recorded before any delivery is attempted. The alert exists whether or not
    it reaches anybody — a failed send must not lose the fact that something
    happened, and the console reads this table rather than depending on email
    having worked.
    """

    __tablename__ = "notifications"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    # finding | approval | incident | device | budget | evaluation | system

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    # Where to look in the console. A notification that says something is wrong
    # without saying where costs the reader more than it saves.
    link_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # What this alert is about, so a recurrence collapses into it rather than
    # arriving again. A beaconing implant alerting every thirty seconds trains
    # people to mute the channel.
    dedupe_key: Mapped[Optional[str]] = mapped_column(String(160), nullable=True, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    # Set while a suppression window is open, so a recurrence updates the count
    # without re-sending.
    suppressed_until: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    finding_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    approval_request_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("approval_requests.id", ondelete="SET NULL"), nullable=True
    )

    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledged_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    __table_args__ = (
        UniqueConstraint("organization_id", "dedupe_key", name="uq_notification_dedupe"),
        Index("ix_notifications_org_created", "organization_id", "created_at"),
        Index("ix_notifications_unacknowledged", "organization_id", "acknowledged_at"),
    )

    def __repr__(self) -> str:
        return f"<Notification severity={self.severity!r} title={self.title[:40]!r}>"


class NotificationDelivery(AuditableMixin, Base):
    """
    One attempt to deliver one notification through one channel.

    Per attempt rather than a status column on the notification: an alert going
    to four channels can succeed on three, and a single status would have to
    pick one story. Knowing that email worked and the pager did not is the
    difference between "they were told" and "they were not".
    """

    __tablename__ = "notification_deliveries"

    notification_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    channel_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("notification_channels.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", index=True)
    # pending | sent | failed | suppressed | skipped
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    # Provider's own identifier, where one is returned. The only way to trace a
    # message on the provider's side when someone insists it never arrived.
    provider_message_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_retry_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index("ix_notification_deliveries_retry", "status", "next_retry_at"),
    )

    def __repr__(self) -> str:
        return f"<NotificationDelivery status={self.status!r} attempt={self.attempt}>"

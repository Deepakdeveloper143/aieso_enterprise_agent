from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import UUIDType


class PushRegistration(AuditableMixin, Base):
    """
    One device registered to receive Firebase Cloud Messaging push alerts.

    The stored `token` is a device *address*, not a secret — it lets FCM route a
    message to a browser/desktop install, and cannot be used to send. The FCM
    server key that authorises sending is never here; it lives in the vault and
    is referenced by the push channel. A revoked or replaced device is disabled
    here, and the notification service reads only enabled rows at send time, so
    a removed device stops receiving immediately.
    """

    __tablename__ = "push_registrations"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    token: Mapped[str] = mapped_column(String(512), nullable=False)
    # web | electron | android | ios
    platform: Mapped[str] = mapped_column(String(20), nullable=False, default="web")
    label: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    last_active_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "token", name="uq_push_registration_token"),
    )

    def __repr__(self) -> str:
        return f"<PushRegistration platform={self.platform!r} enabled={self.is_enabled}>"

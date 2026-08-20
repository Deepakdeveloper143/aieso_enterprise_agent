from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, func
from app.models.types import UUIDType
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base  # noqa: F401 – re-exported for subclass imports


class UUIDPrimaryKeyMixin:
    id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        primary_key=True,
        default=uuid.uuid4,
        sort_order=-100,
    )


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        sort_order=900,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
        sort_order=901,
    )


class AuditableMixin(UUIDPrimaryKeyMixin, TimestampMixin):
    """Combined mixin: UUID PK + timestamps. Base for most domain entities."""

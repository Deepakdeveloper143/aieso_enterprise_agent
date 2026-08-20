from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class Organization(AuditableMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(50), nullable=False, default="enterprise")
    industry: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    settings: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    license_key: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    license_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    max_devices: Mapped[int] = mapped_column(nullable=False, default=100)
    max_users: Mapped[int] = mapped_column(nullable=False, default=50)

    # Relationships
    users: Mapped[list["User"]] = relationship("User", back_populates="organization", lazy="noload")
    devices: Mapped[list["Device"]] = relationship("Device", back_populates="organization", lazy="noload")
    policies: Mapped[list["Policy"]] = relationship("Policy", back_populates="organization", lazy="noload")

    def __repr__(self) -> str:
        return f"<Organization id={self.id} name={self.name!r}>"

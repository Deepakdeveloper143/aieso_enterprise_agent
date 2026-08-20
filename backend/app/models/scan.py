from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class Scan(AuditableMixin, Base):
    __tablename__ = "scans"

    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(100), nullable=False)
    # full | quick | targeted | scheduled | on_demand
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending", index=True)
    # pending | running | completed | failed | cancelled
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    scan_config: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    initiated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    # Relationships
    device: Mapped[Optional["Device"]] = relationship("Device", back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship("Finding", back_populates="scan", lazy="noload")

    def __repr__(self) -> str:
        return f"<Scan id={self.id} type={self.scan_type!r} status={self.status!r}>"

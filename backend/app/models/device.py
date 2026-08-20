from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, String
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class Device(AuditableMixin, Base):
    __tablename__ = "devices"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    os_type: Mapped[str] = mapped_column(String(50), nullable=False, default="windows")
    os_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    os_build: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    agent_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="offline", index=True
    )
    # offline | online | isolated | maintenance
    is_isolated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_score: Mapped[float] = mapped_column(nullable=False, default=0.0)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    first_enrolled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tags: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=list)
    hardware_info: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    location: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    department: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    assigned_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    # Relationships
    organization: Mapped["Organization"] = relationship("Organization", back_populates="devices")
    agents: Mapped[list["AgentRecord"]] = relationship("AgentRecord", back_populates="device", lazy="noload")
    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="device", lazy="noload")

    def __repr__(self) -> str:
        return f"<Device id={self.id} hostname={self.hostname!r} status={self.agent_status!r}>"

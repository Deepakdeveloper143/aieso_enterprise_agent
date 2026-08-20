from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, String
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class AgentRecord(AuditableMixin, Base):
    """Persistent record of a running AI-ESO agent instance."""

    __tablename__ = "agents"

    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    agent_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # security | network | quantum | github | cloud | identity | threat_intelligence
    # compliance | incident_response | vulnerability | rag_knowledge | memory
    # document | ocr | reporting | notification | plugin | secure_vault
    # planning | executor | router | reflection | verification
    version: Mapped[str] = mapped_column(String(50), nullable=False, default="1.0.0")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="idle", index=True)
    # idle | running | paused | error | stopped
    last_heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    current_task_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    metrics: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    # tasks_completed, tasks_failed, avg_duration_ms, error_count
    config: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    capabilities: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    error_message: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)

    # Relationships
    device: Mapped[Optional["Device"]] = relationship("Device", back_populates="agents")

    def __repr__(self) -> str:
        return f"<AgentRecord id={self.id} type={self.agent_type!r} status={self.status!r}>"

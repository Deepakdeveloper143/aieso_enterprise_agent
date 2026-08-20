from __future__ import annotations

import uuid
from typing import Optional

from sqlalchemy import ForeignKey, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin


class AuditLog(AuditableMixin, Base):
    """Immutable audit trail for every system action."""

    __tablename__ = "audit_logs"

    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    # user | agent | system | supervisor
    actor_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    actor_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    resource_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    resource_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success")
    # success | failure | blocked | partial
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="info")
    # info | warning | error | critical
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    request_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    # "metadata" is reserved by SQLAlchemy's declarative base
    audit_metadata: Mapped[Optional[dict]] = mapped_column(
        "metadata", JSONBType, nullable=True, default=dict
    )
    before_state: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)
    after_state: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    def __repr__(self) -> str:
        return f"<AuditLog id={self.id} action={self.action!r} actor={self.actor_id!r}>"


class Report(AuditableMixin, Base):
    __tablename__ = "reports"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # executive_summary | soc_daily | compliance | incident | threat_intelligence | risk
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    period_start: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    period_end: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    content: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="generating", index=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    generated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    model_used: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    def __repr__(self) -> str:
        return f"<Report id={self.id} type={self.report_type!r} status={self.status!r}>"

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class WorkflowState(AuditableMixin, Base):
    """Tracks the 14-stage remediation workflow for each finding."""

    __tablename__ = "workflow_states"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    current_stage: Mapped[str] = mapped_column(String(50), nullable=False, default="detect", index=True)
    # detect | classify | explain | recommend | risk_assessment | impact_analysis
    # rollback_plan | user_approval | execute | verify | rescan | audit
    # executive_report | continuous_monitoring | completed | failed | rejected
    previous_stage: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    stage_data: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    is_terminal: Mapped[bool] = mapped_column(nullable=False, default=False)
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    transition_count: Mapped[int] = mapped_column(nullable=False, default=0)
    approved_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rejected_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    rejected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    approval_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    auto_remediate: Mapped[bool] = mapped_column(nullable=False, default=False)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="workflow_states")
    transitions: Mapped[list["WorkflowTransition"]] = relationship(
        "WorkflowTransition", back_populates="workflow_state", lazy="noload"
    )

    def __repr__(self) -> str:
        return f"<WorkflowState id={self.id} finding={self.finding_id} stage={self.current_stage!r}>"


class WorkflowTransition(AuditableMixin, Base):
    """Immutable log of every stage transition."""

    __tablename__ = "workflow_transitions"

    workflow_state_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("workflow_states.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_stage: Mapped[str] = mapped_column(String(50), nullable=False)
    to_stage: Mapped[str] = mapped_column(String(50), nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(100), nullable=False)
    # agent_type or "user:<user_id>"
    # "metadata" is reserved by SQLAlchemy's declarative base
    transition_metadata: Mapped[Optional[dict]] = mapped_column(
        "metadata", JSONBType, nullable=True, default=dict
    )

    workflow_state: Mapped["WorkflowState"] = relationship(
        "WorkflowState", back_populates="transitions"
    )


class ApprovalRequest(AuditableMixin, Base):
    __tablename__ = "approval_requests"

    workflow_state_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("workflow_states.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    action_summary: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending", index=True)
    # pending | approved | rejected | expired | cancelled
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<ApprovalRequest id={self.id} status={self.status!r}>"


class Policy(AuditableMixin, Base):
    __tablename__ = "policies"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    policy_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # auto_remediate | alert_threshold | scan_schedule | compliance | retention
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rules: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    is_enabled: Mapped[bool] = mapped_column(nullable=False, default=True)
    priority: Mapped[int] = mapped_column(nullable=False, default=100)
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    organization: Mapped["Organization"] = relationship("Organization", back_populates="policies")

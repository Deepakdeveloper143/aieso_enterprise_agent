from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class Investigation(AuditableMixin, Base):
    """
    One multi-agent investigation.

    Persisted at creation and updated at every stage transition, so an
    investigation survives a process restart. That is not a nicety: agents run
    for minutes, and an orchestration that lived only in memory would lose the
    record of what had already been examined every time the API was redeployed
    — leaving an operator unable to tell a half-finished incident response from
    one that never started.
    """

    __tablename__ = "investigations"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_type: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    stage: Mapped[str] = mapped_column(
        String(30), nullable=False, default="created", index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )

    # The resolved plan, stored as submitted so the graph that actually ran can
    # be reconstructed later. A playbook may change; what this investigation did
    # must not change with it.
    plan: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)
    parameters: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)

    findings_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_persisted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    approvals_raised: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    highest_severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # Set when correlation found the same asset or indicator across agents.
    correlation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Whether the prose above came from a model. Every number on this row is
    # computed from agent output either way — the model is never asked what the
    # findings were.
    explanation_ai_generated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    recommendations: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)

    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    error: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    cancelled_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # Cancellation is requested in the database, not only in memory.
    #
    # The scheduler running an investigation is an object in one process. A
    # cancel request that lands on a different instance behind a load balancer
    # can reach that object no other way, so it is recorded here and the owning
    # instance picks it up at its next task boundary. Without this, cancelling
    # worked only when the request happened to hit the right server — which is
    # to say, unreliably.
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    cancel_requested_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    escalation_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    initiated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)

    __table_args__ = (
        Index("ix_investigations_org_stage", "organization_id", "stage"),
        Index("ix_investigations_org_created", "organization_id", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<Investigation type={self.investigation_type!r} stage={self.stage!r} "
            f"findings={self.findings_total}>"
        )


class InvestigationTask(AuditableMixin, Base):
    """
    One agent invocation within an investigation.

    Recorded per task rather than rolled into the parent, because an
    investigation where three agents succeeded and one timed out is a different
    thing from one where everything worked, and a single status on the parent
    would have to pick a story.
    """

    __tablename__ = "investigation_tasks"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    task_key: Mapped[str] = mapped_column(String(60), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    # pending | running | succeeded | failed | skipped | cancelled | timed_out
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="pending", index=True
    )
    depends_on: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    optional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)

    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Severity counts only. The findings themselves live in the findings table
    # once the pipeline has processed them; duplicating their content here
    # would create a second copy nobody keeps in step.
    severity_counts: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    # Why a task did not run — a failed required dependency, a missing agent.
    skip_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    __table_args__ = (
        Index("ix_investigation_tasks_inv_status", "investigation_id", "status"),
    )

    def __repr__(self) -> str:
        return (
            f"<InvestigationTask key={self.task_key!r} agent={self.agent_type!r} "
            f"status={self.status!r}>"
        )


class InvestigationTransition(AuditableMixin, Base):
    """
    Every stage change, appended.

    The parent row carries only the current stage; reconstructing how an
    investigation reached it — and how long each stage took — is what an
    after-action review actually needs, and it cannot be recovered from a
    single mutable column.
    """

    __tablename__ = "investigation_transitions"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    from_stage: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    to_stage: Mapped[str] = mapped_column(String(30), nullable=False)
    note: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    def __repr__(self) -> str:
        return f"<InvestigationTransition {self.from_stage} -> {self.to_stage}>"

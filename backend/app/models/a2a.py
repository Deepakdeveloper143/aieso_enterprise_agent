from __future__ import annotations

import uuid
from typing import Optional

from sqlalchemy import ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class A2ATaskRecord(AuditableMixin, Base):
    """
    One A2A task, persisted.

    A2A tasks are recorded so a chain — Supervisor → Security → Vulnerability →
    Threat Intel → Verification — can be reconstructed after the fact by
    `correlation_id`, and so an audit can answer "which agent asked which agent
    to do what, and did it succeed". The primary key is the envelope's own
    `task_id`, so the message and its record share one identity.
    """

    __tablename__ = "a2a_tasks"

    # The envelope task_id is the primary key — one identity for message and row.
    id: Mapped[str] = mapped_column(  # type: ignore[assignment]
        "task_id", String(64), primary_key=True
    )
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    parent_task_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)

    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True
    )

    sender_agent: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    recipient_agent: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    task_type: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="created", index=True)

    requested_capabilities: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=5)

    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)

    __table_args__ = (
        Index("ix_a2a_tasks_corr_created", "correlation_id", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<A2ATaskRecord {self.sender_agent}->{self.recipient_agent} "
            f"status={self.status!r}>"
        )


class A2ATaskEvent(AuditableMixin, Base):
    """
    An append-only lifecycle event for an A2A task.

    The task row carries the current status; this carries how it got there —
    created → dispatched → accepted → running → completed/failed — which is
    what a live view and an after-action review actually render.
    """

    __tablename__ = "a2a_task_events"

    a2a_task_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("a2a_tasks.task_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event: Mapped[str] = mapped_column(String(30), nullable=False)
    detail: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    def __repr__(self) -> str:
        return f"<A2ATaskEvent {self.event!r} task={self.a2a_task_id}>"

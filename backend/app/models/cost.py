from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class LLMUsageRecord(AuditableMixin, Base):
    """
    One billable model invocation.

    Recorded per call rather than aggregated on write, because the questions
    asked of this table are not known in advance — "which agent is spending
    the most", "what did this incident cost to investigate", "why did last
    Tuesday spike" — and each needs a different grouping of the same rows.
    Aggregates are derived; the row is the source of truth.
    """

    __tablename__ = "llm_usage_records"

    # Nullable because some calls are genuinely system-scoped: a scheduled
    # health summary belongs to no tenant. Those rows are excluded from
    # chargeback and reported separately rather than assigned to an arbitrary
    # organization.
    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    provider: Mapped[str] = mapped_column(String(40), nullable=False, default="groq")
    model: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    # What the call was for — 'assistant_chat', 'explain_finding',
    # 'executive_report', 'correlate_threats'. The dimension that turns a total
    # into an answerable question.
    operation: Mapped[str] = mapped_column(String(80), nullable=False, index=True)

    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Millionths of a US dollar. An integer so sums are exact; BigInteger
    # because a busy tenant crosses the 32-bit range at roughly $2,000.
    cost_micro_usd: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # True when the rate came from the fallback table rather than a published
    # figure for this exact model. A cost report that cannot distinguish the
    # two invites someone to bill from a guess.
    is_estimated_cost: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success", index=True)
    # success | error | blocked | rate_limited
    error_code: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)

    # Correlation identifiers, so a cost can be traced back to the request,
    # workflow, or conversation that incurred it.
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    request_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    chat_session_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, nullable=True, index=True
    )
    workflow_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)
    agent_type: Mapped[Optional[str]] = mapped_column(String(60), nullable=True, index=True)

    usage_metadata: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    __table_args__ = (
        # The two queries this table exists to answer: spend for a tenant over
        # a period, and spend broken down by operation over a period.
        Index("ix_llm_usage_org_created", "organization_id", "created_at"),
        Index("ix_llm_usage_org_operation_created", "organization_id", "operation", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<LLMUsageRecord model={self.model!r} operation={self.operation!r} "
            f"tokens={self.total_tokens} micros={self.cost_micro_usd}>"
        )


class CostBudget(AuditableMixin, Base):
    """
    A spending ceiling for one organization over one period.

    Enforcement is a per-budget decision rather than a global switch: an
    organization may want a hard stop on the assistant while leaving automated
    analysis uncapped, and the reverse is equally reasonable. Where a budget is
    not enforced it still alerts, which is the useful default — refusing to
    answer a question during an active incident because a monthly cap was
    reached is its own kind of outage.
    """

    __tablename__ = "cost_budgets"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    period: Mapped[str] = mapped_column(String(20), nullable=False, default="monthly")
    # daily | weekly | monthly
    limit_micro_usd: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # Scope the budget to one operation, or leave null for everything.
    operation: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)

    enforced: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    alert_threshold_ratio: Mapped[float] = mapped_column(
        Numeric(4, 3), nullable=False, default=0.8
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    # When the threshold alert was last raised, so an organization sitting at
    # 85% for a fortnight is notified once rather than on every call.
    last_alert_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_alert_ratio: Mapped[Optional[float]] = mapped_column(Numeric(6, 3), nullable=True)

    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    notes: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    __table_args__ = (
        # One active budget per organization, period, and scope. Two budgets
        # covering the same spend would each see the full total and disagree
        # about whether the limit was reached.
        UniqueConstraint(
            "organization_id", "period", "operation", name="uq_cost_budget_scope"
        ),
    )

    def __repr__(self) -> str:
        return (
            f"<CostBudget org={self.organization_id} period={self.period!r} "
            f"limit_micros={self.limit_micro_usd} enforced={self.enforced}>"
        )

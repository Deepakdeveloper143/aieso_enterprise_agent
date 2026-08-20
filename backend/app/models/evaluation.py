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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class EvaluationRun(AuditableMixin, Base):
    """
    One execution of an agent evaluation suite.

    Detection agents degrade quietly. A scanner that stops recognizing a
    persistence technique after a Windows update still returns successfully,
    still reports zero findings, and still looks healthy on every dashboard —
    the absence of an alert is indistinguishable from safety. Running fixed
    cases with known answers is the only way that failure becomes visible.

    Runs are persisted rather than reported and discarded so scores can be
    compared over time. A single score answers "is it working"; a series
    answers "did we break it", which is the more common question.
    """

    __tablename__ = "evaluation_runs"

    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True
    )
    triggered_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    suite: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    agent_type: Mapped[Optional[str]] = mapped_column(String(60), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running", index=True)
    # running | completed | failed | cancelled

    total_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    passed_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errored_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Detection quality. Precision and recall are both recorded because they
    # fail in opposite directions and a single number hides which: an agent
    # that reports everything has perfect recall and is useless, one that
    # reports nothing has perfect precision and is worse.
    precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # Of the findings correctly detected, how many were given the right
    # severity. Severity drives the approval gate, so getting it wrong changes
    # who is allowed to authorize the fix.
    severity_accuracy: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    overall_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)

    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    p95_case_duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    passed_threshold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    threshold: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)

    # Set when this run scored materially worse than the previous one for the
    # same suite, which is the signal a scheduled run exists to produce.
    is_regression: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    previous_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failure_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # Agent version and platform, so a score is interpretable later. A drop
    # after an agent upgrade and a drop after an OS update need different
    # responses, and without this the run cannot tell them apart.
    environment: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    case_results: Mapped[list["EvaluationCaseResult"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="EvaluationCaseResult.case_name",
    )

    __table_args__ = (
        Index("ix_evaluation_runs_suite_created", "suite", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<EvaluationRun suite={self.suite!r} score={self.overall_score:.3f} "
            f"status={self.status!r}>"
        )


class EvaluationCaseResult(AuditableMixin, Base):
    """
    The outcome of one case within a run.

    Held per case rather than only in aggregate because an aggregate cannot be
    acted on. "Recall fell to 0.7" is a number; "the reverse-shell case and the
    scheduled-task-persistence case stopped matching" is a bug report.
    """

    __tablename__ = "evaluation_case_results"

    run_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("evaluation_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    case_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    agent_type: Mapped[str] = mapped_column(String(60), nullable=False)
    category: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="passed", index=True)
    # passed | failed | errored | skipped

    expected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    true_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_negatives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    severity_matches: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Names of the expectations that were not met, so a failure is readable
    # without reconstructing the case.
    missed_expectations: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    unexpected_findings: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    run: Mapped[EvaluationRun] = relationship(back_populates="case_results")

    def __repr__(self) -> str:
        return f"<EvaluationCaseResult case={self.case_name!r} status={self.status!r}>"

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin


class Finding(AuditableMixin, Base):
    __tablename__ = "findings"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    finding_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # malware | ransomware | vulnerability | misconfiguration | secret_exposure
    # suspicious_process | network_anomaly | quantum_risk | compliance_gap | identity_risk
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    # critical | high | medium | low | informational
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    raw_data: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True, index=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    asset_path: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    remediation_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="open", index=True
    )
    # open | in_workflow | approved | executing | resolved | suppressed | false_positive
    suppression_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    false_positive_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    tags: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)

    # Stable identity for the underlying condition, so a finding that recurs on
    # every scan updates one record instead of spawning a duplicate workflow and
    # approval request each time.
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True, default="")
    occurrence_count: Mapped[int] = mapped_column(nullable=False, default=1)
    first_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    # Relationships
    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings")
    ai_explanation: Mapped[Optional["AIExplanation"]] = relationship(
        "AIExplanation", back_populates="finding", uselist=False, lazy="noload"
    )
    recommendation: Mapped[Optional["Recommendation"]] = relationship(
        "Recommendation", back_populates="finding", uselist=False, lazy="noload"
    )
    workflow_states: Mapped[list["WorkflowState"]] = relationship(
        "WorkflowState", back_populates="finding", lazy="noload"
    )

    def __repr__(self) -> str:
        return f"<Finding id={self.id} type={self.finding_type!r} severity={self.severity!r}>"


class AIExplanation(AuditableMixin, Base):
    __tablename__ = "ai_explanations"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    attack_chain: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    business_impact: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    model_used: Mapped[str] = mapped_column(String(100), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(nullable=False, default=0)
    latency_ms: Mapped[int] = mapped_column(nullable=False, default=0)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="ai_explanation")


class Recommendation(AuditableMixin, Base):
    __tablename__ = "recommendations"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    steps: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    risk_assessment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    impact_analysis: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rollback_plan: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    effort_estimate: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    # immediate | hours | days | planned
    requires_approval: Mapped[bool] = mapped_column(nullable=False, default=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="recommendation")

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin


class ComplianceFramework(AuditableMixin, Base):
    __tablename__ = "compliance_frameworks"

    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    # ISO 27001 | NIST CSF | PCI DSS | HIPAA | GDPR | SOC2
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    control_count: Mapped[int] = mapped_column(nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class ComplianceAssessment(AuditableMixin, Base):
    __tablename__ = "compliance_assessments"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    framework_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("compliance_frameworks.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="in_progress", index=True)
    # in_progress | completed | failed
    overall_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    compliant_count: Mapped[int] = mapped_column(nullable=False, default=0)
    non_compliant_count: Mapped[int] = mapped_column(nullable=False, default=0)
    not_applicable_count: Mapped[int] = mapped_column(nullable=False, default=0)
    partial_count: Mapped[int] = mapped_column(nullable=False, default=0)
    assessment_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_assessment_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_summary: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    gaps: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    conducted_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class ComplianceControl(AuditableMixin, Base):
    __tablename__ = "compliance_controls"

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("compliance_assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    control_id: Mapped[str] = mapped_column(String(100), nullable=False)
    control_name: Mapped[str] = mapped_column(String(512), nullable=False)
    control_description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="not_assessed")
    # compliant | non_compliant | partial | not_applicable | not_assessed
    evidence: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    finding_ids: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_assessment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

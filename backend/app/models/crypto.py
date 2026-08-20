from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from app.models.types import JSONBType, UUIDType
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin


class CryptoInventoryItem(AuditableMixin, Base):
    """A discovered cryptographic asset (certificate, key, algorithm usage)."""

    __tablename__ = "crypto_inventory"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    # certificate | ssh_key | api_key | tls_config | algorithm | vault_secret
    # signing_key | encryption_key | hmac_key
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    algorithm: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    # RSA-2048 | RSA-4096 | AES-256 | ECDSA-P256 | ML-KEM-768 | ML-DSA-65 | SHA-256 | MD5 ...
    key_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    location: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    # file path, registry key, service name, github repo, etc.
    fingerprint: Mapped[Optional[str]] = mapped_column(String(512), nullable=True, index=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_expired: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_quantum_safe: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    quantum_risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown", index=True)
    # unknown | safe | low | medium | high | critical
    quantum_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_self_signed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    issuer: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    subject: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    san: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    usage_context: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    raw_metadata: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)

    def __repr__(self) -> str:
        return f"<CryptoInventoryItem id={self.id} type={self.asset_type!r} algo={self.algorithm!r}>"


class CBOMEntry(AuditableMixin, Base):
    """Cryptographic Bill of Materials entry."""

    __tablename__ = "cbom"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    crypto_item_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("crypto_inventory.id", ondelete="CASCADE"), nullable=False
    )
    component_name: Mapped[str] = mapped_column(String(512), nullable=False)
    component_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    component_type: Mapped[str] = mapped_column(String(50), nullable=False)
    # library | service | protocol | container | application
    dependency_path: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    nist_pqc_migration_status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="not_started", index=True
    )
    # not_started | assessed | planning | in_progress | completed | exempt


class QuantumReadinessAssessment(AuditableMixin, Base):
    __tablename__ = "quantum_readiness_assessments"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    overall_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    total_assets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    quantum_safe_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    at_risk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expired_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    harvest_now_decrypt_later_risk: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    migration_timeline_months: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommendations: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True, default=list)
    generated_by_model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.agents.quantum.crypto_algorithms import (
    AlgorithmAssessment,
    QuantumRisk,
    assess_algorithm,
)
from app.agents.scanner_base import BaseScanner, ScannerContext
from app.core.base_agent import AgentFinding

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "CryptoAsset",
    "asset_to_finding",
    "HNDL_SENSITIVE_CONTEXTS",
]

# Contexts where the protected data stays sensitive for years. These are the
# assets that matter for harvest-now-decrypt-later: traffic captured today can
# be stored until a quantum computer exists, so anything whose confidentiality
# must outlast the hardware is already exposed.
HNDL_SENSITIVE_CONTEXTS: frozenset[str] = frozenset({
    "tls_server", "vpn", "code_signing", "document_signing",
    "backup_encryption", "database_encryption", "archive",
})

_SEVERITY_BY_RISK: dict[QuantumRisk, str] = {
    QuantumRisk.CRITICAL: "critical",
    QuantumRisk.HIGH: "high",
    QuantumRisk.MEDIUM: "medium",
    QuantumRisk.LOW: "low",
    QuantumRisk.UNKNOWN: "medium",
    QuantumRisk.SAFE: "informational",
}


@dataclass
class CryptoAsset:
    """
    A discovered cryptographic asset.

    Shaped to map directly onto CryptoInventoryItem so the pipeline can persist
    it without a second translation layer.
    """

    asset_type: str  # certificate | ssh_key | tls_config | api_key | algorithm
    name: str
    algorithm: Optional[str] = None
    key_size: Optional[int] = None
    location: Optional[str] = None
    fingerprint: Optional[str] = None
    expires_at: Optional[datetime] = None
    is_self_signed: bool = False
    issuer: Optional[str] = None
    subject: Optional[str] = None
    san: list[str] = field(default_factory=list)
    usage_context: Optional[str] = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def assessment(self) -> AlgorithmAssessment:
        return assess_algorithm(self.algorithm, self.key_size)

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires < datetime.now(timezone.utc)

    @property
    def days_until_expiry(self) -> Optional[int]:
        if self.expires_at is None:
            return None
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return (expires - datetime.now(timezone.utc)).days

    @property
    def is_harvest_sensitive(self) -> bool:
        return (self.usage_context or "") in HNDL_SENSITIVE_CONTEXTS

    def to_inventory_dict(self) -> dict[str, Any]:
        assessment = self.assessment
        return {
            "asset_type": self.asset_type,
            "name": self.name[:512],
            "algorithm": assessment.algorithm or self.algorithm,
            "key_size": self.key_size,
            "location": (self.location or "")[:1024] or None,
            "fingerprint": (self.fingerprint or "")[:512] or None,
            "expires_at": self.expires_at,
            "is_expired": self.is_expired,
            "is_quantum_safe": assessment.is_quantum_safe,
            "quantum_risk_level": assessment.risk.value,
            "is_self_signed": self.is_self_signed,
            "issuer": (self.issuer or "")[:512] or None,
            "subject": (self.subject or "")[:512] or None,
            "san": self.san[:50],
            "usage_context": self.usage_context,
            "raw_metadata": {**self.raw_metadata, "assessment": assessment.to_dict()},
        }


def asset_to_finding(asset: CryptoAsset) -> Optional[AgentFinding]:
    """
    Turn an at-risk asset into a finding.

    Quantum-safe assets are inventoried but produce no finding: an already
    migrated asset is not work to do, and reporting it would make the queue
    grow with the size of the estate rather than with its risk.
    """
    assessment = asset.assessment
    if assessment.is_quantum_safe and not asset.is_expired:
        return None

    severity = _SEVERITY_BY_RISK.get(assessment.risk, "medium")
    tags = ["quantum", "cryptography", asset.asset_type]
    parts: list[str] = []

    if asset.is_expired:
        # An expired certificate is a live outage or trust failure, which
        # outranks a migration deadline years away.
        severity = "high"
        tags.append("expired")
        parts.append(
            f"This asset expired on {asset.expires_at:%Y-%m-%d} and is no longer valid."
        )

    parts.append(assessment.rationale)

    if assessment.classically_broken:
        tags.append("classically_broken")
        parts.append(
            "This is not only a post-quantum concern: the algorithm is already "
            "broken by classical cryptanalysis and needs replacing now."
        )

    if asset.is_harvest_sensitive and not assessment.is_quantum_safe:
        tags.append("harvest_now_decrypt_later")
        parts.append(
            "Because this protects data in a context where confidentiality must "
            "outlast the hardware, it is exposed to harvest-now-decrypt-later: "
            "an adversary can record the traffic today and decrypt it once a "
            "cryptographically relevant quantum computer exists. The migration "
            "deadline for this asset is therefore earlier than the arrival of "
            "such a machine."
        )

    if assessment.replacement:
        parts.append(f"Recommended replacement: {assessment.replacement}.")
    if assessment.notes:
        parts.append(assessment.notes)

    location = asset.location or asset.name

    return AgentFinding(
        finding_type="quantum_vulnerable_crypto",
        severity=severity,
        title=f"{assessment.algorithm or 'Unidentified algorithm'} in use by {asset.name[:120]}",
        description="\n\n".join(parts),
        raw_data={
            "asset_type": asset.asset_type,
            "algorithm": assessment.algorithm,
            "key_size": asset.key_size,
            "location": location,
            "fingerprint": asset.fingerprint,
            "expires_at": asset.expires_at.isoformat() if asset.expires_at else None,
            "days_until_expiry": asset.days_until_expiry,
            "usage_context": asset.usage_context,
            "harvest_sensitive": asset.is_harvest_sensitive,
            "assessment": assessment.to_dict(),
            **asset.raw_metadata,
        },
        mitre_tactic="Collection",
        # Nearest ATT&CK mapping: adversary-in-the-middle / captured traffic.
        mitre_technique="T1557",
        asset_path=location,
        confidence_score=0.95 if assessment.risk is not QuantumRisk.UNKNOWN else 0.5,
        tags=tags,
    )

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

# Risk scoring is deliberately deterministic rather than LLM-derived: the score
# drives approval routing and prioritization, so it must be reproducible,
# auditable, and available even when the LLM is unreachable.

_SEVERITY_BASE: dict[str, float] = {
    "critical": 90.0,
    "high": 70.0,
    "medium": 45.0,
    "low": 20.0,
    "informational": 5.0,
}

# Tags that indicate an attack is underway rather than a latent weakness.
_ACTIVE_INCIDENT_TAGS: frozenset[str] = frozenset({
    "active_incident",
    "confirmed",
    "ioc_match",
})

# Tags marking a heuristic that is useful for correlation but weak alone.
_LOW_CONFIDENCE_TAGS: frozenset[str] = frozenset({
    "low_confidence",
    "heuristic",
})

# Techniques that grant durable or privileged access, raising urgency.
_HIGH_IMPACT_TECHNIQUES: frozenset[str] = frozenset({
    "T1486",     # Data Encrypted for Impact (ransomware)
    "T1490",     # Inhibit System Recovery
    "T1546.008", # Accessibility backdoor
    "T1547.004", # Winlogon helper DLL
    "T1562.001", # Impair defenses
    "T1036.005", # Masquerading as a trusted system binary
})


@dataclass
class RiskAssessment:
    score: float
    band: str  # critical | high | medium | low | minimal
    factors: list[str] = field(default_factory=list)
    requires_approval: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 1),
            "band": self.band,
            "factors": self.factors,
            "requires_approval": self.requires_approval,
        }


def _band_for(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "minimal"


def score_finding(
    severity: str,
    confidence_score: float = 1.0,
    false_positive_score: float = 0.0,
    tags: Optional[list[str]] = None,
    mitre_technique: Optional[str] = None,
    cvss_score: Optional[float] = None,
    occurrence_count: int = 1,
    device_risk_score: float = 0.0,
) -> RiskAssessment:
    """
    Combine a finding's attributes into a 0-100 risk score.

    Confidence scales the base severity rather than being added to it: a
    low-confidence critical finding should not outrank a certain high one,
    which is what an additive model would produce.
    """
    factors: list[str] = []
    tag_set = {t.lower() for t in (tags or [])}

    base = _SEVERITY_BASE.get(severity.lower(), 20.0)
    factors.append(f"severity '{severity}' contributes a base of {base:.0f}")

    score = base * max(0.0, min(1.0, confidence_score))
    if confidence_score < 1.0:
        factors.append(f"scaled by detection confidence {confidence_score:.0%}")

    if cvss_score is not None:
        # CVSS is a published, vendor-agreed measure; when present let it pull
        # the score toward its own scale rather than ignoring it.
        cvss_equivalent = cvss_score * 10.0
        score = (score + cvss_equivalent) / 2
        factors.append(f"blended with CVSS {cvss_score} ({cvss_equivalent:.0f}/100)")

    if tag_set & _ACTIVE_INCIDENT_TAGS:
        score += 12.0
        factors.append("evidence of an active incident rather than a latent weakness (+12)")

    if mitre_technique in _HIGH_IMPACT_TECHNIQUES:
        score += 8.0
        factors.append(f"technique {mitre_technique} grants durable or privileged access (+8)")

    if tag_set & _LOW_CONFIDENCE_TAGS:
        score -= 10.0
        factors.append("heuristic signal that is weak in isolation (-10)")

    if occurrence_count > 5:
        score += 5.0
        factors.append(f"recurred {occurrence_count} times without remediation (+5)")

    if device_risk_score > 50:
        score += 5.0
        factors.append(f"host already carries an elevated risk score of {device_risk_score:.0f} (+5)")

    if false_positive_score > 0:
        penalty = false_positive_score * 40.0
        score -= penalty
        factors.append(f"reduced for false-positive likelihood ({-penalty:.0f})")

    score = max(0.0, min(100.0, score))
    band = _band_for(score)

    return RiskAssessment(
        score=score,
        band=band,
        factors=factors,
        # Everything requires approval by default; only policy can waive it.
        requires_approval=True,
    )

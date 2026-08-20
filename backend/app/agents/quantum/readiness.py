from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable

from app.agents.quantum.crypto_algorithms import RISK_WEIGHT, QuantumRisk, assess_algorithm
from app.agents.quantum.scanners.base import CryptoAsset

# Migration urgency follows Mosca's inequality: if the time data must stay
# secret, plus the time needed to migrate, exceeds the time until a
# cryptographically relevant quantum computer exists, then migration is already
# late. The horizon below is a planning assumption, not a prediction — NIST's
# guidance is to deprecate quantum-vulnerable algorithms by 2030 and disallow
# them by 2035, which is what these thresholds encode.
NIST_DEPRECATION_YEAR = 2030
NIST_DISALLOWED_YEAR = 2035


@dataclass
class MigrationItem:
    asset_name: str
    asset_type: str
    current_algorithm: str
    recommended_algorithm: str
    priority: str  # immediate | high | medium | low
    rationale: str
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_name": self.asset_name,
            "asset_type": self.asset_type,
            "current_algorithm": self.current_algorithm,
            "recommended_algorithm": self.recommended_algorithm,
            "priority": self.priority,
            "rationale": self.rationale,
            "location": self.location,
        }


@dataclass
class ReadinessReport:
    overall_score: float  # 0-100, higher is more ready
    total_assets: int
    quantum_safe_count: int
    at_risk_count: int
    expired_count: int
    classically_broken_count: int
    harvest_sensitive_count: int
    harvest_now_decrypt_later_risk: str
    migration_timeline_months: int
    summary: str
    recommendations: list[MigrationItem] = field(default_factory=list)
    algorithm_breakdown: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_score": round(self.overall_score, 1),
            "total_assets": self.total_assets,
            "quantum_safe_count": self.quantum_safe_count,
            "at_risk_count": self.at_risk_count,
            "expired_count": self.expired_count,
            "classically_broken_count": self.classically_broken_count,
            "harvest_sensitive_count": self.harvest_sensitive_count,
            "harvest_now_decrypt_later_risk": self.harvest_now_decrypt_later_risk,
            "migration_timeline_months": self.migration_timeline_months,
            "summary": self.summary,
            "recommendations": [r.to_dict() for r in self.recommendations],
            "algorithm_breakdown": self.algorithm_breakdown,
        }


def _harvest_risk_band(harvest_sensitive: int, total: int) -> str:
    if total == 0 or harvest_sensitive == 0:
        return "low"
    ratio = harvest_sensitive / total
    if ratio >= 0.5:
        return "critical"
    if ratio >= 0.25:
        return "high"
    if ratio >= 0.1:
        return "medium"
    return "low"


def _priority_for(asset: CryptoAsset) -> tuple[str, str]:
    assessment = asset.assessment

    if assessment.classically_broken:
        return (
            "immediate",
            "The algorithm is already broken by classical cryptanalysis, so this "
            "is not a future-dated migration item.",
        )
    if asset.is_expired:
        return "immediate", "The asset has expired and is no longer valid."
    if asset.is_harvest_sensitive:
        return (
            "high",
            "Protects data in a context where confidentiality must outlast the "
            "hardware, so recorded traffic is exposed to future decryption.",
        )
    if assessment.risk in (QuantumRisk.CRITICAL, QuantumRisk.HIGH):
        return "high", "Broken outright by Shor's algorithm once a capable machine exists."
    if assessment.risk is QuantumRisk.UNKNOWN:
        return (
            "medium",
            "The algorithm could not be identified, which is a visibility gap "
            "rather than evidence of safety.",
        )
    return "medium", assessment.rationale


def build_readiness_report(assets: Iterable[CryptoAsset]) -> ReadinessReport:
    """
    Score an estate's post-quantum readiness and produce a prioritized plan.

    The score is the share of cryptographic weight that is already safe,
    weighted by risk severity rather than by a flat asset count — one RSA key
    protecting TLS matters more than a dozen already-migrated hashes.
    """
    assets = list(assets)
    total = len(assets)

    if total == 0:
        return ReadinessReport(
            overall_score=100.0,
            total_assets=0,
            quantum_safe_count=0,
            at_risk_count=0,
            expired_count=0,
            classically_broken_count=0,
            harvest_sensitive_count=0,
            harvest_now_decrypt_later_risk="low",
            migration_timeline_months=0,
            summary=(
                "No cryptographic assets were discovered. This is more likely a "
                "coverage gap than a genuinely empty estate — confirm the scan "
                "had the access it needed before treating this as a clean result."
            ),
        )

    safe = at_risk = expired = broken = harvest = 0
    weight_total = 0.0
    breakdown: Counter[str] = Counter()
    recommendations: list[MigrationItem] = []

    for asset in assets:
        assessment = asset.assessment
        breakdown[assessment.algorithm or "unidentified"] += 1
        weight_total += RISK_WEIGHT.get(assessment.risk, 0.65)

        if assessment.is_quantum_safe:
            safe += 1
        else:
            at_risk += 1
        if asset.is_expired:
            expired += 1
        if assessment.classically_broken:
            broken += 1
        if asset.is_harvest_sensitive and not assessment.is_quantum_safe:
            harvest += 1

        if not assessment.is_quantum_safe or asset.is_expired:
            priority, rationale = _priority_for(asset)
            recommendations.append(
                MigrationItem(
                    asset_name=asset.name[:200],
                    asset_type=asset.asset_type,
                    current_algorithm=assessment.algorithm or "unidentified",
                    recommended_algorithm=assessment.replacement or "ML-KEM-768 / ML-DSA-65",
                    priority=priority,
                    rationale=rationale,
                    location=(asset.location or "")[:300],
                )
            )

    # Average risk weight inverted into a readiness percentage.
    score = max(0.0, min(100.0, (1 - (weight_total / total)) * 100))

    order = {"immediate": 0, "high": 1, "medium": 2, "low": 3}
    recommendations.sort(key=lambda r: order.get(r.priority, 9))

    immediate = sum(1 for r in recommendations if r.priority == "immediate")
    high = sum(1 for r in recommendations if r.priority == "high")

    # Rough planning figure: discovery and validation dominate, and the work
    # scales with the number of distinct algorithms in play more than with the
    # raw asset count.
    timeline = 6 if at_risk == 0 else min(36, 6 + (high * 2) + (immediate * 3) + len(breakdown))

    harvest_band = _harvest_risk_band(harvest, total)

    summary = (
        f"{total} cryptographic asset(s) inventoried: {safe} already quantum-safe, "
        f"{at_risk} requiring migration. Readiness score {score:.0f}/100.\n\n"
    )
    if broken:
        summary += (
            f"{broken} asset(s) use algorithms already broken by classical "
            f"cryptanalysis and need replacing now, independent of quantum timelines.\n\n"
        )
    if expired:
        summary += f"{expired} asset(s) have expired and are no longer valid.\n\n"
    if harvest:
        summary += (
            f"{harvest} asset(s) protect data in contexts where confidentiality must "
            f"outlast the hardware, giving a harvest-now-decrypt-later risk rated "
            f"{harvest_band}. Traffic protected by these can be recorded today and "
            f"decrypted once a capable quantum computer exists, so their effective "
            f"deadline is earlier than that machine's arrival.\n\n"
        )
    summary += (
        f"NIST guidance deprecates quantum-vulnerable public-key algorithms by "
        f"{NIST_DEPRECATION_YEAR} and disallows them by {NIST_DISALLOWED_YEAR}. "
        f"Estimated migration effort for this estate: approximately {timeline} months, "
        f"dominated by discovery and validation rather than by key replacement itself."
    )

    return ReadinessReport(
        overall_score=score,
        total_assets=total,
        quantum_safe_count=safe,
        at_risk_count=at_risk,
        expired_count=expired,
        classically_broken_count=broken,
        harvest_sensitive_count=harvest,
        harvest_now_decrypt_later_risk=harvest_band,
        migration_timeline_months=timeline,
        summary=summary,
        recommendations=recommendations[:100],
        algorithm_breakdown=dict(breakdown),
    )

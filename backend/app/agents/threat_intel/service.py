from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from app.agents.threat_intel import mitre
from app.agents.threat_intel.indicators import (
    Confidence,
    IndicatorMatch,
    IndicatorStore,
    baseline_indicators,
)
from app.agents.threat_intel.vulnerabilities import (
    Vulnerability,
    VulnerabilityCatalogue,
    baseline_vulnerabilities,
    extract_cve_ids,
)
from app.core.base_agent import AgentFinding
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Severity ladder, lowest first. Enrichment can raise a finding's severity but
# never lowers it — see `Enrichment.apply_to`.
_SEVERITY_ORDER: tuple[str, ...] = (
    "informational",
    "low",
    "medium",
    "high",
    "critical",
)


def _rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index((severity or "informational").lower())
    except ValueError:
        return 0


@dataclass
class Enrichment:
    """
    External context for one finding.

    Kept as a separate object rather than mutated onto the finding in place so
    a caller can inspect what intelligence *said* before deciding whether to
    act on it — and so an enrichment that turns out to be wrong can be
    attributed to its source rather than being indistinguishable from what the
    scanner originally reported.
    """

    indicator_matches: list[IndicatorMatch] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    technique: dict[str, Any] = field(default_factory=dict)

    severity_uplift: Optional[str] = None
    confidence_delta: float = 0.0
    added_tags: list[str] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (
            self.indicator_matches
            or self.vulnerabilities
            or self.technique
            or self.severity_uplift
        )

    @property
    def has_active_exploitation(self) -> bool:
        """
        Whether something here says this is being used against real estates now.

        The single most decision-changing fact enrichment can supply, so it is
        exposed directly rather than left to be inferred from the fields.
        """
        return any(v.is_known_exploited for v in self.vulnerabilities) or any(
            m.indicator.confidence is Confidence.CONFIRMED
            for m in self.indicator_matches
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator_matches": [m.to_dict() for m in self.indicator_matches],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "technique": self.technique,
            "severity_uplift": self.severity_uplift,
            "confidence_delta": round(self.confidence_delta, 3),
            "added_tags": list(self.added_tags),
            "rationale": list(self.rationale),
            "active_exploitation": self.has_active_exploitation,
        }

    def apply_to(self, finding: AgentFinding) -> AgentFinding:
        """
        Fold this enrichment into the finding, in place.

        Severity is only ever raised. A scanner inspected the actual host and
        saw the actual condition; an external feed did not. Letting a feed
        downgrade a local observation would mean a stale or mistaken entry can
        quietly remove something from the approval queue, which is the one
        failure mode that turns an enrichment layer into a liability.
        """
        if self.severity_uplift and _rank(self.severity_uplift) > _rank(finding.severity):
            finding.severity = self.severity_uplift

        if self.confidence_delta:
            finding.confidence_score = max(
                0.0, min(1.0, finding.confidence_score + self.confidence_delta)
            )

        existing = set(finding.tags or [])
        for tag in self.added_tags:
            if tag not in existing:
                finding.tags.append(tag)
                existing.add(tag)

        # Only filled in when the scanner left them blank — a scanner that
        # named a CVE or technique looked at the evidence and this did not.
        if not finding.cve_id and self.vulnerabilities:
            finding.cve_id = self.vulnerabilities[0].cve_id
        if finding.cvss_score is None and self.vulnerabilities:
            finding.cvss_score = self.vulnerabilities[0].cvss_score
        if not finding.mitre_tactic and self.technique.get("tactic"):
            finding.mitre_tactic = str(self.technique["tactic"])

        if not self.is_empty:
            finding.raw_data = {
                **(finding.raw_data or {}),
                "threat_intelligence": self.to_dict(),
            }
        return finding


class ThreatIntelligenceService:
    """
    Enriches findings with external context.

    Enrichment only — it produces no findings of its own. The distinction
    matters: this layer never inspects a host, so anything it asserted on its
    own would be a claim with no evidence behind it. It adds context to what a
    scanner actually saw, and records where that context came from.

    Everything is local and synchronous. AI-ESO supports air-gapped deployment,
    and enrichment that silently does nothing without internet access would make
    findings look *less* serious on the most isolated networks. Feeds are loaded
    explicitly; a lookup never blocks on a network call.
    """

    def __init__(
        self,
        indicators: Optional[IndicatorStore] = None,
        vulnerabilities: Optional[VulnerabilityCatalogue] = None,
        load_baseline: bool = True,
    ) -> None:
        self._indicators = indicators or IndicatorStore()
        self._vulnerabilities = vulnerabilities or VulnerabilityCatalogue()
        self._instruments = get_instruments()

        if load_baseline and indicators is None:
            self._indicators.load(baseline_indicators())
        if load_baseline and vulnerabilities is None:
            self._vulnerabilities.load(baseline_vulnerabilities())

    # ------------------------------------------------------------------

    @property
    def indicators(self) -> IndicatorStore:
        return self._indicators

    @property
    def vulnerabilities(self) -> VulnerabilityCatalogue:
        return self._vulnerabilities

    def enrich(self, finding: AgentFinding) -> Enrichment:
        """Gather external context for one finding, without modifying it."""
        enrichment = Enrichment()

        self._match_indicators(finding, enrichment)
        self._match_vulnerabilities(finding, enrichment)
        self._map_technique(finding, enrichment)
        self._derive_uplift(finding, enrichment)

        return enrichment

    def enrich_all(self, findings: Iterable[AgentFinding]) -> list[AgentFinding]:
        """
        Enrich and apply, returning the same finding objects.

        Applied in one pass during ingestion, *before* the workflow threshold is
        evaluated — an IOC match has to be able to push a medium finding into
        the approval queue, and enriching afterwards would leave it below the
        bar it should have cleared.
        """
        enriched: list[AgentFinding] = []
        for finding in findings:
            try:
                enrichment = self.enrich(finding)
                if not enrichment.is_empty:
                    enrichment.apply_to(finding)
                    self._record_metrics(enrichment)
            except Exception as exc:
                # Enrichment is additive. A failure here must not discard a
                # finding a scanner genuinely observed on a real host.
                logger.error(
                    "Threat intelligence enrichment failed for %r: %s",
                    finding.title,
                    exc,
                    exc_info=True,
                )
            enriched.append(finding)
        return enriched

    # ------------------------------------------------------------------
    # Steps
    # ------------------------------------------------------------------

    def _match_indicators(self, finding: AgentFinding, enrichment: Enrichment) -> None:
        candidates = self._candidate_values(finding)
        matches = self._indicators.lookup_many(candidates)
        if not matches:
            return

        enrichment.indicator_matches.extend(matches)
        for match in matches:
            enrichment.rationale.append(
                f"{match.matched_field} '{match.matched_value}' matched a "
                f"{match.indicator.confidence.value}-confidence indicator from "
                f"{match.indicator.source}"
                + (
                    f" associated with {match.indicator.malware_family}"
                    if match.indicator.malware_family
                    else ""
                )
                + "."
            )
            enrichment.added_tags.append("ioc_match")
            if match.indicator.malware_family:
                enrichment.added_tags.append(
                    f"malware:{match.indicator.malware_family.lower()}"
                )

    def _match_vulnerabilities(
        self, finding: AgentFinding, enrichment: Enrichment
    ) -> None:
        cve_ids: list[str] = []
        if finding.cve_id:
            cve_ids.append(finding.cve_id)
        # Scanners frequently name a CVE in prose without setting the field.
        cve_ids.extend(extract_cve_ids(finding.description))
        cve_ids.extend(extract_cve_ids(finding.title))

        seen: set[str] = set()
        for cve_id in cve_ids:
            normalized = cve_id.upper()
            if normalized in seen:
                continue
            seen.add(normalized)
            found = self._vulnerabilities.lookup(normalized)
            if found is None:
                continue
            enrichment.vulnerabilities.append(found)

            if found.is_known_exploited:
                enrichment.added_tags.append("known_exploited")
                enrichment.rationale.append(
                    f"{found.cve_id} is listed as known-exploited — it is being "
                    f"used against live estates, not merely theoretically "
                    f"vulnerable."
                )
            elif found.has_public_exploit:
                enrichment.added_tags.append("public_exploit")
                enrichment.rationale.append(
                    f"{found.cve_id} has a publicly available exploit."
                )

    def _map_technique(self, finding: AgentFinding, enrichment: Enrichment) -> None:
        described = mitre.describe(finding.mitre_technique)

        # Fall back to a technique named by a matched indicator, so an IOC that
        # knows what it is associated with can supply the mapping a scanner did
        # not.
        if not described:
            for match in enrichment.indicator_matches:
                for technique_id in match.indicator.techniques:
                    described = mitre.describe(technique_id)
                    if described:
                        break
                if described:
                    break

        if not described:
            return

        enrichment.technique = described
        if described.get("is_destructive"):
            enrichment.added_tags.append("destructive")
        if described.get("grants_persistence"):
            enrichment.added_tags.append("persistence_capable")
        if described.get("impairs_defenses"):
            enrichment.added_tags.append("defense_evasion")

    def _derive_uplift(self, finding: AgentFinding, enrichment: Enrichment) -> None:
        """
        Decide whether external context justifies treating this as worse.

        Deliberately conservative and deterministic. The uplift changes which
        findings reach a human, and a rule that fires easily would flood the
        approval queue — the failure that makes a queue stop being read.
        """
        current = _rank(finding.severity)
        target: Optional[str] = None

        strongest = max(
            (m.indicator.weight for m in enrichment.indicator_matches), default=0.0
        )
        confirmed = any(
            m.indicator.confidence is Confidence.CONFIRMED
            for m in enrichment.indicator_matches
        )
        exploited = any(v.is_known_exploited for v in enrichment.vulnerabilities)

        if confirmed or exploited:
            # An organization-verified indicator, or observed exploitation in
            # the wild. Either is enough to warrant a human decision now.
            target = "critical"
            enrichment.confidence_delta += 0.15
            enrichment.added_tags.append("active_incident")
        elif strongest >= 0.8 and current < _rank("high"):
            target = "high"
            enrichment.confidence_delta += 0.1
        elif enrichment.vulnerabilities and current < _rank("high"):
            worst = max(
                (v.cvss_score or 0.0) for v in enrichment.vulnerabilities
            )
            if worst >= 9.0:
                target = "high"
                enrichment.confidence_delta += 0.05

        if target and _rank(target) > current:
            enrichment.severity_uplift = target
            enrichment.rationale.append(
                f"Severity raised from {finding.severity} to {target} on external "
                f"context; the scanner's own observation is unchanged."
            )

        # A weak, single, low-confidence match is corroboration at best. Saying
        # so keeps the tag useful — otherwise every match reads as equally
        # damning and analysts stop trusting the label.
        if enrichment.indicator_matches and strongest <= 0.3 and not target:
            enrichment.added_tags.append("low_confidence")
            enrichment.rationale.append(
                "The only indicator match is low confidence; treat it as "
                "corroboration rather than evidence."
            )

    # ------------------------------------------------------------------

    @staticmethod
    def _candidate_values(finding: AgentFinding) -> dict[str, str]:
        """
        The values worth testing against the indicator store.

        Drawn from named fields in `raw_data` rather than by scraping every
        string in the finding. Scraping would test file paths and descriptive
        prose against the store, where a coincidental match — a version number
        that parses as an address — is both plausible and completely wrong.
        """
        candidates: dict[str, str] = {}
        raw = finding.raw_data or {}

        for key in (
            "file_hash",
            "sha256",
            "sha1",
            "md5",
            "hash",
            "remote_address",
            "remote_ip",
            "local_address",
            "destination",
            "domain",
            "hostname",
            "url",
            "resolved_ip",
        ):
            value = raw.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                candidates[key] = str(value).strip()

        # Nested connection detail is a common shape from the network agent.
        connection = raw.get("connection")
        if isinstance(connection, dict):
            for key in ("remote_address", "remote_host", "domain"):
                value = connection.get(key)
                if isinstance(value, str) and value.strip():
                    candidates[f"connection.{key}"] = value.strip()

        if finding.asset_path and len(finding.asset_path) <= 256:
            # Only when it is plausibly an indicator on its own, not a path.
            if "\\" not in finding.asset_path and "/" not in finding.asset_path:
                candidates["asset_path"] = finding.asset_path

        return candidates

    def _record_metrics(self, enrichment: Enrichment) -> None:
        try:
            for _ in enrichment.indicator_matches:
                self._instruments.agent_findings.inc(
                    agent_type="threat_intel", severity="ioc_match"
                )
            if enrichment.has_active_exploitation:
                self._instruments.agent_findings.inc(
                    agent_type="threat_intel", severity="active_exploitation"
                )
        except Exception as exc:  # pragma: no cover - instrumentation is never fatal
            logger.debug("Threat intelligence metric update failed: %s", exc)

    def load_feeds(self, directory: Optional[str] = None) -> dict[str, Any]:
        """
        Read feed files from disk into the live stores.

        Additive: existing entries are kept and matching ids are replaced, so a
        partial feed does not erase coverage the platform already had. Clearing
        first would mean a truncated download silently reduced detection.

        Returns what was loaded *and what was skipped* — a feed directory whose
        files are all ignored looks identical to an empty one, and the operator
        believes their coverage improved.
        """
        from pathlib import Path

        from app.agents.threat_intel.feeds import load_feed_directory
        from app.config import get_settings

        target = directory or get_settings().threat_feed_directory
        if not target:
            return {
                "loaded": False,
                "reason": (
                    "No threat feed directory is configured. The platform is "
                    "running on its built-in baseline only."
                ),
                **self.stats(),
            }

        result = load_feed_directory(Path(target), self._vulnerabilities, self._indicators)
        return {"loaded": True, "directory": target, **result.to_dict(), **self.stats()}

    def stats(self) -> dict[str, Any]:
        return {
            "indicators": self._indicators.stats(),
            "vulnerabilities": self._vulnerabilities.stats(),
            "mitre_techniques": mitre.catalogue_size(),
        }


_service: Optional[ThreatIntelligenceService] = None


def get_threat_intelligence() -> ThreatIntelligenceService:
    """
    The shared service.

    A singleton because the indicator store is reference data loaded from
    feeds: rebuilding it per request would put the feed's size into every
    scan's latency.
    """
    global _service
    if _service is None:
        _service = ThreatIntelligenceService()
    return _service


def reset_threat_intelligence() -> None:
    """Test-support only."""
    global _service
    _service = None

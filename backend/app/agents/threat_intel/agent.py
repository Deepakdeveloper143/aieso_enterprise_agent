from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Optional

from app.agents.threat_intel import mitre
from app.agents.threat_intel.service import (
    ThreatIntelligenceService,
    get_threat_intelligence,
)
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A correlation needs more than one finding to be a correlation, and two
# unrelated findings on a busy host are common. Three related observations
# across distinct tactics is the point at which a pattern is worth raising.
_MIN_CORRELATED_FINDINGS = 3


class ThreatIntelligenceAgent(BaseAgent):
    """
    Correlates findings into higher-confidence incidents.

    Unlike the scanning agents this one never touches the host. It reads
    findings that other agents produced — handed to it in the task payload —
    and reports the pattern *between* them.

    That division is deliberate. This agent has no evidence of its own, so
    anything it asserted independently would be a claim with nothing behind it.
    What it can legitimately say is "these three things a scanner did observe
    form a recognizable sequence", which no single scanner is positioned to
    notice.

    Per-finding enrichment — IOC matches, CVE context, technique mapping — is
    not done here. It belongs inline in the ingestion pipeline, before the
    workflow threshold is evaluated, so an IOC match can raise a finding into
    the approval queue. See `ThreatIntelligenceService.enrich_all`.

    Payload:
      payload["findings"] — the findings to correlate, as dicts
      payload["min_correlated"] — override the pattern threshold
    """

    agent_type = "threat_intel"
    version = "1.0.0"
    capabilities = [
        "ioc_matching",
        "cve_enrichment",
        "mitre_mapping",
        "kill_chain_correlation",
        "campaign_detection",
    ]

    def __init__(
        self,
        windows_api: Optional[WindowsAPI] = None,
        service: Optional[ThreatIntelligenceService] = None,
    ) -> None:
        super().__init__()
        # Accepted for signature parity with the scanning agents — the
        # supervisor and the evaluation harness construct every agent the same
        # way — but never used, because this agent does not read the host.
        self._windows_api = windows_api
        self._service = service or get_threat_intelligence()

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        findings = self._parse_findings(task.payload.get("findings"))
        if not findings:
            logger.info("ThreatIntelligenceAgent received no findings to correlate.")
            return

        minimum = int(task.payload.get("min_correlated") or _MIN_CORRELATED_FINDINGS)

        for finding in self._correlate_kill_chain(findings, minimum):
            yield finding
        for finding in self._correlate_by_asset(findings, minimum):
            yield finding

    # ------------------------------------------------------------------

    def _correlate_kill_chain(
        self, findings: list[dict[str, Any]], minimum: int
    ) -> list[AgentFinding]:
        """
        Report findings that line up along the attack lifecycle.

        A host showing execution, then persistence, then defense evasion is a
        different situation from one showing three unrelated misconfigurations,
        and only a view across findings can tell them apart.

        Ordering by kill-chain position is an aid to reading, not a claim of
        causation — the description says so, because presenting coincidence as
        a confirmed attack chain is how an analyst is sent down the wrong path.
        """
        positioned: list[tuple[int, dict[str, Any]]] = []
        for finding in findings:
            tactic = finding.get("mitre_tactic") or mitre.tactic_for(
                finding.get("mitre_technique")
            )
            position = mitre.kill_chain_position(tactic)
            if position is not None:
                positioned.append((position, {**finding, "_tactic": tactic}))

        distinct_tactics = {item[1]["_tactic"] for item in positioned}
        if len(positioned) < minimum or len(distinct_tactics) < 2:
            return []

        positioned.sort(key=lambda item: item[0])
        sequence = [item[1] for item in positioned]

        severity = self._aggregate_severity(sequence)
        stages = " → ".join(
            dict.fromkeys(str(item["_tactic"]) for item in sequence)
        )

        return [
            AgentFinding(
                finding_type="correlated_activity",
                severity=severity,
                title=f"Correlated activity across {len(distinct_tactics)} attack stages",
                description=(
                    f"{len(sequence)} findings on this endpoint map to techniques "
                    f"spanning {stages}.\n\n"
                    "Individually these were reported by separate scanners; together "
                    "they follow a recognizable progression, which raises confidence "
                    "that this is coordinated activity rather than unrelated hygiene "
                    "issues.\n\n"
                    "This ordering reflects where each technique sits in the attack "
                    "lifecycle. It is not evidence that one step caused the next — "
                    "confirm the sequence against timestamps before treating it as "
                    "a single intrusion."
                ),
                raw_data={
                    "correlation_type": "kill_chain",
                    "stages": list(dict.fromkeys(str(i["_tactic"]) for i in sequence)),
                    "finding_ids": [
                        str(item.get("id")) for item in sequence if item.get("id")
                    ],
                    "titles": [str(item.get("title", "")) for item in sequence][:20],
                },
                mitre_tactic=str(sequence[-1]["_tactic"]),
                mitre_technique=(
                    str(sequence[-1].get("mitre_technique"))
                    if sequence[-1].get("mitre_technique")
                    else None
                ),
                # Below the individual findings' confidence on purpose: this is
                # inference over other detections, not a direct observation.
                confidence_score=0.7,
                tags=["correlation", "kill_chain", "threat_intel"],
            )
        ]

    def _correlate_by_asset(
        self, findings: list[dict[str, Any]], minimum: int
    ) -> list[AgentFinding]:
        """
        Report a single asset appearing across several independent findings.

        One file or address that several unrelated scanners each flagged is a
        stronger signal than any one of them alone, and it gives an analyst a
        concrete thing to look at first.
        """
        by_asset: dict[str, list[dict[str, Any]]] = {}
        for finding in findings:
            asset = (finding.get("asset_path") or "").strip()
            if not asset or len(asset) > 512:
                continue
            by_asset.setdefault(asset.lower(), []).append(finding)

        correlated: list[AgentFinding] = []
        for asset, related in sorted(by_asset.items()):
            if len(related) < minimum:
                continue
            # Several findings of one type from one scanner is that scanner
            # being thorough, not corroboration.
            if len({str(item.get("finding_type")) for item in related}) < 2:
                continue

            correlated.append(
                AgentFinding(
                    finding_type="correlated_activity",
                    severity=self._aggregate_severity(related),
                    title=f"Multiple independent detections on one asset",
                    description=(
                        f"{len(related)} findings of "
                        f"{len({str(i.get('finding_type')) for i in related})} different "
                        f"types reference the same asset:\n\n  {related[0].get('asset_path')}\n\n"
                        "Separate detections converging on one object is stronger "
                        "evidence than any of them alone. Investigate this asset first."
                    ),
                    raw_data={
                        "correlation_type": "shared_asset",
                        "asset": related[0].get("asset_path"),
                        "finding_types": sorted(
                            {str(i.get("finding_type")) for i in related}
                        ),
                        "finding_ids": [
                            str(item.get("id")) for item in related if item.get("id")
                        ],
                    },
                    asset_path=str(related[0].get("asset_path"))[:2048],
                    confidence_score=0.75,
                    tags=["correlation", "shared_asset", "threat_intel"],
                )
            )

        return correlated

    # ------------------------------------------------------------------

    @staticmethod
    def _parse_findings(raw: Any) -> list[dict[str, Any]]:
        """
        Normalize the payload into plain dictionaries.

        Accepts dicts or `AgentFinding` objects, because the caller may be the
        supervisor passing persisted rows or an agent passing what it just
        produced. Anything else is dropped rather than raising — a malformed
        entry should cost one correlation, not the whole pass.
        """
        if not isinstance(raw, (list, tuple)):
            return []

        parsed: list[dict[str, Any]] = []
        for item in raw:
            if isinstance(item, dict):
                parsed.append(item)
            elif isinstance(item, AgentFinding):
                parsed.append(
                    {
                        "finding_type": item.finding_type,
                        "severity": item.severity,
                        "title": item.title,
                        "asset_path": item.asset_path,
                        "mitre_tactic": item.mitre_tactic,
                        "mitre_technique": item.mitre_technique,
                        "confidence_score": item.confidence_score,
                    }
                )
        return parsed

    @staticmethod
    def _aggregate_severity(findings: list[dict[str, Any]]) -> str:
        """
        The correlation's severity: the worst of its parts, raised one band.

        Correlation is what turns individually explicable findings into an
        incident, so the whole warrants more urgency than any part — but the
        uplift is capped at one band so a cluster of low-severity noise cannot
        manufacture a critical.
        """
        order = ("informational", "low", "medium", "high", "critical")
        worst = 0
        for finding in findings:
            severity = str(finding.get("severity") or "informational").lower()
            if severity in order:
                worst = max(worst, order.index(severity))
        return order[min(worst + 1, len(order) - 1)]

    async def health_check(self) -> dict[str, Any]:
        stats = self._service.stats()
        indicator_count = int(stats["indicators"]["total"])  # type: ignore[index]

        return {
            # Healthy with an empty store: enrichment degrades to the MITRE
            # mapping, which is built in. Reporting unhealthy would take the
            # agent out of rotation for a condition that is normal on a fresh
            # install with no feeds loaded yet.
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "reads_host": False,
            "indicators_loaded": indicator_count,
            "vulnerabilities_loaded": stats["vulnerabilities"]["total"],  # type: ignore[index]
            "mitre_techniques": stats["mitre_techniques"],
            "degraded": indicator_count == 0,
            "degraded_reason": (
                "No indicator feeds are loaded; enrichment is limited to MITRE "
                "technique mapping and the built-in vulnerability catalogue."
                if indicator_count == 0
                else None
            ),
            "metrics": self._metrics.to_dict(),
        }

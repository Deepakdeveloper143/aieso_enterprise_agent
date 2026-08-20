from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from app.core.base_agent import AgentFinding
from app.orchestration.asset_identity import AssetResolver, canonical_identifier
from app.orchestration.plan import InvestigationPlan
from app.orchestration.scheduler import TaskOutcome

logger = logging.getLogger(__name__)

# Severity ranked for comparison. Anything unrecognized sorts lowest rather
# than highest: an unknown severity is a bug in an agent, and treating it as
# critical would let one malformed string page the on-call rota.
_SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}

# Contribution to the investigation's risk score, per finding, by severity.
# Deliberately sublinear in aggregate — see `_score` — because a hundred
# informational findings is not a critical incident, and a scoring rule that
# says otherwise trains people to ignore the number.
_SEVERITY_WEIGHT = {
    "critical": 40.0,
    "high": 20.0,
    "medium": 8.0,
    "low": 3.0,
    "informational": 0.5,
}

# How much a corroborated finding is worth over an isolated one. Two agents
# independently observing the same asset is the strongest signal this layer
# produces, and it is the reason correlation exists rather than a simple sum.
_CORROBORATION_BONUS = 12.0

MAX_RISK_SCORE = 100.0


@dataclass
class Correlation:
    """The same asset or indicator seen by more than one agent."""

    key: str
    kind: str  # asset | indicator | technique
    agents: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    highest_severity: str = "informational"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "kind": self.kind,
            "agents": sorted(self.agents),
            "findings": self.findings,
            "highest_severity": self.highest_severity,
        }


@dataclass
class Aggregation:
    """
    The deterministic rollup of one investigation.

    Every field here is computed from agent output. No model is consulted, and
    no value on this object can be influenced by prose — the explanation step
    reads this, never the other way round.
    """

    findings: list[AgentFinding] = field(default_factory=list)
    severity_counts: dict[str, int] = field(default_factory=dict)
    highest_severity: Optional[str] = None
    risk_score: float = 0.0
    correlations: list[Correlation] = field(default_factory=list)
    agents_succeeded: list[str] = field(default_factory=list)
    agents_failed: list[str] = field(default_factory=list)
    agents_skipped: list[str] = field(default_factory=list)
    # False when a required task did not succeed. The single most important
    # field on this object: it separates "nothing was found" from "we could
    # not look", which look identical in every other measure.
    complete: bool = True
    gaps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings_total": len(self.findings),
            "severity_counts": self.severity_counts,
            "highest_severity": self.highest_severity,
            "risk_score": round(self.risk_score, 1),
            "correlations": [c.to_dict() for c in self.correlations],
            "agents_succeeded": sorted(self.agents_succeeded),
            "agents_failed": sorted(self.agents_failed),
            "agents_skipped": sorted(self.agents_skipped),
            "complete": self.complete,
            "gaps": self.gaps,
        }


def _rank(severity: Optional[str]) -> int:
    return _SEVERITY_RANK.get((severity or "").lower(), 0)


def aggregate(
    outcomes: dict[str, TaskOutcome], plan: Optional[InvestigationPlan] = None
) -> Aggregation:
    """
    Fold every agent's output into one deterministic result.

    Ordering is stabilized by severity then title, so two runs over the same
    input produce the same output — a report that reorders itself between runs
    is one nobody can diff.

    `plan` supplies which tasks were optional. Without it every non-success
    counts against completeness, which is the safe direction to be wrong in:
    over-reporting a gap sends someone to look, under-reporting one tells them
    a partial scan was clean.
    """
    result = Aggregation()
    optional_keys = (
        {task.key for task in plan.tasks if task.optional} if plan is not None else set()
    )

    for key in sorted(outcomes):
        outcome = outcomes[key]
        if outcome.succeeded:
            result.agents_succeeded.append(outcome.agent_type)
            result.findings.extend(outcome.findings)
            continue

        if outcome.status in {"skipped", "cancelled"}:
            result.agents_skipped.append(outcome.agent_type)
        else:
            result.agents_failed.append(outcome.agent_type)

        reason = outcome.error or outcome.skip_reason or f"{outcome.status}."
        result.gaps.append(f"{outcome.agent_type} ({key}): {reason}")

        # An optional agent failing is a degraded run, not an incomplete one.
        # A required one failing means part of the estate was never examined,
        # and every consumer of this object needs to know that.
        if key not in optional_keys:
            result.complete = False

    result.findings.sort(key=lambda f: (-_rank(f.severity), f.title))

    counts: dict[str, int] = defaultdict(int)
    for finding in result.findings:
        counts[(finding.severity or "informational").lower()] += 1
    result.severity_counts = dict(counts)
    result.highest_severity = _highest(result.findings)

    # resolve_assets on: an incident is one host even when the security
    # agent named it by file path and the network agent by IP. The unit
    # tests of correlate() exercise the pure exact-match default; the
    # engine wants the resolved view.
    result.correlations = correlate(outcomes, resolve_assets=True)
    result.risk_score = _score(result)
    return result


def _highest(findings: list[AgentFinding]) -> Optional[str]:
    best: Optional[str] = None
    for finding in findings:
        severity = (finding.severity or "informational").lower()
        if best is None or _rank(severity) > _rank(best):
            best = severity
    return best


def correlate(
    outcomes: dict[str, TaskOutcome], resolve_assets: bool = False
) -> list[Correlation]:
    """
    Find what more than one agent saw.

    Correlation is over *assets*, *indicators*, and *ATT&CK techniques* — the
    three identifiers different agents can independently arrive at for the same
    underlying event. A process path reported by the security agent and a
    remote address reported by the network agent are only the same incident if
    something ties them together, and this is that something.

    With ``resolve_assets`` on, machine identifiers (IP, hostname, MAC, device
    id) are first resolved to a canonical asset, so a finding naming a host by
    IP correlates with one naming it by hostname — *when a scan presented the
    two together as evidence*. Unrelated assets are never merged; see
    ``asset_identity``.

    Single-agent groups are dropped. A finding corroborating itself is not
    corroboration, and reporting it as such inflates confidence in exactly the
    findings that have none.
    """
    resolver: AssetResolver | None = None
    if resolve_assets:
        resolver = AssetResolver()
        for key in sorted(outcomes):
            outcome = outcomes[key]
            if not outcome.succeeded:
                continue
            for finding in outcome.findings:
                resolver.observe(_asset_identifiers(finding))

    # Grouped by a canonical (kind, value) that distinct assets never share;
    # the Correlation carries a human-readable display value separately.
    grouped: dict[tuple[str, str], Correlation] = {}

    for key in sorted(outcomes):
        outcome = outcomes[key]
        if not outcome.succeeded:
            continue
        for finding in outcome.findings:
            for canon, display, kind in _correlation_targets(finding, resolver):
                bucket = grouped.setdefault(canon, Correlation(key=display, kind=kind))
                if outcome.agent_type not in bucket.agents:
                    bucket.agents.append(outcome.agent_type)
                if finding.title not in bucket.findings:
                    bucket.findings.append(finding.title)
                if _rank(finding.severity) > _rank(bucket.highest_severity):
                    bucket.highest_severity = (finding.severity or "informational").lower()

    corroborated = [c for c in grouped.values() if len(c.agents) > 1]
    corroborated.sort(key=lambda c: (-_rank(c.highest_severity), c.kind, c.key))
    return corroborated


# raw_data keys agents use for the machine an event happened on. Read
# defensively — raw_data is agent-supplied and its shape is not guaranteed.
_HOSTNAME_KEYS = ("hostname", "host", "fqdn", "computer_name", "computername")
_IP_KEYS = ("ip", "ip_address", "remote_address", "local_address", "address")
_MAC_KEYS = ("mac", "mac_address", "hardware_address")
_DEVICE_KEYS = ("device_id", "endpoint_id", "asset_id")

# Indicators that identify a *thing seen*, not the host it was seen on. These
# stay indicators even under asset resolution — a file hash is not an asset.
_INDICATOR_KEYS = ("domain", "url", "sha256", "sha1", "md5", "file_hash")


def _asset_identifiers(finding: AgentFinding) -> set[tuple[str, str]]:
    """Every machine-identifying value in one finding, for the resolver."""
    raw = finding.raw_data if isinstance(finding.raw_data, dict) else {}
    found: set[tuple[str, str]] = set()
    for kind, keys in (
        ("hostname", _HOSTNAME_KEYS),
        ("ip", _IP_KEYS),
        ("mac", _MAC_KEYS),
        ("device_id", _DEVICE_KEYS),
    ):
        for field_name in keys:
            value = raw.get(field_name)
            if isinstance(value, str) and value.strip():
                found.add((kind, value))
    return found


def _correlation_targets(
    finding: AgentFinding, resolver: "AssetResolver | None"
) -> list[tuple[tuple[str, str], str, str]]:
    """
    (grouping-key, display-value, kind) for everything this finding correlates on.

    Deduplicated per finding, so an asset named two ways in one finding does not
    count as two sightings of itself.
    """
    targets: dict[tuple[str, str], tuple[str, str]] = {}

    if finding.asset_path:
        # Case-folded because Windows paths are case-insensitive and two agents
        # reporting the same file in different cases must correlate.
        path = finding.asset_path.strip().lower()
        targets[("asset", path)] = (path, "asset")

    if finding.mitre_technique:
        tech = finding.mitre_technique.strip().upper()
        targets[("technique", tech)] = (tech, "technique")

    raw = finding.raw_data if isinstance(finding.raw_data, dict) else {}

    if resolver is not None:
        # Machine identifiers collapse to their resolved asset.
        for kind, value in _asset_identifiers(finding):
            rep = resolver.canonical(kind, value)
            if rep is not None:
                rep_kind, rep_value = rep
                targets[("asset_identity", f"{rep_kind}:{rep_value}")] = (
                    rep_value,
                    "asset_identity",
                )
        # Non-machine indicators stay indicators.
        for field_name in _INDICATOR_KEYS:
            value = raw.get(field_name)
            if isinstance(value, str) and value.strip():
                v = value.strip().lower()
                targets[("indicator", v)] = (v, "indicator")
    else:
        # Exact-match default: every conventional indicator field, verbatim.
        for field_name in ("remote_address", "ip", "domain", "sha256", "file_hash"):
            value = raw.get(field_name)
            if isinstance(value, str) and value.strip():
                v = value.strip().lower()
                targets[("indicator", v)] = (v, "indicator")

    return [(canon, display, kind) for canon, (display, kind) in targets.items()]


def _score(aggregation: Aggregation) -> float:
    """
    Risk for the investigation as a whole, 0–100.

    Two properties matter. Severity dominates count: one critical outranks any
    number of low findings, because triage that sorts by volume sends people to
    the wrong host. And repeats saturate — the tenth medium finding adds far
    less than the first, since a host with ten of them is not ten times the
    problem, it is one misconfigured host.
    """
    total = 0.0
    for severity, count in aggregation.severity_counts.items():
        weight = _SEVERITY_WEIGHT.get(severity, 0.5)
        # Diminishing returns per additional finding at the same severity.
        for index in range(count):
            total += weight / (1 + index * 0.5)

    total += _CORROBORATION_BONUS * len(
        [c for c in aggregation.correlations if _rank(c.highest_severity) >= _rank("high")]
    )

    return min(round(total, 1), MAX_RISK_SCORE)


def recommendations(aggregation: Aggregation) -> list[dict[str, Any]]:
    """
    What to do next, derived from what was actually found.

    Deterministic and evidence-linked. The LLM explains these; it does not
    produce them — a recommendation invented by a model is one nobody can trace
    to a finding, and this is the step that decides what a human is asked to
    approve.
    """
    items: list[dict[str, Any]] = []

    for correlation in aggregation.correlations[:5]:
        if _rank(correlation.highest_severity) < _rank("high"):
            continue
        items.append(
            {
                "priority": "high",
                "action": f"Investigate {correlation.kind} {correlation.key!r} first.",
                "rationale": (
                    f"Independently reported by {len(correlation.agents)} agents "
                    f"({', '.join(sorted(correlation.agents))}), which is the strongest "
                    f"corroboration available from this investigation."
                ),
                "evidence": correlation.findings[:5],
            }
        )

    # Critical and high both produce an explicit action. An earlier version
    # only handled critical, which meant an investigation reporting ten high
    # findings and a risk score of 100 recommended "no action required" — the
    # exact false reassurance this product exists to avoid.
    for severity in ("critical", "high"):
        count = aggregation.severity_counts.get(severity, 0)
        if not count:
            continue
        items.append(
            {
                "priority": severity,
                "action": f"Review the {count} {severity} finding(s).",
                "rationale": (
                    "Each carries a remediation plan that requires an explicit human "
                    "decision before anything is applied to the endpoint."
                ),
                "evidence": [
                    f.title
                    for f in aggregation.findings
                    if (f.severity or "").lower() == severity
                ][:5],
            }
        )

    if not aggregation.complete:
        items.append(
            {
                "priority": "high",
                "action": "Re-run this investigation once the failed agents are available.",
                "rationale": (
                    "Part of the estate was not examined, so a clean result here is not "
                    "evidence that nothing is wrong."
                ),
                "evidence": aggregation.gaps,
            }
        )

    if not items:
        medium = aggregation.severity_counts.get("medium", 0)
        if medium:
            items.append(
                {
                    "priority": "medium",
                    "action": f"Triage the {medium} medium finding(s) when convenient.",
                    "rationale": (
                        "Nothing here is urgent, but each is a real configuration or "
                        "hygiene issue that will keep being reported until it is fixed."
                    ),
                    "evidence": [
                        f.title
                        for f in aggregation.findings
                        if (f.severity or "").lower() == "medium"
                    ][:5],
                }
            )
        else:
            items.append(
                {
                    "priority": "informational",
                    "action": "No action required from this investigation.",
                    "rationale": (
                        "Every planned agent completed and nothing at or above medium "
                        "severity was reported."
                    ),
                    "evidence": [],
                }
            )

    return items

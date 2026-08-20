from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, AsyncIterator

from app.agents.incident.timeline import IncidentCluster
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# An incident open longer than this without containment is the finding, not the
# individual detections inside it. Twenty-four hours is the point at which
# "nobody has looked at this" stops being plausible as a scheduling artefact.
UNCONTAINED_HOURS = 24

# Repeats of the same technique across separate clusters mean the root cause
# was never addressed — the symptom was cleared and the way in was not.
RECURRENCE_THRESHOLD = 2


class IncidentResponseAgent(BaseAgent):
    """
    Reconstructs incidents from records the platform already holds.

    It detects nothing new. Every input is a finding, an approval, an audit
    entry, or an investigation that some other component produced; this
    assembles them into the shape an incident review needs and that no single
    table holds — what happened first, what followed, whether anyone acted, and
    how long it took.

    The questions it answers are the ones that only exist across records:

    - **Which detections were one event?** Findings arriving together are one
      story; the queue shows them as unrelated rows.
    - **Was it contained, and how long did that take?** Dwell time is the most
      quoted incident measure and cannot be read from any single table.
    - **Did it come back?** The same technique in separate clusters means the
      root cause was never addressed.

    Clustering is **temporal, not causal**. The agent says these things
    happened together; it does not claim one caused another, because nothing
    available here establishes that and a tool asserting causality from
    adjacency sends people down the wrong path with confidence.

    Payload:
      payload["clusters"] — reconstructed incidents, as produced by
                            `IncidentReconstructor.reconstruct()`
    """

    agent_type = "incident_response"
    version = "1.0.0"
    capabilities = [
        "incident_reconstruction",
        "dwell_time_measurement",
        "containment_verification",
        "recurrence_detection",
    ]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        clusters = self._parse(task.payload.get("clusters"))
        if not clusters:
            return

        for cluster in clusters:
            finding = self._uncontained(cluster)
            if finding is not None:
                yield finding

        recurrence = self._recurring_techniques(clusters)
        if recurrence is not None:
            yield recurrence

        slow = self._slow_containment(clusters)
        if slow is not None:
            yield slow

    # ------------------------------------------------------------------

    @staticmethod
    def _parse(raw: Any) -> list[dict[str, Any]]:
        if isinstance(raw, list):
            return [item for item in raw if isinstance(item, dict)]
        return []

    @staticmethod
    def _uncontained(cluster: dict[str, Any]) -> AgentFinding | None:
        if cluster.get("contained"):
            return None

        hours = float(cluster.get("dwell_time_hours") or 0)
        if hours < UNCONTAINED_HOURS:
            return None

        severity = str(cluster.get("highest_severity") or "medium").lower()
        assets = cluster.get("assets") or []

        return AgentFinding(
            finding_type="incident",
            # Escalated above the underlying findings: an unhandled critical
            # incident is worse than the critical finding that started it,
            # because time has been added to the problem.
            severity="critical" if severity in {"critical", "high"} else "high",
            title=(
                f"Incident open and uncontained for {hours:.0f} hours "
                f"({cluster.get('finding_count', 0)} finding(s))"
            ),
            description=(
                f"An incident starting {cluster.get('started_at')} has no recorded "
                f"containment action.\n\n"
                f"  Highest severity: {severity}\n"
                f"  Findings: {cluster.get('finding_count', 0)}\n"
                f"  Combined risk: {cluster.get('risk_score', 0)}\n"
                + (f"  Assets: {', '.join(assets[:8])}\n" if assets else "")
                + (
                    f"  Techniques: {', '.join(cluster.get('techniques') or [])}\n"
                    if cluster.get("techniques")
                    else ""
                )
                + "\nContainment means an approval was granted or a remediation "
                "task dispatched. Neither is on record for this incident, and "
                "the dwell time above is still accruing.\n\n"
                "If this was handled outside AI-ESO, the record here is "
                "incomplete rather than the response — worth correcting either "
                "way, because this is the trail an audit reads."
            ),
            raw_data={
                "started_at": cluster.get("started_at"),
                "dwell_time_hours": hours,
                "finding_count": cluster.get("finding_count"),
                "risk_score": cluster.get("risk_score"),
                "assets": assets[:20],
            },
            asset_path=assets[0] if assets else "Incident\\uncontained",
            confidence_score=0.9,
            tags=["incident", "containment", "dwell_time"],
        )

    @staticmethod
    def _recurring_techniques(clusters: list[dict[str, Any]]) -> AgentFinding | None:
        counts: dict[str, int] = {}
        for cluster in clusters:
            # Counted once per cluster, not per finding: five detections of one
            # technique inside a single incident is one event, and counting
            # them individually would report every noisy incident as recurring.
            for technique in set(cluster.get("techniques") or []):
                counts[technique] = counts.get(technique, 0) + 1

        repeated = {t: c for t, c in counts.items() if c >= RECURRENCE_THRESHOLD}
        if not repeated:
            return None

        ordered = sorted(repeated.items(), key=lambda item: -item[1])
        return AgentFinding(
            finding_type="incident",
            severity="high",
            title=f"{len(repeated)} attack technique(s) recurring across incidents",
            description=(
                "These techniques appeared in more than one separate incident:\n\n"
                + "\n".join(
                    f"  • {technique} — {count} distinct incidents"
                    for technique, count in ordered[:10]
                )
                + "\n\nRecurrence of the same technique means the symptom was "
                "cleared and the way in was not. Each incident was likely closed "
                "on its own terms, so nothing in the queue shows the pattern.\n\n"
                "The question worth asking is not what to remediate next — it is "
                "what keeps letting this in."
            ),
            raw_data={"techniques": dict(ordered)},
            asset_path="Incident\\recurrence",
            mitre_technique=ordered[0][0] if ordered else None,
            confidence_score=0.85,
            tags=["incident", "recurrence", "root_cause"],
        )

    @staticmethod
    def _slow_containment(clusters: list[dict[str, Any]]) -> AgentFinding | None:
        contained = [
            c
            for c in clusters
            if c.get("contained") and float(c.get("dwell_time_hours") or 0) > 0
        ]
        if len(contained) < 2:
            # One data point is not a trend, and reporting it as one invites a
            # process change on the strength of a single busy afternoon.
            return None

        hours = sorted(float(c["dwell_time_hours"]) for c in contained)
        median = hours[len(hours) // 2]
        worst = hours[-1]

        return AgentFinding(
            finding_type="informational",
            severity="informational",
            title=f"Median containment time: {median:.1f} hours",
            description=(
                f"Across {len(contained)} contained incident(s):\n\n"
                f"  Median: {median:.1f} hours\n"
                f"  Slowest: {worst:.1f} hours\n"
                f"  Fastest: {hours[0]:.1f} hours\n\n"
                "Measured from the first finding in each incident to the first "
                "containment action recorded against it — an approval granted or "
                "a remediation task dispatched.\n\n"
                "This measures the response AI-ESO can see. Work done outside it "
                "does not appear here, so treat this as a floor on speed rather "
                "than a verdict on the team."
            ),
            raw_data={
                "incidents": len(contained),
                "median_hours": round(median, 1),
                "slowest_hours": round(worst, 1),
                "fastest_hours": round(hours[0], 1),
            },
            asset_path="Incident\\containment_time",
            confidence_score=1.0,
            tags=["incident", "metrics", "dwell_time"],
        )

    async def health_check(self) -> dict[str, Any]:
        return {
            "healthy": True,
            "reads_host": False,
            "detects": False,
            # Said plainly. An "incident response agent" reporting healthy is
            # exactly where someone would assume the platform is responding to
            # incidents. It reconstructs and measures; responding is still a
            # decision a person makes through the approval queue.
            "scope": (
                "reconstructs incidents from recorded findings, approvals, and "
                "audit entries; it detects nothing new and executes nothing"
            ),
            "clustering": "temporal, not causal",
            "uncontained_threshold_hours": UNCONTAINED_HOURS,
        }

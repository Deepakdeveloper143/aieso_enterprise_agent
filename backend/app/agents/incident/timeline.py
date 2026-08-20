from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.finding import Finding
from app.models.investigation import Investigation
from app.models.workflow import ApprovalRequest

logger = logging.getLogger(__name__)

# Findings this far apart are separate events, not one incident. Chosen from
# how attacks actually unfold: the gap between initial access and the noisy
# stage is usually minutes to hours, and a window measured in days would fold
# unrelated hygiene findings into an incident that never happened.
CLUSTER_WINDOW = timedelta(hours=6)

# Below this, a cluster is routine noise rather than an incident. A single
# medium finding is a ticket; several correlated ones inside the window are a
# story.
MIN_CLUSTER_RISK = 40.0

# Audit actions that mark a containment decision. Listed explicitly rather than
# pattern-matched, because "was this contained" is the question the timeline
# exists to answer and a near-miss match would answer it wrongly.
_CONTAINMENT_ACTIONS = frozenset(
    {
        "approval.granted",
        "remediation.executed",
        "device.isolated",
        "management.task.dispatched",
    }
)

_SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}


def _rank(severity: Optional[str]) -> int:
    return _SEVERITY_RANK.get((severity or "").lower(), 0)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


@dataclass
class TimelineEntry:
    """One dated thing that happened."""

    at: datetime
    kind: str  # finding | approval | audit | investigation
    summary: str
    severity: str = "informational"
    reference: Optional[str] = None
    actor: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "at": self.at.isoformat(),
            "kind": self.kind,
            "summary": self.summary,
            "severity": self.severity,
            "reference": self.reference,
            "actor": self.actor,
        }


@dataclass
class IncidentCluster:
    """
    Findings that arrived close enough together to be one event.

    Clustering is temporal, not causal. The agent says these things happened
    together; it does not claim one caused another, because nothing available
    here establishes that and a tool that asserts causality from adjacency
    sends people down the wrong path with confidence.
    """

    started_at: datetime
    ended_at: datetime
    findings: list[Finding] = field(default_factory=list)
    entries: list[TimelineEntry] = field(default_factory=list)
    contained_at: Optional[datetime] = None
    containment_action: Optional[str] = None

    @property
    def risk_score(self) -> float:
        return round(sum(f.risk_score or 0.0 for f in self.findings), 1)

    @property
    def highest_severity(self) -> str:
        best = "informational"
        for finding in self.findings:
            if _rank(finding.severity) > _rank(best):
                best = (finding.severity or "informational").lower()
        return best

    @property
    def assets(self) -> list[str]:
        return sorted({f.asset_path for f in self.findings if f.asset_path})

    @property
    def techniques(self) -> list[str]:
        return sorted({f.mitre_technique for f in self.findings if f.mitre_technique})

    @property
    def dwell_time(self) -> timedelta:
        """
        How long between the first sign and containment.

        The single most quoted incident-response measure, and the one a
        timeline exists to produce. Measured to *now* when nothing has been
        contained, because an open incident's dwell time is still accruing —
        reporting it as the span of the findings would make an unhandled
        incident look finished.
        """
        end = self.contained_at or datetime.now(timezone.utc)
        return end - self.started_at

    @property
    def is_contained(self) -> bool:
        return self.contained_at is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat(),
            "finding_count": len(self.findings),
            "risk_score": self.risk_score,
            "highest_severity": self.highest_severity,
            "assets": self.assets,
            "techniques": self.techniques,
            "contained": self.is_contained,
            "contained_at": self.contained_at.isoformat() if self.contained_at else None,
            "containment_action": self.containment_action,
            "dwell_time_hours": round(self.dwell_time.total_seconds() / 3600, 1),
            "timeline": [entry.to_dict() for entry in self.entries],
        }


class IncidentReconstructor:
    """
    Rebuilds what happened, from records the platform already keeps.

    Nothing here is a new detection. Every input is a finding, an approval, an
    audit entry, or an investigation that some other part of the system
    produced — this assembles them into the shape an incident review needs and
    that no single table holds: what happened first, what followed, whether
    anyone acted, and how long it took.
    """

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def reconstruct(
        self,
        organization_id: uuid.UUID,
        since: Optional[datetime] = None,
        device_id: Optional[uuid.UUID] = None,
    ) -> list[IncidentCluster]:
        window_start = since or datetime.now(timezone.utc) - timedelta(days=7)

        query = select(Finding).where(
            Finding.organization_id == organization_id,
            Finding.created_at >= window_start,
        )
        if device_id is not None:
            query = query.where(Finding.device_id == device_id)

        findings = list(
            (await self._db.execute(query.order_by(Finding.created_at))).scalars().all()
        )
        if not findings:
            return []

        clusters = self._cluster(findings)
        # Only clusters worth calling an incident. A single medium finding is a
        # ticket; the threshold keeps the output to things a responder would
        # actually open.
        clusters = [c for c in clusters if c.risk_score >= MIN_CLUSTER_RISK]

        for cluster in clusters:
            await self._attach_context(organization_id, cluster)

        clusters.sort(key=lambda c: (-c.risk_score, c.started_at))
        return clusters

    def _cluster(self, findings: list[Finding]) -> list[IncidentCluster]:
        """
        Group findings into temporal clusters.

        A finding joins the current cluster when it arrived within
        `CLUSTER_WINDOW` of the previous one. Simple and explainable on
        purpose: a responder has to be able to say why two things were grouped,
        and a similarity model they cannot inspect makes the grouping itself
        something to argue about.
        """
        clusters: list[IncidentCluster] = []
        current: Optional[IncidentCluster] = None
        previous_at: Optional[datetime] = None

        for finding in findings:
            at = _aware(finding.first_seen_at or finding.created_at)
            if at is None:
                continue

            if current is None or previous_at is None or at - previous_at > CLUSTER_WINDOW:
                current = IncidentCluster(started_at=at, ended_at=at)
                clusters.append(current)

            current.findings.append(finding)
            current.ended_at = at
            current.entries.append(
                TimelineEntry(
                    at=at,
                    kind="finding",
                    summary=finding.title,
                    severity=(finding.severity or "informational").lower(),
                    reference=str(finding.id),
                )
            )
            previous_at = at

        return clusters

    async def _attach_context(
        self, organization_id: uuid.UUID, cluster: IncidentCluster
    ) -> None:
        """Fold approvals, audit entries, and investigations into the timeline."""
        finding_ids = [f.id for f in cluster.findings]

        approvals = (
            await self._db.execute(
                select(ApprovalRequest).where(
                    ApprovalRequest.organization_id == organization_id,
                    ApprovalRequest.finding_id.in_(finding_ids),
                )
            )
        ).scalars().all()

        for approval in approvals:
            raised = _aware(approval.created_at)
            if raised:
                cluster.entries.append(
                    TimelineEntry(
                        at=raised,
                        kind="approval",
                        summary=f"Approval requested: {approval.title}",
                        severity=(approval.risk_level or "medium").lower(),
                        reference=str(approval.id),
                    )
                )

            decided = _aware(getattr(approval, "decided_at", None))
            if decided and approval.status == "approved":
                cluster.entries.append(
                    TimelineEntry(
                        at=decided,
                        kind="approval",
                        summary=f"Approved: {approval.title}",
                        severity="informational",
                        reference=str(approval.id),
                    )
                )
                # First approval is the containment moment. A later one does
                # not move it — dwell time ends when action was first taken,
                # not when the last cleanup was signed off.
                if cluster.contained_at is None or decided < cluster.contained_at:
                    cluster.contained_at = decided
                    cluster.containment_action = f"Approved: {approval.title}"

        window_end = cluster.ended_at + CLUSTER_WINDOW
        audit_rows = (
            await self._db.execute(
                select(AuditLog)
                .where(
                    AuditLog.organization_id == organization_id,
                    AuditLog.created_at >= cluster.started_at,
                    AuditLog.created_at <= window_end,
                    AuditLog.action.in_(sorted(_CONTAINMENT_ACTIONS)),
                )
                .order_by(AuditLog.created_at)
                .limit(50)
            )
        ).scalars().all()

        for row in audit_rows:
            at = _aware(row.created_at)
            if at is None:
                continue
            cluster.entries.append(
                TimelineEntry(
                    at=at,
                    kind="audit",
                    summary=row.description,
                    severity=(row.severity or "info").lower(),
                    reference=row.resource_id,
                    actor=row.actor_name or row.actor_type,
                )
            )
            if cluster.contained_at is None or at < cluster.contained_at:
                cluster.contained_at = at
                cluster.containment_action = row.action

        investigations = (
            await self._db.execute(
                select(Investigation).where(
                    Investigation.organization_id == organization_id,
                    Investigation.created_at >= cluster.started_at,
                    Investigation.created_at <= window_end,
                )
            )
        ).scalars().all()

        for investigation in investigations:
            at = _aware(investigation.created_at)
            if at is None:
                continue
            cluster.entries.append(
                TimelineEntry(
                    at=at,
                    kind="investigation",
                    summary=f"{investigation.title} ({investigation.stage})",
                    severity=(investigation.highest_severity or "informational").lower(),
                    reference=str(investigation.id),
                )
            )

        cluster.entries.sort(key=lambda entry: entry.at)

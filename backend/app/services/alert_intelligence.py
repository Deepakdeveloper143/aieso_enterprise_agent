from __future__ import annotations

"""
Alert intelligence: correlation, triage, and quality metrics over real alerts.

This is a read/analysis layer on top of the existing notification system — it
adds no new alert facts and stores nothing. It correlates alerts only on
*real shared identifiers* the backend already records (correlation id, finding
id, device id); if no such link exists, no correlation is claimed. Triage and
next-action are derived from the alert's own recorded state, never invented, and
the recommended action is always a read or an acknowledgement — never a
privileged operation.

Everything here respects the organization scope of its caller and reasons only
over notification rows, which were already redacted at creation.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import Notification, NotificationDelivery

_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


def _rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index((severity or "informational").lower())
    except ValueError:
        return 0


def _max_severity(severities: list[str]) -> str:
    return max(severities, key=_rank) if severities else "informational"


@dataclass(frozen=True)
class _CorrelationKey:
    kind: str   # "correlation_id" | "finding" | "device"
    value: str


def _correlation_key(note: Notification) -> Optional[_CorrelationKey]:
    """
    The strongest real link this alert carries, or None.

    Priority reflects strength of evidence: an explicit correlation id ties
    events from one run together; a shared finding or asset is the next
    strongest. An alert with none of these is not correlated to anything — it
    stays a singleton rather than being forced into a group.
    """
    if note.correlation_id:
        return _CorrelationKey("correlation_id", note.correlation_id)
    if note.finding_id:
        return _CorrelationKey("finding", str(note.finding_id))
    if note.device_id:
        return _CorrelationKey("device", str(note.device_id))
    return None


def _summary(note: Notification) -> dict[str, Any]:
    return {
        "id": str(note.id),
        "severity": note.severity,
        "category": note.category,
        "title": note.title,
        "occurrence_count": note.occurrence_count,
        "first_seen_at": note.first_seen_at.isoformat() if note.first_seen_at else None,
        "last_seen_at": note.last_seen_at.isoformat() if note.last_seen_at else None,
        "acknowledged": note.acknowledged_at is not None,
        "finding_id": str(note.finding_id) if note.finding_id else None,
        "device_id": str(note.device_id) if note.device_id else None,
        "link_path": note.link_path,
    }


class AlertIntelligenceService:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def _recent(
        self, organization_id: uuid.UUID, days: int, limit: int
    ) -> list[Notification]:
        since = datetime.now(timezone.utc) - timedelta(days=max(1, days))
        return list(
            (
                await self._db.execute(
                    select(Notification)
                    .where(
                        Notification.organization_id == organization_id,
                        Notification.last_seen_at >= since,
                    )
                    .order_by(Notification.last_seen_at.desc())
                    .limit(limit)
                )
            ).scalars().all()
        )

    # ------------------------------------------------------------------
    # Correlation / grouping
    # ------------------------------------------------------------------

    async def correlate(
        self, organization_id: uuid.UUID, days: int = 7, limit: int = 500
    ) -> dict[str, Any]:
        """
        Group alerts that share a real identifier into correlated events.

        A group is only emitted when two or more alerts share a key. A single
        alert with a unique correlation id is not a "correlated event" — it is
        one alert, and saying otherwise would be the fabrication this avoids.
        """
        notes = await self._recent(organization_id, days, limit)

        buckets: dict[tuple[str, str], list[Notification]] = {}
        ungrouped = 0
        for note in notes:
            key = _correlation_key(note)
            if key is None:
                ungrouped += 1
                continue
            buckets.setdefault((key.kind, key.value), []).append(note)

        groups: list[dict[str, Any]] = []
        for (kind, value), members in buckets.items():
            if len(members) < 2:
                # A lone member is not a correlation. It is counted as ungrouped
                # so the totals stay honest.
                ungrouped += 1
                continue
            severities = [m.severity for m in members]
            categories = sorted({m.category for m in members})
            first_seen = min(m.first_seen_at for m in members if m.first_seen_at)
            last_seen = max(m.last_seen_at for m in members if m.last_seen_at)
            acknowledged = sum(1 for m in members if m.acknowledged_at is not None)
            groups.append(
                {
                    "group_id": f"{kind}:{value}",
                    "correlation_type": kind,
                    "correlation_value": value,
                    "member_count": len(members),
                    "severity": _max_severity(severities),
                    "categories": categories,
                    "total_occurrences": sum(m.occurrence_count for m in members),
                    "first_seen_at": first_seen.isoformat() if first_seen else None,
                    "last_seen_at": last_seen.isoformat() if last_seen else None,
                    "acknowledged_count": acknowledged,
                    "status": "acknowledged" if acknowledged == len(members) else "open",
                    # A descriptive, non-fabricated title: it names the shared
                    # link and the member count, not a claimed attack narrative.
                    "title": _group_title(kind, value, members),
                    "members": [_summary(m) for m in sorted(members, key=lambda n: _rank(n.severity), reverse=True)],
                }
            )

        groups.sort(key=lambda g: (_rank(g["severity"]), g["member_count"]), reverse=True)
        return {
            "organization_id": str(organization_id),
            "window_days": days,
            "correlated_events": groups,
            "correlated_count": len(groups),
            "ungrouped_count": ungrouped,
            "alerts_reviewed": len(notes),
            "note": (
                "Alerts are grouped only when they share a real identifier "
                "(correlation id, finding, or asset). No relationship is inferred "
                "beyond what the backend recorded."
            ),
        }

    # ------------------------------------------------------------------
    # Triage
    # ------------------------------------------------------------------

    async def triage(
        self, organization_id: uuid.UUID, notification_id: uuid.UUID
    ) -> Optional[dict[str, Any]]:
        note = (
            await self._db.execute(
                select(Notification).where(
                    Notification.id == notification_id,
                    Notification.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if note is None:
            return None

        # Related alerts: those sharing this alert's strongest key.
        related: list[Notification] = []
        key = _correlation_key(note)
        if key is not None:
            candidates = await self._recent(organization_id, days=30, limit=500)
            related = [
                other
                for other in candidates
                if other.id != note.id and _matches(other, key)
            ]

        return {
            "alert_id": str(note.id),
            "severity": note.severity,
            "confidence": None,  # confidence lives on the finding, not the alert
            "why_triggered": {
                "value": f"{note.category}: {note.title}",
                "source": "notification.category/title",
            },
            "affected_asset": (
                {"value": str(note.device_id), "source": "notification.device_id", "path": f"/endpoints/{note.device_id}"}
                if note.device_id
                else {"value": None, "source": "NOT_AVAILABLE"}
            ),
            "evidence": {
                "occurrences": note.occurrence_count,
                "first_seen_at": note.first_seen_at.isoformat() if note.first_seen_at else None,
                "last_seen_at": note.last_seen_at.isoformat() if note.last_seen_at else None,
                "body": note.body,
                "source": "notification (redacted at creation)",
            },
            "linked_finding": (
                {"value": str(note.finding_id), "path": f"/findings/{note.finding_id}"}
                if note.finding_id
                else {"value": None, "source": "NOT_AVAILABLE"}
            ),
            "related_alerts": [_summary(r) for r in sorted(related, key=lambda n: _rank(n.severity), reverse=True)[:20]],
            "related_count": len(related),
            "acknowledged": note.acknowledged_at is not None,
            "suppressed": _is_suppressed(note),
            "next_action": _next_action(note),
            "correlation_id": note.correlation_id,
        }

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------

    async def metrics(self, organization_id: uuid.UUID, days: int = 7) -> dict[str, Any]:
        notes = await self._recent(organization_id, days, limit=2000)
        by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
        unacknowledged = 0
        suppressed = 0
        deduplicated = 0
        total_occurrences = 0
        for n in notes:
            by_severity[n.severity] = by_severity.get(n.severity, 0) + 1
            if n.acknowledged_at is None:
                unacknowledged += 1
            if _is_suppressed(n):
                suppressed += 1
            if n.occurrence_count > 1:
                deduplicated += 1
            total_occurrences += n.occurrence_count

        failed_deliveries = int(
            (
                await self._db.execute(
                    select(func.count(NotificationDelivery.id)).where(
                        NotificationDelivery.organization_id == organization_id,
                        NotificationDelivery.status == "failed",
                    )
                )
            ).scalar_one()
            or 0
        )

        return {
            "organization_id": str(organization_id),
            "window_days": days,
            "alerts_created": len(notes),
            "by_severity": by_severity,
            "unacknowledged": unacknowledged,
            "suppressed_active": suppressed,
            "deduplicated_alerts": deduplicated,
            "total_occurrences": total_occurrences,
            "noise_reduced": max(0, total_occurrences - len(notes)),
            "failed_deliveries": failed_deliveries,
            # These are not tracked by the backend; reported as unavailable
            # rather than fabricated as a percentage.
            "mean_time_to_acknowledge": None,
            "false_positive_rate": None,
            "unavailable_metrics": ["mean_time_to_acknowledge", "false_positive_rate"],
        }


def _group_title(kind: str, value: str, members: list[Notification]) -> str:
    if kind == "device":
        return f"{len(members)} correlated alerts on one asset"
    if kind == "finding":
        return f"{len(members)} alerts linked to one finding"
    return f"{len(members)} alerts from one detection run"


def _matches(note: Notification, key: _CorrelationKey) -> bool:
    if key.kind == "correlation_id":
        return note.correlation_id == key.value
    if key.kind == "finding":
        return note.finding_id is not None and str(note.finding_id) == key.value
    if key.kind == "device":
        return note.device_id is not None and str(note.device_id) == key.value
    return False


def _is_suppressed(note: Notification) -> bool:
    until = note.suppressed_until
    if until is None:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > datetime.now(timezone.utc)


def _next_action(note: Notification) -> dict[str, Any]:
    """
    The next safe step, from the alert's real state.

    Always a read or an acknowledgement — never a privileged operation. A
    remediation or escalation still goes through its own approval workflow;
    nothing here can trigger one.
    """
    if note.acknowledged_at is None and _rank(note.severity) >= _rank("high"):
        return {"action": "ACKNOWLEDGE", "label": "Acknowledge this alert", "path": None}
    if note.finding_id:
        return {"action": "VIEW_FINDING", "label": "Open the linked finding", "path": f"/findings/{note.finding_id}"}
    if note.approval_request_id:
        return {"action": "REVIEW_APPROVAL", "label": "Review the approval request", "path": f"/approvals/{note.approval_request_id}"}
    if note.device_id:
        return {"action": "VIEW_ASSET", "label": "View the affected asset", "path": f"/endpoints/{note.device_id}"}
    if note.link_path:
        return {"action": "OPEN", "label": "Open in console", "path": note.link_path}
    return {"action": "INVESTIGATE", "label": "Start an investigation", "path": "/investigations"}

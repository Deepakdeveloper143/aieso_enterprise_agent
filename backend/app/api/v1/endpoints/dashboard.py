from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Float, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

# Statuses that mean the finding no longer represents live exposure.
_CLOSED_STATUSES = ("resolved", "false_positive", "suppressed")

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_RISK_ORDER = ["critical", "high", "medium", "low", "minimal"]

_TREND_DAYS = 14


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes for timezone-aware columns."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _ordered_counts(rows: list, order: list[str]) -> dict[str, int]:
    """
    Return counts in a fixed key order, including zeros.

    A dashboard that omits a severity because nothing matched makes "no
    critical findings" indistinguishable from "critical not measured", and the
    bar chart silently changes shape between refreshes.
    """
    found = {str(key): int(count) for key, count in rows}
    counts = {key: found.pop(key, 0) for key in order}
    # Anything the API produced that is not in the canonical order still
    # belongs in the total rather than being dropped.
    counts.update(found)
    return counts


@router.get("/executive")
async def executive_dashboard(
    organization_id: Optional[uuid.UUID] = Query(None),
    user: CurrentUser = Depends(require_permission(Permission.REPORT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Organization-wide security posture.

    Every number is aggregated in the database rather than counted from a
    paginated list, so the totals are the real totals and do not silently
    change with the page size.
    """
    org_id = resolve_organization_id(user, organization_id)
    open_only = Finding.remediation_status.notin_(_CLOSED_STATUSES)

    severity_rows = (
        await db.execute(
            select(Finding.severity, func.count())
            .where(Finding.organization_id == org_id, open_only)
            .group_by(Finding.severity)
        )
    ).all()

    status_rows = (
        await db.execute(
            select(Finding.remediation_status, func.count())
            .where(Finding.organization_id == org_id)
            .group_by(Finding.remediation_status)
        )
    ).all()

    type_rows = (
        await db.execute(
            select(Finding.finding_type, func.count())
            .where(Finding.organization_id == org_id, open_only)
            .group_by(Finding.finding_type)
            .order_by(func.count().desc())
            .limit(10)
        )
    ).all()

    risk_row = (
        await db.execute(
            select(
                func.count(),
                func.avg(func.cast(Finding.risk_score, Float)),
                func.max(func.cast(Finding.risk_score, Float)),
            ).where(Finding.organization_id == org_id, open_only)
        )
    ).one()
    open_total, avg_risk, max_risk = int(risk_row[0]), risk_row[1], risk_row[2]

    pending_approvals = (
        await db.execute(
            select(func.count())
            .select_from(ApprovalRequest)
            .where(ApprovalRequest.organization_id == org_id, ApprovalRequest.status == "pending")
        )
    ).scalar_one()

    decided_rows = (
        await db.execute(
            select(ApprovalRequest.status, func.count())
            .where(ApprovalRequest.organization_id == org_id)
            .group_by(ApprovalRequest.status)
        )
    ).all()
    decisions = {str(status): int(count) for status, count in decided_rows}

    since = _utcnow() - timedelta(days=_TREND_DAYS)
    trend_rows = (
        await db.execute(
            select(func.date(Finding.created_at), func.count())
            .where(Finding.organization_id == org_id, Finding.created_at >= since)
            .group_by(func.date(Finding.created_at))
            .order_by(func.date(Finding.created_at))
        )
    ).all()

    top_rows = (
        await db.execute(
            select(Finding)
            .where(Finding.organization_id == org_id, open_only)
            .order_by(Finding.risk_score.desc(), Finding.created_at.desc())
            .limit(5)
        )
    ).scalars().all()

    scan_row = (
        await db.execute(
            select(func.count(), func.max(Scan.started_at)).where(Scan.organization_id == org_id)
        )
    ).one()

    severity_counts = _ordered_counts(severity_rows, _SEVERITY_ORDER)
    unresolved_serious = severity_counts["critical"] + severity_counts["high"]

    return {
        "generated_at": _utcnow().isoformat(),
        "posture": {
            # A single headline number, defined explicitly so it cannot be
            # mistaken for a percentage or a grade.
            "open_findings": open_total,
            "unresolved_critical_and_high": unresolved_serious,
            "average_risk_score": round(float(avg_risk), 1) if avg_risk is not None else 0.0,
            "highest_risk_score": round(float(max_risk), 1) if max_risk is not None else 0.0,
            "pending_decisions": int(pending_approvals),
        },
        "findings_by_severity": severity_counts,
        "findings_by_status": {str(k): int(v) for k, v in status_rows},
        "findings_by_type": [{"type": str(t), "count": int(c)} for t, c in type_rows],
        "decisions": {
            "approved": decisions.get("approved", 0),
            "rejected": decisions.get("rejected", 0),
            "pending": decisions.get("pending", 0),
            "expired": decisions.get("expired", 0),
        },
        "trend": {
            "days": _TREND_DAYS,
            "points": [{"date": str(day), "count": int(count)} for day, count in trend_rows],
        },
        "top_risks": [
            {
                "id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "risk_score": round(float(f.risk_score), 1),
                "finding_type": f.finding_type,
                "asset_path": f.asset_path,
                "occurrence_count": f.occurrence_count,
            }
            for f in top_rows
        ],
        "coverage": {
            "total_scans": int(scan_row[0]),
            "last_scan_at": _as_aware(scan_row[1]).isoformat() if scan_row[1] else None,
        },
    }


@router.get("/soc")
async def soc_dashboard(
    organization_id: Optional[uuid.UUID] = Query(None),
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    Operational view: what needs a decision now, and whether detection is running.
    """
    org_id = resolve_organization_id(user, organization_id)
    now = _utcnow()

    queue_rows = (
        await db.execute(
            select(ApprovalRequest.risk_level, func.count())
            .where(ApprovalRequest.organization_id == org_id, ApprovalRequest.status == "pending")
            .group_by(ApprovalRequest.risk_level)
        )
    ).all()

    oldest = (
        await db.execute(
            select(func.min(ApprovalRequest.created_at)).where(
                ApprovalRequest.organization_id == org_id, ApprovalRequest.status == "pending"
            )
        )
    ).scalar_one_or_none()

    oldest_aware = _as_aware(oldest)
    oldest_age_hours = (
        round((now - oldest_aware).total_seconds() / 3600, 1) if oldest_aware else None
    )

    recent_findings = (
        await db.execute(
            select(Finding)
            .where(
                Finding.organization_id == org_id,
                Finding.remediation_status.notin_(_CLOSED_STATUSES),
            )
            .order_by(Finding.created_at.desc())
            .limit(10)
        )
    ).scalars().all()

    recent_scans = (
        await db.execute(
            select(Scan)
            .where(Scan.organization_id == org_id)
            .order_by(Scan.created_at.desc())
            .limit(8)
        )
    ).scalars().all()

    day_ago = now - timedelta(days=1)
    last_24h = (
        await db.execute(
            select(func.count())
            .select_from(Finding)
            .where(Finding.organization_id == org_id, Finding.created_at >= day_ago)
        )
    ).scalar_one()

    # Agent health is in-memory supervisor state, not a database row.
    agents = supervisor.list_agents()
    agent_summary = [
        {
            "agent_type": agent_type,
            "healthy": bool(instances and instances[0].get("is_healthy")),
            "status": instances[0].get("status") if instances else "unknown",
            "findings_produced": (
                instances[0].get("metrics", {}).get("total_findings", 0) if instances else 0
            ),
            "failures": instances[0].get("metrics", {}).get("tasks_failed", 0) if instances else 0,
        }
        for agent_type, instances in sorted(agents.items())
    ]

    return {
        "generated_at": now.isoformat(),
        "queue": {
            "by_risk": _ordered_counts(queue_rows, _RISK_ORDER),
            "total_pending": sum(int(c) for _, c in queue_rows),
            "oldest_pending_hours": oldest_age_hours,
        },
        "activity": {
            "findings_last_24h": int(last_24h),
            "agents_registered": len(agent_summary),
            "agents_unhealthy": sum(1 for a in agent_summary if not a["healthy"]),
        },
        "recent_findings": [
            {
                "id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "finding_type": f.finding_type,
                "risk_score": round(float(f.risk_score), 1),
                "remediation_status": f.remediation_status,
                "asset_path": f.asset_path,
                "created_at": _as_aware(f.created_at).isoformat() if f.created_at else None,
            }
            for f in recent_findings
        ],
        "recent_scans": [
            {
                "id": str(s.id),
                "agent_type": s.agent_type,
                "scan_type": s.scan_type,
                "status": s.status,
                "findings_count": s.findings_count,
                "critical_count": s.critical_count,
                "high_count": s.high_count,
                "duration_seconds": s.duration_seconds,
                "started_at": _as_aware(s.started_at).isoformat() if s.started_at else None,
            }
            for s in recent_scans
        ],
        "agents": agent_summary,
    }

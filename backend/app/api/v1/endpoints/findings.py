from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    assert_same_organization,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.models.finding import Finding

router = APIRouter(prefix="/findings", tags=["findings"])


def _finding_to_dict(f: Finding) -> dict:
    return {
        "id": str(f.id),
        "scan_id": str(f.scan_id),
        "organization_id": str(f.organization_id),
        "device_id": str(f.device_id) if f.device_id else None,
        "finding_type": f.finding_type,
        "severity": f.severity,
        "title": f.title,
        "description": f.description,
        "mitre_tactic": f.mitre_tactic,
        "mitre_technique": f.mitre_technique,
        "cve_id": f.cve_id,
        "cvss_score": f.cvss_score,
        "asset_path": f.asset_path,
        "remediation_status": f.remediation_status,
        "confidence_score": f.confidence_score,
        "false_positive_score": f.false_positive_score,
        "risk_score": f.risk_score,
        "occurrence_count": f.occurrence_count,
        "tags": f.tags or [],
        "created_at": f.created_at.isoformat(),
        "updated_at": f.updated_at.isoformat(),
    }


async def _load_scoped(db: AsyncSession, finding_id: uuid.UUID, user: CurrentUser) -> Finding:
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    assert_same_organization(user, finding.organization_id, "Finding")
    return finding


@router.get("")
async def list_findings(
    organization_id: Optional[uuid.UUID] = Query(None),
    severity: Optional[str] = Query(None),
    finding_type: Optional[str] = Query(None),
    remediation_status: Optional[str] = Query(None),
    limit: int = Query(50, le=500),
    offset: int = Query(0, ge=0),
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    org_id = resolve_organization_id(user, organization_id)

    q = select(Finding).where(Finding.organization_id == org_id)
    if severity:
        q = q.where(Finding.severity == severity)
    if finding_type:
        q = q.where(Finding.finding_type == finding_type)
    if remediation_status:
        q = q.where(Finding.remediation_status == remediation_status)
    q = q.order_by(Finding.risk_score.desc(), Finding.created_at.desc()).limit(limit).offset(offset)

    result = await db.execute(q)
    findings = result.scalars().all()
    return {
        "total": len(findings),
        "limit": limit,
        "offset": offset,
        "findings": [_finding_to_dict(f) for f in findings],
    }


@router.get("/{finding_id}")
async def get_finding(
    finding_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    finding = await _load_scoped(db, finding_id, user)
    data = _finding_to_dict(finding)
    # Threat-intelligence enrichment (indicator matches, known-exploited/public
    # exploit context, the rationale that raised the severity) is persisted on
    # raw_data during the scan pipeline but kept off the list payload to keep it
    # lean. It is surfaced here, on the detail view, where the context that
    # changed a finding is acted on — read straight from what was stored, never
    # synthesized. Absent when the finding was never enriched.
    raw = finding.raw_data or {}
    data["threat_intelligence"] = raw.get("threat_intelligence")
    return data


@router.patch("/{finding_id}/suppress")
async def suppress_finding(
    finding_id: uuid.UUID,
    reason: str = Query(..., min_length=10),
    user: CurrentUser = Depends(require_permission(Permission.FINDING_SUPPRESS)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    finding = await _load_scoped(db, finding_id, user)
    previous = finding.remediation_status
    finding.remediation_status = "suppressed"
    finding.suppression_reason = reason

    # Suppression hides a real detection from the queue, so who did it and why
    # has to be recoverable during an incident review.
    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="finding.suppressed",
        description=f"Suppressed finding '{finding.title}': {reason}",
        organization_id=finding.organization_id,
        resource_type="finding",
        resource_id=str(finding.id),
        severity="warning",
        before_state={"remediation_status": previous},
        after_state={"remediation_status": "suppressed", "suppression_reason": reason},
    )
    return {"id": str(finding.id), "remediation_status": finding.remediation_status}


@router.patch("/{finding_id}/false-positive")
async def mark_false_positive(
    finding_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_SUPPRESS)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    finding = await _load_scoped(db, finding_id, user)
    previous = finding.remediation_status
    finding.remediation_status = "false_positive"
    finding.false_positive_score = 1.0

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="finding.marked_false_positive",
        description=f"Marked finding as a false positive: {finding.title}",
        organization_id=finding.organization_id,
        resource_type="finding",
        resource_id=str(finding.id),
        severity="warning",
        before_state={"remediation_status": previous},
        after_state={"remediation_status": "false_positive"},
    )
    return {"id": str(finding.id), "remediation_status": finding.remediation_status}

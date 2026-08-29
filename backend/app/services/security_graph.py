from __future__ import annotations

"""
Security Graph + Attack Path — built from REAL relationships only.

Every node and edge is derived from data the platform already stores: foreign
keys (Finding.device_id / scan_id, Device.assigned_user_id, Investigation
device/scan/initiated_by, ApprovalRequest.finding_id, SecureShare
created_by/recipient) and real threat-intel enrichment
(Finding.raw_data.threat_intelligence.indicator_matches). Nothing is inferred or
invented: if two entities are not linked by real data, there is no edge, and no
attack path is claimed.

Everything is organization-scoped; a query never crosses a tenant boundary.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.device import Device
from app.models.finding import Finding
from app.models.investigation import Investigation
from app.models.scan import Scan
from app.models.secure_share import SecureShare
from app.models.user import User
from app.models.workflow import ApprovalRequest

# Bound the graph so a large org cannot produce an unbounded payload.
_MAX_FINDINGS = 200
_SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_PRIVILEGED_ROLES = {"admin", "super_admin", "soc_manager"}


@dataclass
class _Graph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    _edge_keys: set[tuple[str, str, str]] = field(default_factory=set)

    def add_node(self, node_id: str, node_type: str, label: str, **attrs: Any) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = {"id": node_id, "type": node_type, "label": label, **attrs}
        else:
            self.nodes[node_id].update({k: v for k, v in attrs.items() if v is not None})

    def add_edge(self, source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if source in self.nodes and target in self.nodes and key not in self._edge_keys:
            self._edge_keys.add(key)
            self.edges.append({"source": source, "target": target, "relation": relation})

    def to_dict(self) -> dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": self.edges}


def _nid(kind: str, ident: Any) -> str:
    return f"{kind}:{ident}"


def _sev_rank(sev: Optional[str]) -> int:
    return _SEVERITY_RANK.get((sev or "informational").lower(), 0)


async def build_graph(db: AsyncSession, organization_id: uuid.UUID) -> dict[str, Any]:
    """
    Build the organization's security graph from real relationships.

    Nodes: users, devices, scans, investigations, findings, IOCs, approvals,
    secure shares. Edges: only real FK / enrichment links.
    """
    g = _Graph()

    # Users (real accounts in the org).
    users = (await db.execute(select(User).where(User.organization_id == organization_id))).scalars().all()
    for u in users:
        g.add_node(_nid("user", u.id), "user", u.email, role=u.role)

    # Devices, linked to their assigned user.
    devices = (await db.execute(select(Device).where(Device.organization_id == organization_id))).scalars().all()
    for d in devices:
        g.add_node(_nid("device", d.id), "device", d.hostname or str(d.id),
                   risk_score=d.risk_score, os_type=d.os_type)
        if d.assigned_user_id:
            g.add_edge(_nid("user", d.assigned_user_id), _nid("device", d.id), "assigned_to")

    # Investigations (incidents), linked to device/scan/initiator.
    invs = (await db.execute(
        select(Investigation).where(Investigation.organization_id == organization_id)
        .order_by(Investigation.created_at.desc()).limit(100)
    )).scalars().all()
    for inv in invs:
        g.add_node(_nid("investigation", inv.id), "investigation", inv.title or inv.investigation_type,
                   severity=inv.highest_severity, risk_score=inv.risk_score, status=inv.stage)
        if inv.device_id:
            g.add_edge(_nid("investigation", inv.id), _nid("device", inv.device_id), "targets")
        if inv.initiated_by:
            g.add_edge(_nid("user", inv.initiated_by), _nid("investigation", inv.id), "initiated")
        if inv.scan_id:
            g.add_node(_nid("scan", inv.scan_id), "scan", f"scan {str(inv.scan_id)[:8]}")
            g.add_edge(_nid("investigation", inv.id), _nid("scan", inv.scan_id), "ran")

    # Findings (capped), linked to device, scan, and matched IOCs.
    findings = (await db.execute(
        select(Finding).where(Finding.organization_id == organization_id)
        .order_by(Finding.risk_score.desc()).limit(_MAX_FINDINGS)
    )).scalars().all()
    finding_ids: list[uuid.UUID] = []
    for f in findings:
        finding_ids.append(f.id)
        g.add_node(_nid("finding", f.id), "finding", f.title[:80], severity=f.severity,
                   risk_score=f.risk_score, status=f.remediation_status)
        if f.device_id:
            g.add_edge(_nid("device", f.device_id), _nid("finding", f.id), "has_finding")
        if f.scan_id:
            g.add_node(_nid("scan", f.scan_id), "scan", f"scan {str(f.scan_id)[:8]}")
            g.add_edge(_nid("scan", f.scan_id), _nid("finding", f.id), "produced")
        # Real IOC matches from threat-intel enrichment (no fabrication).
        raw = f.raw_data or {}
        ti = raw.get("threat_intelligence") if isinstance(raw, dict) else None
        matches = (ti or {}).get("indicator_matches") if isinstance(ti, dict) else None
        for m in matches or []:
            ind = (m or {}).get("indicator") if isinstance(m, dict) else None
            value = (ind or {}).get("value") if isinstance(ind, dict) else None
            if value:
                g.add_node(_nid("ioc", value), "ioc", str(value),
                           confidence=(ind or {}).get("confidence"),
                           source=(ind or {}).get("source"))
                g.add_edge(_nid("finding", f.id), _nid("ioc", value), "matched")

    # Approvals raised from those findings.
    if finding_ids:
        approvals = (await db.execute(
            select(ApprovalRequest).where(ApprovalRequest.finding_id.in_(finding_ids))
        )).scalars().all()
        for a in approvals:
            g.add_node(_nid("approval", a.id), "approval", a.title[:60], status=a.status,
                       risk_level=a.risk_level)
            g.add_edge(_nid("finding", a.finding_id), _nid("approval", a.id), "requires_approval")

    # Secure shares (owner + recipient), a sensitive-data relationship.
    shares = (await db.execute(
        select(SecureShare).where(SecureShare.organization_id == organization_id).limit(100)
    )).scalars().all()
    for s in shares:
        g.add_node(_nid("secure_share", s.id), "secure_share", s.share_reference, status=s.status)
        if s.created_by:
            g.add_edge(_nid("user", s.created_by), _nid("secure_share", s.id), "shared")
        if s.recipient_user_id:
            g.add_edge(_nid("secure_share", s.id), _nid("user", s.recipient_user_id), "shared_with")

    result = g.to_dict()
    result["counts"] = {
        "nodes": len(result["nodes"]),
        "edges": len(result["edges"]),
        "findings_capped": len(findings) >= _MAX_FINDINGS,
    }
    return result


async def node_risk_summary(
    db: AsyncSession, organization_id: uuid.UUID, node_type: str, node_id: str
) -> dict[str, Any]:
    """
    "Why is this asset risky?" — a real aggregation over the findings that
    actually touch this node. No invented risk.
    """
    if node_type == "device":
        try:
            did = uuid.UUID(node_id)
        except ValueError:
            return {"node": f"{node_type}:{node_id}", "reason": "invalid id", "findings": []}
        rows = (await db.execute(
            select(Finding).where(
                Finding.organization_id == organization_id, Finding.device_id == did
            ).order_by(Finding.risk_score.desc()).limit(50)
        )).scalars().all()
        by_sev: dict[str, int] = {}
        for f in rows:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        worst = max((f.severity for f in rows), key=_sev_rank, default=None)
        return {
            "node": f"device:{node_id}",
            "finding_count": len(rows),
            "severity_breakdown": by_sev,
            "worst_severity": worst,
            "max_risk_score": max((f.risk_score for f in rows), default=0.0),
            "top_findings": [
                {"id": str(f.id), "severity": f.severity, "title": f.title, "risk_score": f.risk_score}
                for f in rows[:5]
            ],
        }
    return {"node": f"{node_type}:{node_id}", "reason": "risk summary supported for devices in this phase"}


async def attack_paths(db: AsyncSession, organization_id: uuid.UUID) -> dict[str, Any]:
    """
    Conservative, evidence-based attack paths.

    A path is surfaced only when every hop is a real relationship: a device that
    actually has a high/critical open finding, assigned to a real user, whose
    role is actually privileged. These are *observed exposure paths*, not exploit
    predictions — no imaginary paths are generated.
    """
    # Devices with a real high/critical, not-yet-remediated finding.
    exposed = (await db.execute(
        select(Finding).where(
            Finding.organization_id == organization_id,
            Finding.severity.in_(["high", "critical"]),
            Finding.remediation_status.notin_(["remediated", "resolved", "verified"]),
        ).order_by(Finding.risk_score.desc()).limit(50)
    )).scalars().all()

    # Map devices → assigned privileged users (real assignment + real role).
    device_ids = {f.device_id for f in exposed if f.device_id}
    device_user: dict[uuid.UUID, Device] = {}
    if device_ids:
        for d in (await db.execute(
            select(Device).where(Device.id.in_(device_ids))
        )).scalars().all():
            device_user[d.id] = d
    user_cache: dict[uuid.UUID, User] = {}
    if device_user:
        uids = {d.assigned_user_id for d in device_user.values() if d.assigned_user_id}
        if uids:
            for u in (await db.execute(select(User).where(User.id.in_(uids)))).scalars().all():
                user_cache[u.id] = u

    paths: list[dict[str, Any]] = []
    for f in exposed:
        if not f.device_id or f.device_id not in device_user:
            continue
        dev = device_user[f.device_id]
        user = user_cache.get(dev.assigned_user_id) if dev.assigned_user_id else None
        if user is None or user.role not in _PRIVILEGED_ROLES:
            continue
        # Every hop below is a real, stored relationship.
        paths.append({
            "entry_point": {"type": "finding", "id": str(f.id), "title": f.title, "severity": f.severity},
            "path": [
                {"type": "finding", "label": f.title[:60], "severity": f.severity},
                {"type": "device", "label": dev.hostname or str(dev.id)},
                {"type": "user", "label": user.email, "role": user.role},
                {"type": "privilege", "label": f"{user.role} access"},
            ],
            "affected_asset": {"type": "user", "label": user.email, "role": user.role},
            "risk": "high" if f.severity == "high" else "critical",
            "recommended_control": (
                f"Remediate the {f.severity} finding on {dev.hostname or 'the device'}, and "
                f"require MFA / review privileges for {user.email} ({user.role})."
            ),
            "basis": "observed relationships (real finding → assigned device → privileged user)",
        })

    return {
        "paths": paths,
        "count": len(paths),
        "note": (
            "Exposure paths from observed relationships only; not exploit predictions. "
            "A path appears only when a real high/critical finding sits on a device assigned "
            "to a user with a real privileged role."
        ),
    }

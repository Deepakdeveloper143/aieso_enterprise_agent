from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.exceptions import AIESOBaseError
from app.management.enrollment import DeviceIdentity
from app.models.device import Device
from app.models.finding import Finding
from app.models.management import (
    DeviceGroup,
    DeviceGroupMembership,
    DeviceHeartbeat,
    EndpointEvent,
    EndpointTask,
)
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# A device is considered offline once it has missed several heartbeats. Three
# intervals rather than one: a single missed beat is a dropped packet or a lid
# closing for a moment, and an alert on every one of those trains people to
# ignore the alert.
HEARTBEAT_INTERVAL_SECONDS = 60
OFFLINE_AFTER_SECONDS = HEARTBEAT_INTERVAL_SECONDS * 3

_HEARTBEAT_RETENTION_DAYS = 30
_EVENT_RETENTION_DAYS = 90

# Endpoints send bursts after reconnecting. The cap bounds one request rather
# than throttling the endpoint, which would just move the backlog.
_MAX_EVENTS_PER_REPORT = 100


class FleetError(AIESOBaseError):
    """A fleet management operation was refused."""

    def __init__(self, message: str, code: str = "FLEET_ERROR") -> None:
        super().__init__(message, code=code)


@dataclass(frozen=True)
class FleetSummary:
    """The headline numbers for a manager's dashboard."""

    total_devices: int
    online: int
    offline: int
    isolated: int
    at_risk: int
    critical: int
    active_scans: int
    pending_approvals: int
    open_findings: int
    average_security_score: Optional[float]
    queue_depth: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_devices": self.total_devices,
            "online": self.online,
            "offline": self.offline,
            "isolated": self.isolated,
            "at_risk": self.at_risk,
            "critical": self.critical,
            "active_scans": self.active_scans,
            "pending_approvals": self.pending_approvals,
            "open_findings": self.open_findings,
            "average_security_score": self.average_security_score,
            "queue_depth": self.queue_depth,
        }


class FleetService:
    """
    Device groups, heartbeats, endpoint events, and the fleet view.

    Everything here is organization-scoped in the query itself. A manager
    console that could be talked into showing another tenant's estate is the
    worst failure this subsystem has, and a filter applied after the fact is
    one forgotten early return away from that.
    """

    def __init__(self, db: AsyncSession, audit: Optional[AuditEngine] = None) -> None:
        self._db = db
        self._audit = audit
        self._settings = get_settings()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Device groups
    # ------------------------------------------------------------------

    async def create_group(
        self,
        organization_id: uuid.UUID,
        name: str,
        created_by: uuid.UUID,
        description: Optional[str] = None,
        priority: int = 0,
    ) -> DeviceGroup:
        clean = (name or "").strip()
        if not clean:
            raise FleetError("A device group needs a name.")

        slug = _slugify(clean)
        existing = (
            await self._db.execute(
                select(DeviceGroup).where(
                    DeviceGroup.organization_id == organization_id,
                    DeviceGroup.slug == slug,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            raise FleetError(
                f"A device group named '{clean}' already exists.", code="GROUP_EXISTS"
            )

        group = DeviceGroup(
            organization_id=organization_id,
            name=clean[:120],
            slug=slug,
            description=(description or None),
            priority=priority,
            created_by=created_by,
        )
        self._db.add(group)
        await self._db.flush()
        return group

    async def list_groups(self, organization_id: uuid.UUID) -> list[dict[str, Any]]:
        rows = (
            await self._db.execute(
                select(
                    DeviceGroup,
                    func.count(DeviceGroupMembership.id),
                )
                .outerjoin(
                    DeviceGroupMembership,
                    DeviceGroupMembership.group_id == DeviceGroup.id,
                )
                .where(DeviceGroup.organization_id == organization_id)
                .group_by(DeviceGroup.id)
                .order_by(DeviceGroup.priority.desc(), DeviceGroup.name)
            )
        ).all()

        return [
            {
                "id": str(group.id),
                "name": group.name,
                "slug": group.slug,
                "description": group.description,
                "priority": group.priority,
                "is_active": group.is_active,
                "device_count": int(count or 0),
            }
            for group, count in rows
        ]

    async def set_group_membership(
        self,
        organization_id: uuid.UUID,
        group_id: uuid.UUID,
        device_ids: Sequence[uuid.UUID],
        added_by: uuid.UUID,
    ) -> dict[str, int]:
        """
        Replace a group's membership with exactly `device_ids`.

        Declarative rather than incremental, because a manager editing a group
        in a console is describing the end state. Add/remove calls would make
        the result depend on what the group happened to contain when the page
        was loaded.
        """
        group = await self._require_group(organization_id, group_id)

        valid = set(
            (
                await self._db.execute(
                    select(Device.id).where(
                        Device.organization_id == organization_id,
                        Device.id.in_(list(device_ids)) if device_ids else False,
                    )
                )
            ).scalars().all()
        )
        rejected = set(device_ids) - valid

        await self._db.execute(
            delete(DeviceGroupMembership).where(
                DeviceGroupMembership.group_id == group.id,
                DeviceGroupMembership.organization_id == organization_id,
            )
        )
        for device_id in valid:
            self._db.add(
                DeviceGroupMembership(
                    device_id=device_id,
                    group_id=group.id,
                    organization_id=organization_id,
                    added_by=added_by,
                )
            )
        await self._db.flush()

        if rejected:
            logger.warning(
                "Ignored %d device id(s) not in organization %s while setting group %s.",
                len(rejected),
                organization_id,
                group.name,
            )

        return {"members": len(valid), "rejected": len(rejected)}

    # ------------------------------------------------------------------
    # Heartbeats
    # ------------------------------------------------------------------

    async def record_heartbeat(
        self,
        identity: DeviceIdentity,
        payload: dict[str, Any],
        is_backfilled: bool = False,
    ) -> DeviceHeartbeat:
        """
        Accept one health report and update the device's live state.

        The heartbeat row is the history; the columns on `Device` are the
        current state the console reads. Both are written because the console
        must not have to aggregate a time series to answer "is this laptop
        online", which is the single most-asked question in the product.
        """
        device = (
            await self._db.execute(
                select(Device).where(
                    Device.id == identity.device_id,
                    Device.organization_id == identity.organization_id,
                )
            )
        ).scalar_one_or_none()
        if device is None:
            raise FleetError("Device not found.", code="DEVICE_NOT_FOUND")

        now = datetime.now(timezone.utc)
        reported_at = _parse_timestamp(payload.get("reported_at")) or now

        # A future timestamp means a skewed endpoint clock. Clamped rather than
        # rejected: the heartbeat is still evidence the device is alive, and
        # trusting the value would make it appear permanently fresh and hide a
        # later genuine outage.
        if reported_at > now + timedelta(minutes=5):
            logger.warning(
                "Device %s reported a heartbeat %s in the future; clamping.",
                device.hostname,
                reported_at - now,
            )
            reported_at = now

        heartbeat = DeviceHeartbeat(
            device_id=device.id,
            organization_id=identity.organization_id,
            agent_version=_string(payload.get("agent_version"), 50),
            agent_status=_string(payload.get("agent_status"), 30) or "online",
            policy_version=_string(payload.get("policy_version"), 50),
            cpu_percent=_percent(payload.get("cpu_percent")),
            memory_percent=_percent(payload.get("memory_percent")),
            disk_percent=_percent(payload.get("disk_percent")),
            security_score=_score(payload.get("security_score")),
            threat_level=_string(payload.get("threat_level"), 20),
            compliance_score=_score(payload.get("compliance_score")),
            quantum_readiness=_score(payload.get("quantum_readiness")),
            defender_enabled=_boolean(payload.get("defender_enabled")),
            firewall_enabled=_boolean(payload.get("firewall_enabled")),
            encryption_enabled=_boolean(payload.get("encryption_enabled")),
            open_findings=max(0, int(payload.get("open_findings") or 0)),
            pending_approvals=max(0, int(payload.get("pending_approvals") or 0)),
            active_scan_id=_uuid(payload.get("active_scan_id")),
            running_agents=_string_list(payload.get("running_agents")),
            is_backfilled=is_backfilled,
            reported_at=reported_at,
        )
        self._db.add(heartbeat)

        # A backfilled beat describes the past. Letting it overwrite the
        # device's current state would resurrect a stale status — an endpoint
        # that reconnects after an outage would flip back to whatever it was
        # reporting when it lost contact.
        if not is_backfilled:
            device.last_seen_at = reported_at
            device.agent_status = (
                "isolated" if device.is_isolated else heartbeat.agent_status
            )
            if heartbeat.agent_version:
                device.agent_version = heartbeat.agent_version
            if heartbeat.security_score is not None:
                device.risk_score = round(100.0 - heartbeat.security_score, 2)

        await self._db.flush()
        return heartbeat

    async def mark_stale_devices_offline(
        self, organization_id: Optional[uuid.UUID] = None
    ) -> int:
        """
        Flip devices that have stopped reporting to offline.

        Necessary because going offline produces no event — an endpoint that is
        switched off, or whose agent has crashed, cannot tell anyone. Only the
        absence of a heartbeat says so, and absence has to be looked for.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)
        filters = [
            Device.agent_status.in_(("online", "maintenance")),
            Device.last_seen_at.is_not(None),
            Device.last_seen_at < cutoff,
        ]
        if organization_id is not None:
            filters.append(Device.organization_id == organization_id)

        stale = (await self._db.execute(select(Device).where(*filters))).scalars().all()
        for device in stale:
            device.agent_status = "offline"
            logger.info(
                "Device %s marked offline: no heartbeat since %s.",
                device.hostname,
                device.last_seen_at,
            )
        if stale:
            await self._db.flush()
        return len(stale)

    # ------------------------------------------------------------------
    # Endpoint events
    # ------------------------------------------------------------------

    async def ingest_events(
        self, identity: DeviceIdentity, events: Sequence[dict[str, Any]]
    ) -> dict[str, int]:
        """
        Accept filtered security events from an endpoint.

        Deduplicated on the endpoint-supplied key. A beaconing implant emits
        the same event every thirty seconds; a thousand identical rows describe
        that worse than one row with a count and a time range, and they bury
        everything else in the live stream.
        """
        if len(events) > _MAX_EVENTS_PER_REPORT:
            raise FleetError(
                f"At most {_MAX_EVENTS_PER_REPORT} events may be reported at once.",
                code="TOO_MANY_EVENTS",
            )

        now = datetime.now(timezone.utc)
        created = 0
        merged = 0

        for raw in events:
            event_type = _string(raw.get("event_type"), 80)
            title = _string(raw.get("title"), 300)
            if not event_type or not title:
                continue

            severity = (_string(raw.get("severity"), 20) or "low").lower()
            if severity not in ("critical", "high", "medium", "low", "informational"):
                severity = "low"

            observed_at = _parse_timestamp(raw.get("observed_at")) or now
            if observed_at > now + timedelta(minutes=5):
                observed_at = now

            dedupe_key = _string(raw.get("dedupe_key"), 128)
            existing = None
            if dedupe_key:
                existing = (
                    await self._db.execute(
                        select(EndpointEvent).where(
                            EndpointEvent.device_id == identity.device_id,
                            EndpointEvent.dedupe_key == dedupe_key,
                        )
                    )
                ).scalar_one_or_none()

            if existing is not None:
                existing.occurrence_count += 1
                existing.last_seen_at = max(
                    _as_aware(existing.last_seen_at) or observed_at, observed_at
                )
                # A recurrence that is worse than the original raises the
                # severity; the reverse does not lower it, because the peak is
                # what an analyst needs to see.
                if _severity_rank(severity) > _severity_rank(existing.severity):
                    existing.severity = severity
                merged += 1
                continue

            self._db.add(
                EndpointEvent(
                    organization_id=identity.organization_id,
                    device_id=identity.device_id,
                    event_type=event_type,
                    severity=severity,
                    title=title,
                    payload=raw.get("payload") if isinstance(raw.get("payload"), dict) else None,
                    dedupe_key=dedupe_key,
                    first_seen_at=observed_at,
                    last_seen_at=observed_at,
                    correlation_id=_string(raw.get("correlation_id"), 128),
                    sequence=_optional_int(raw.get("sequence")),
                )
            )
            created += 1

        if created or merged:
            await self._db.flush()

        return {"created": created, "merged": merged, "received": len(events)}

    # ------------------------------------------------------------------
    # Fleet view
    # ------------------------------------------------------------------

    async def summary(self, organization_id: uuid.UUID) -> FleetSummary:
        """Aggregated server-side — deriving these from a page of devices would
        under-report as soon as the estate outgrows one page."""
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)

        totals = (
            await self._db.execute(
                select(
                    func.count(Device.id),
                    func.sum(
                        case(
                            (
                                (Device.last_seen_at.is_not(None))
                                & (Device.last_seen_at >= cutoff),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                    func.sum(case((Device.is_isolated.is_(True), 1), else_=0)),
                    func.avg(Device.risk_score),
                ).where(Device.organization_id == organization_id)
            )
        ).one()

        total = int(totals[0] or 0)
        online = int(totals[1] or 0)
        isolated = int(totals[2] or 0)
        average_risk = float(totals[3]) if totals[3] is not None else None

        at_risk = int(
            (
                await self._db.execute(
                    select(func.count(Device.id)).where(
                        Device.organization_id == organization_id,
                        Device.risk_score >= 40,
                        Device.risk_score < 70,
                    )
                )
            ).scalar_one()
            or 0
        )
        critical = int(
            (
                await self._db.execute(
                    select(func.count(Device.id)).where(
                        Device.organization_id == organization_id,
                        Device.risk_score >= 70,
                    )
                )
            ).scalar_one()
            or 0
        )

        active_scans = int(
            (
                await self._db.execute(
                    select(func.count(EndpointTask.id)).where(
                        EndpointTask.organization_id == organization_id,
                        EndpointTask.status.in_(("dispatched", "running")),
                    )
                )
            ).scalar_one()
            or 0
        )

        open_findings = int(
            (
                await self._db.execute(
                    select(func.count(Finding.id)).where(
                        Finding.organization_id == organization_id,
                        Finding.remediation_status.in_(("open", "pending", "in_progress")),
                    )
                )
            ).scalar_one()
            or 0
        )

        pending_approvals = int(
            (
                await self._db.execute(
                    select(func.count(EndpointTask.id)).where(
                        EndpointTask.organization_id == organization_id,
                        EndpointTask.requires_approval.is_(True),
                        EndpointTask.status == "queued",
                    )
                )
            ).scalar_one()
            or 0
        )

        queue_rows = (
            await self._db.execute(
                select(EndpointTask.status, func.count(EndpointTask.id))
                .where(EndpointTask.organization_id == organization_id)
                .group_by(EndpointTask.status)
            )
        ).all()

        return FleetSummary(
            total_devices=total,
            online=online,
            offline=max(0, total - online),
            isolated=isolated,
            at_risk=at_risk,
            critical=critical,
            active_scans=active_scans,
            pending_approvals=pending_approvals,
            open_findings=open_findings,
            average_security_score=(
                round(100.0 - average_risk, 2) if average_risk is not None else None
            ),
            queue_depth={row[0]: int(row[1]) for row in queue_rows},
        )

    async def list_devices(
        self,
        organization_id: uuid.UUID,
        group_id: Optional[uuid.UUID] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        query = select(Device).where(Device.organization_id == organization_id)

        if group_id is not None:
            member_ids = select(DeviceGroupMembership.device_id).where(
                DeviceGroupMembership.group_id == group_id,
                DeviceGroupMembership.organization_id == organization_id,
            )
            query = query.where(Device.id.in_(member_ids))
        if status:
            query = query.where(Device.agent_status == status)

        total = int(
            (
                await self._db.execute(
                    select(func.count()).select_from(query.subquery())
                )
            ).scalar_one()
            or 0
        )

        devices = (
            await self._db.execute(
                query.order_by(Device.risk_score.desc(), Device.hostname)
                .limit(max(1, min(500, limit)))
                .offset(max(0, offset))
            )
        ).scalars().all()

        cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)
        return {
            "total": total,
            "devices": [_device_row(device, cutoff) for device in devices],
        }

    async def device_detail(
        self, organization_id: uuid.UUID, device_id: uuid.UUID
    ) -> dict[str, Any]:
        device = (
            await self._db.execute(
                select(Device).where(
                    Device.id == device_id, Device.organization_id == organization_id
                )
            )
        ).scalar_one_or_none()
        if device is None:
            # 404-shaped rather than 403: confirming a device id exists in
            # another tenant is itself a disclosure.
            raise FleetError("Device not found.", code="DEVICE_NOT_FOUND")

        latest = (
            await self._db.execute(
                select(DeviceHeartbeat)
                .where(DeviceHeartbeat.device_id == device_id)
                .order_by(DeviceHeartbeat.reported_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        groups = (
            await self._db.execute(
                select(DeviceGroup.name)
                .join(
                    DeviceGroupMembership,
                    DeviceGroupMembership.group_id == DeviceGroup.id,
                )
                .where(DeviceGroupMembership.device_id == device_id)
            )
        ).scalars().all()

        recent_events = (
            await self._db.execute(
                select(EndpointEvent)
                .where(EndpointEvent.device_id == device_id)
                .order_by(EndpointEvent.last_seen_at.desc())
                .limit(20)
            )
        ).scalars().all()

        cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)
        return {
            **_device_row(device, cutoff),
            "os_version": device.os_version,
            "os_build": device.os_build,
            "ip_address": device.ip_address,
            "location": device.location,
            "department": device.department,
            "groups": list(groups),
            "first_enrolled_at": (
                device.first_enrolled_at.isoformat() if device.first_enrolled_at else None
            ),
            "latest_heartbeat": _heartbeat_row(latest) if latest else None,
            "recent_events": [_event_row(event) for event in recent_events],
        }

    async def heartbeat_history(
        self,
        organization_id: uuid.UUID,
        device_id: uuid.UUID,
        hours: int = 24,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(720, hours)))
        rows = (
            await self._db.execute(
                select(DeviceHeartbeat)
                .where(
                    DeviceHeartbeat.device_id == device_id,
                    DeviceHeartbeat.organization_id == organization_id,
                    DeviceHeartbeat.reported_at >= since,
                )
                .order_by(DeviceHeartbeat.reported_at.desc())
                .limit(max(1, min(2_000, limit)))
            )
        ).scalars().all()
        return [_heartbeat_row(row) for row in rows]

    # ------------------------------------------------------------------
    # Retention
    # ------------------------------------------------------------------

    async def prune(self) -> dict[str, int]:
        """
        Drop heartbeat and event history past its retention window.

        Heartbeats accumulate at one row per device per minute — a thousand
        endpoints produce about 43 million rows a month — so this is not
        housekeeping, it is what keeps the table queryable.
        """
        now = datetime.now(timezone.utc)

        heartbeats = await self._db.execute(
            delete(DeviceHeartbeat).where(
                DeviceHeartbeat.reported_at < now - timedelta(days=_HEARTBEAT_RETENTION_DAYS)
            )
        )
        events = await self._db.execute(
            delete(EndpointEvent).where(
                EndpointEvent.last_seen_at < now - timedelta(days=_EVENT_RETENTION_DAYS),
                EndpointEvent.finding_id.is_(None),
            )
        )

        removed = {
            "heartbeats": heartbeats.rowcount or 0,
            "events": events.rowcount or 0,
        }
        if any(removed.values()):
            logger.info(
                "Pruned %d heartbeat(s) and %d endpoint event(s).",
                removed["heartbeats"],
                removed["events"],
            )
        return removed

    async def _require_group(
        self, organization_id: uuid.UUID, group_id: uuid.UUID
    ) -> DeviceGroup:
        group = (
            await self._db.execute(
                select(DeviceGroup).where(
                    DeviceGroup.id == group_id,
                    DeviceGroup.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if group is None:
            raise FleetError("Device group not found.", code="GROUP_NOT_FOUND")
        return group


# ----------------------------------------------------------------------
# Serialization and coercion
#
# Every field below arrives from an endpoint agent, which is software running
# on a machine that may itself be compromised. Values are coerced and bounded
# rather than trusted: a negative CPU percentage or a 10 MB hostname is not a
# reason to fail a heartbeat, but it is a reason not to store it verbatim.
# ----------------------------------------------------------------------

def _device_row(device: Device, offline_cutoff: datetime) -> dict[str, Any]:
    last_seen = _as_aware(device.last_seen_at)
    is_online = last_seen is not None and last_seen >= offline_cutoff
    return {
        "id": str(device.id),
        "hostname": device.hostname,
        "os_type": device.os_type,
        "agent_version": device.agent_version,
        "agent_status": device.agent_status,
        "is_online": is_online,
        "is_isolated": device.is_isolated,
        "risk_score": device.risk_score,
        "security_score": round(100.0 - device.risk_score, 2),
        "last_seen_at": last_seen.isoformat() if last_seen else None,
    }


def _heartbeat_row(heartbeat: DeviceHeartbeat) -> dict[str, Any]:
    return {
        "reported_at": _as_aware(heartbeat.reported_at).isoformat(),
        "agent_status": heartbeat.agent_status,
        "agent_version": heartbeat.agent_version,
        "cpu_percent": heartbeat.cpu_percent,
        "memory_percent": heartbeat.memory_percent,
        "disk_percent": heartbeat.disk_percent,
        "security_score": heartbeat.security_score,
        "threat_level": heartbeat.threat_level,
        "compliance_score": heartbeat.compliance_score,
        "quantum_readiness": heartbeat.quantum_readiness,
        "defender_enabled": heartbeat.defender_enabled,
        "firewall_enabled": heartbeat.firewall_enabled,
        "encryption_enabled": heartbeat.encryption_enabled,
        "open_findings": heartbeat.open_findings,
        "pending_approvals": heartbeat.pending_approvals,
        "running_agents": heartbeat.running_agents or [],
        "is_backfilled": heartbeat.is_backfilled,
    }


def _event_row(event: EndpointEvent) -> dict[str, Any]:
    return {
        "id": str(event.id),
        "device_id": str(event.device_id),
        "event_type": event.event_type,
        "severity": event.severity,
        "title": event.title,
        "occurrence_count": event.occurrence_count,
        "first_seen_at": _as_aware(event.first_seen_at).isoformat(),
        "last_seen_at": _as_aware(event.last_seen_at).isoformat(),
        "finding_id": str(event.finding_id) if event.finding_id else None,
        "acknowledged": event.acknowledged_at is not None,
    }


_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


def _severity_rank(value: str) -> int:
    try:
        return _SEVERITY_ORDER.index((value or "low").lower())
    except ValueError:
        return 0


def _slugify(value: str) -> str:
    cleaned = "".join(
        character.lower() if character.isalnum() else "-" for character in value
    )
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-")[:120] or "group"


def _as_aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return _as_aware(value)
    if not isinstance(value, str):
        return None
    try:
        return _as_aware(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _string(value: Any, max_length: int) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text[:max_length] if text else None


def _percent(value: Any) -> Optional[float]:
    number = _optional_float(value)
    return None if number is None else max(0.0, min(100.0, number))


def _score(value: Any) -> Optional[float]:
    return _percent(value)


def _optional_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _optional_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _boolean(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _uuid(value: Any) -> Optional[uuid.UUID]:
    if not value:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _string_list(value: Any) -> Optional[list[str]]:
    if not isinstance(value, list):
        return None
    return [str(item)[:60] for item in value[:50]]

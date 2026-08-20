from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.device_deps import get_current_device
from app.core.audit_engine import AuditEngine
from app.database import get_db
from app.management.enrollment import DeviceIdentity, EnrollmentService
from app.management.fleet import HEARTBEAT_INTERVAL_SECONDS, FleetService
from app.management.task_queue import EndpointTaskQueue
from app.monitoring.publisher import (
    TOPIC_DEVICE_ENROLLED,
    TOPIC_DEVICE_HEARTBEAT,
    TOPIC_ENDPOINT_EVENT,
    TOPIC_TASK_STATE,
    publish_event,
)
from app.observability.middleware import client_ip

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# The device plane.
#
# Every route here is called by an endpoint agent, not by a person. Two
# properties hold throughout:
#
#   - The caller authenticates as a device and can only ever act as itself.
#     There is no parameter on any of these routes that names another device.
#   - The server answers; it never initiates. Endpoints pull their work, so a
#     laptop behind NAT, asleep, or on a home network behaves identically to
#     one in the office, and no inbound port is opened on any endpoint.
# ----------------------------------------------------------------------

router = APIRouter(prefix="/endpoint", tags=["endpoint-agent"])


class EnrollRequest(BaseModel):
    enrollment_token: str = Field(min_length=10, max_length=200)
    hostname: str = Field(min_length=1, max_length=255)
    os_type: str = Field(default="windows", max_length=50)
    os_version: Optional[str] = Field(default=None, max_length=100)
    os_build: Optional[str] = Field(default=None, max_length=50)
    agent_version: Optional[str] = Field(default=None, max_length=50)
    mac_address: Optional[str] = Field(default=None, max_length=17)
    # Stable identifiers used to recognize this machine on re-enrolment, so a
    # reimaged laptop updates its record instead of becoming a duplicate that
    # consumes a licence and alerts forever.
    hardware: dict[str, Any] = Field(default_factory=dict)


class HeartbeatRequest(BaseModel):
    """
    One periodic health report.

    Deliberately a fixed shape. Operational metrics and posture scores only —
    no file contents, no process lists, no user activity. An endpoint agent
    that uploads a continuous record of what a person is doing is surveillance,
    and this model is where that line is drawn: if it is not a field here, it
    is not sent on a timer.
    """

    agent_status: str = Field(default="online", max_length=30)
    agent_version: Optional[str] = Field(default=None, max_length=50)
    policy_version: Optional[str] = Field(default=None, max_length=50)

    cpu_percent: Optional[float] = Field(default=None, ge=0, le=100)
    memory_percent: Optional[float] = Field(default=None, ge=0, le=100)
    disk_percent: Optional[float] = Field(default=None, ge=0, le=100)

    security_score: Optional[float] = Field(default=None, ge=0, le=100)
    threat_level: Optional[str] = Field(default=None, max_length=20)
    compliance_score: Optional[float] = Field(default=None, ge=0, le=100)
    quantum_readiness: Optional[float] = Field(default=None, ge=0, le=100)

    defender_enabled: Optional[bool] = None
    firewall_enabled: Optional[bool] = None
    encryption_enabled: Optional[bool] = None

    open_findings: int = Field(default=0, ge=0)
    pending_approvals: int = Field(default=0, ge=0)
    active_scan_id: Optional[uuid.UUID] = None
    running_agents: list[str] = Field(default_factory=list, max_length=50)

    reported_at: Optional[str] = Field(default=None, max_length=64)
    # Set on beats queued while the management plane was unreachable, so a
    # burst of backfilled reports is not read as a live spike.
    is_backfilled: bool = False


class EndpointEventReport(BaseModel):
    event_type: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(default="low", max_length=20)
    payload: Optional[dict[str, Any]] = None
    dedupe_key: Optional[str] = Field(default=None, max_length=128)
    observed_at: Optional[str] = Field(default=None, max_length=64)
    correlation_id: Optional[str] = Field(default=None, max_length=128)
    sequence: Optional[int] = None


class EventBatchRequest(BaseModel):
    events: list[EndpointEventReport] = Field(default_factory=list, max_length=100)


class TaskAcknowledgeRequest(BaseModel):
    claim_token: str = Field(min_length=8, max_length=64)


class TaskReportRequest(BaseModel):
    claim_token: str = Field(min_length=8, max_length=64)
    status: str = Field(pattern="^(completed|failed)$")
    result: Optional[dict[str, Any]] = None
    error: Optional[str] = Field(default=None, max_length=4000)
    scan_id: Optional[uuid.UUID] = None


class RotateRequest(BaseModel):
    hardware: dict[str, Any] = Field(default_factory=dict)


# ----------------------------------------------------------------------
# Enrollment
# ----------------------------------------------------------------------

@router.post("/enroll", status_code=status.HTTP_201_CREATED)
async def enroll(
    payload: EnrollRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Admit an endpoint into an organization using an enrollment token.

    The only unauthenticated route in the device plane — it has to be, since
    the caller has no credential yet. It is rate limited by the edge layer's
    authentication tier, the token is single-use by default, and every
    rejection returns the same message so the endpoint cannot be used to probe
    which guessed tokens once existed.

    The device credential is returned exactly once. Only its digest is stored.
    """
    service = EnrollmentService(db, audit=AuditEngine(db))
    enrolled = await service.enroll(
        token_plaintext=payload.enrollment_token,
        hostname=payload.hostname,
        os_type=payload.os_type,
        os_version=payload.os_version,
        os_build=payload.os_build,
        agent_version=payload.agent_version,
        ip_address=client_ip(request),
        mac_address=payload.mac_address,
        hardware=payload.hardware,
    )

    await publish_event(
        topic=TOPIC_DEVICE_ENROLLED,
        organization_id=enrolled.organization_id,
        payload={
            "device_id": str(enrolled.device_id),
            "hostname": enrolled.hostname,
            "re_enrollment": enrolled.is_reenrollment,
        },
        severity="low",
        device_id=enrolled.device_id,
    )

    return {
        "device_id": str(enrolled.device_id),
        "organization_id": str(enrolled.organization_id),
        "device_credential": enrolled.credential,
        "credential_expires_at": (
            enrolled.credential_expires_at.isoformat()
            if enrolled.credential_expires_at
            else None
        ),
        "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
        "re_enrollment": enrolled.is_reenrollment,
        "warning": (
            "This credential is shown once. Store it in the local secure vault; "
            "it cannot be retrieved again, only rotated or revoked."
        ),
    }


@router.post("/credential/rotate")
async def rotate_credential(
    payload: RotateRequest,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Exchange this device's credential for a fresh one.

    The hardware fingerprint is checked here rather than on every request:
    verifying it constantly would lock out a legitimate endpoint after an
    ordinary hardware change, while checking it at rotation still makes a
    credential copied to another machine detectable — the clone must eventually
    rotate.
    """
    service = EnrollmentService(db, audit=AuditEngine(db))
    credential, expires_at = await service.rotate_credential(identity, payload.hardware)
    return {
        "device_credential": credential,
        "credential_expires_at": expires_at.isoformat(),
    }


# ----------------------------------------------------------------------
# Heartbeat
# ----------------------------------------------------------------------

@router.post("/heartbeat")
async def heartbeat(
    payload: HeartbeatRequest,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Report health and collect the current management directives.

    The response carries whether work is waiting, so a healthy endpoint needs
    one request per interval rather than a separate poll — which halves the
    request volume of the whole fleet.
    """
    fleet = FleetService(db)
    record = await fleet.record_heartbeat(
        identity=identity,
        payload=payload.model_dump(),
        is_backfilled=payload.is_backfilled,
    )

    queue = EndpointTaskQueue(db)
    depth = await queue.queue_depth(identity.organization_id)

    # Backfilled beats describe the past and are not broadcast — a console
    # showing them as live would misrepresent the fleet's current state.
    if not payload.is_backfilled:
        await publish_event(
            topic=TOPIC_DEVICE_HEARTBEAT,
            organization_id=identity.organization_id,
            payload={
                "device_id": str(identity.device_id),
                "hostname": identity.hostname,
                "agent_status": record.agent_status,
                "cpu_percent": record.cpu_percent,
                "memory_percent": record.memory_percent,
                "disk_percent": record.disk_percent,
                "security_score": record.security_score,
                "threat_level": record.threat_level,
                "open_findings": record.open_findings,
            },
            severity="informational",
            device_id=identity.device_id,
        )

    return {
        "acknowledged": True,
        "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
        "is_isolated": identity.is_isolated,
        "tasks_waiting": depth.get("queued", 0) > 0,
    }


# ----------------------------------------------------------------------
# Task collection
# ----------------------------------------------------------------------

@router.get("/tasks")
async def claim_tasks(
    limit: Annotated[int, Query(ge=1, le=20)] = 5,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Collect this endpoint's outstanding work.

    Scoped to the calling device by primary key — there is no parameter naming
    a device, so there is no filter to forget. Any task whose operation changes
    endpoint state is re-checked against its approval here, not only at
    dispatch: an approval can be revoked or expire between queuing and
    collection, and the endpoint must not act on a decision no longer in force.
    """
    queue = EndpointTaskQueue(db, audit=AuditEngine(db))
    claimed = await queue.claim(
        device_id=identity.device_id,
        organization_id=identity.organization_id,
        limit=limit,
    )
    return {"tasks": [task.to_dict() for task in claimed]}


@router.post("/tasks/{task_id}/accept")
async def accept_task(
    task_id: uuid.UUID,
    payload: TaskAcknowledgeRequest,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    queue = EndpointTaskQueue(db)
    task = await queue.acknowledge(identity.device_id, task_id, payload.claim_token)

    await publish_event(
        topic=TOPIC_TASK_STATE,
        organization_id=identity.organization_id,
        payload={
            "state": "running",
            "task_id": str(task.id),
            "device_id": str(identity.device_id),
            "hostname": identity.hostname,
            "operation": task.operation,
        },
        severity="low",
        device_id=identity.device_id,
    )
    return {"task_id": str(task.id), "status": task.status}


@router.post("/tasks/{task_id}/report")
async def report_task(
    task_id: uuid.UUID,
    payload: TaskReportRequest,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Report an outcome.

    A repeated report for an already-finished task is accepted and ignored
    rather than rejected: the endpoint may have completed the work and lost the
    response, and answering with an error would push it to retry an operation
    it has already performed — which for a remediation means doing it twice.
    """
    queue = EndpointTaskQueue(db, audit=AuditEngine(db))
    task = await queue.report(
        device_id=identity.device_id,
        task_id=task_id,
        claim_token=payload.claim_token,
        status=payload.status,
        result=payload.result,
        error=payload.error,
        scan_id=payload.scan_id,
    )

    await publish_event(
        topic=TOPIC_TASK_STATE,
        organization_id=identity.organization_id,
        payload={
            "state": task.status,
            "task_id": str(task.id),
            "device_id": str(identity.device_id),
            "hostname": identity.hostname,
            "operation": task.operation,
            "error": task.error,
        },
        severity="medium" if task.status == "failed" else "low",
        device_id=identity.device_id,
    )
    return {"task_id": str(task.id), "status": task.status}


# ----------------------------------------------------------------------
# Event reporting
# ----------------------------------------------------------------------

@router.post("/events")
async def report_events(
    payload: EventBatchRequest,
    identity: DeviceIdentity = Depends(get_current_device),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Submit security events the endpoint's local filtering judged worth sending.

    Filtered at source by design. Streaming every process start from every
    laptop would cost more than the signal is worth and would turn the
    management plane into a log of everyone's workday.

    Deduplicated on arrival: a beaconing implant emits the same event every
    thirty seconds, and one row with a count and a time range describes that
    better than a thousand identical rows — which would also bury everything
    else in the live stream.
    """
    fleet = FleetService(db)
    result = await fleet.ingest_events(
        identity, [event.model_dump() for event in payload.events]
    )

    # Only genuinely new, meaningful events are broadcast. Publishing every
    # merged recurrence would defeat the deduplication that just happened.
    for event in payload.events:
        if (event.severity or "low").lower() in ("critical", "high"):
            await publish_event(
                topic=TOPIC_ENDPOINT_EVENT,
                organization_id=identity.organization_id,
                payload={
                    "device_id": str(identity.device_id),
                    "hostname": identity.hostname,
                    "event_type": event.event_type,
                    "title": event.title,
                },
                severity=event.severity.lower(),
                device_id=identity.device_id,
                correlation_id=event.correlation_id,
            )

    return result

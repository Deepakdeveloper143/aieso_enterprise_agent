from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class DeviceGroup(AuditableMixin, Base):
    """
    A named set of endpoints — Finance, Developers, High Risk Devices.

    Groups exist so a policy or a schedule can be written once against a
    population rather than enumerated per device. "Deep scan every Finance
    laptop on Sunday at 02:00" has to survive someone joining the team on
    Monday, which a list of device ids does not.
    """

    __tablename__ = "device_groups"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # Higher wins when a device is in several groups whose policies disagree.
    # Without an explicit ordering, effective policy would depend on row order,
    # which is neither visible nor stable.
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    memberships: Mapped[list["DeviceGroupMembership"]] = relationship(
        back_populates="group", cascade="all, delete-orphan", lazy="noload"
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "slug", name="uq_device_group_slug"),
    )

    def __repr__(self) -> str:
        return f"<DeviceGroup name={self.name!r} org={self.organization_id}>"


class DeviceGroupMembership(AuditableMixin, Base):
    """
    One device's place in one group.

    Many-to-many rather than a column on `devices`: a finance laptop is also a
    remote-worker laptop, and forcing a single group would make every policy
    question require a new group for each combination.
    """

    __tablename__ = "device_group_memberships"

    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    group_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("device_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    added_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    group: Mapped[DeviceGroup] = relationship(back_populates="memberships")

    __table_args__ = (
        UniqueConstraint("device_id", "group_id", name="uq_device_group_membership"),
    )


class EnrollmentToken(AuditableMixin, Base):
    """
    A manager-issued credential that lets one or more endpoints join an
    organization.

    Stored as a digest, never in plaintext. An enrollment token is a bearer
    credential that creates devices inside a tenant, so a database disclosure
    that yielded usable tokens would let an attacker register endpoints into
    someone else's fleet and receive their tasks.

    Bounded three ways — an expiry, a use count, and revocation — because the
    common failure is not theft but carelessness: a token pasted into a
    deployment script and forgotten. Each bound limits how long that mistake
    stays exploitable.
    """

    __tablename__ = "enrollment_tokens"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    # A human-readable prefix, safe to display and to log, so a manager can
    # identify which token to revoke without the secret ever being shown again.
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)

    # Devices enrolled with this token join this group automatically, which is
    # what makes "one token per deployment wave" a usable pattern.
    device_group_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("device_groups.id", ondelete="SET NULL"), nullable=True
    )

    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_used_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    def __repr__(self) -> str:
        return f"<EnrollmentToken label={self.label!r} uses={self.use_count}/{self.max_uses}>"


class DeviceCredential(AuditableMixin, Base):
    """
    An endpoint's own authentication secret.

    Endpoints authenticate as themselves, never with a user's token. A device
    that carried a user credential would inherit that user's authority over the
    whole tenant — so compromising one laptop would yield the console. This
    credential grants exactly one thing: the right to act as this device.

    Stored as a digest for the same reason refresh tokens are.
    """

    __tablename__ = "device_credentials"

    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    secret_prefix: Mapped[str] = mapped_column(String(16), nullable=False)

    # Bound at enrolment from stable hardware attributes. Checked on rotation
    # rather than on every request: it makes cloning a credential onto a
    # different machine detectable, while tolerating the ordinary hardware
    # changes — a replaced disk, a new NIC — that would otherwise lock a
    # legitimate endpoint out of its own fleet.
    hardware_fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_used_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # Set when this credential is rotated, forming a chain. Presenting an
    # already-rotated credential means it was captured — the legitimate agent
    # would have discarded it.
    replaced_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)

    enrolled_via_token_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("enrollment_tokens.id", ondelete="SET NULL"), nullable=True
    )

    def __repr__(self) -> str:
        return f"<DeviceCredential device={self.device_id} revoked={self.revoked}>"


class DeviceHeartbeat(AuditableMixin, Base):
    """
    One periodic health report from an endpoint.

    Deliberately small. A heartbeat carries operational metrics and posture
    scores — never file contents, process lists, or user activity. An endpoint
    agent that uploads a continuous record of what a person is doing is
    surveillance, and this table is the boundary where that line is drawn: if
    it is not a column here, it is not sent on a timer.

    Retained as a series rather than overwritten, because "this device has been
    degrading for a week" is a different alert from "this device is degraded",
    and only the series can say which.
    """

    __tablename__ = "device_heartbeats"

    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    agent_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    agent_status: Mapped[str] = mapped_column(String(30), nullable=False, default="online")
    policy_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)

    cpu_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    disk_percent: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    security_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    threat_level: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    compliance_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    quantum_readiness: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    defender_enabled: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    firewall_enabled: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    encryption_enabled: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)

    open_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pending_approvals: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    active_scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)
    running_agents: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)

    # Queued while the management plane was unreachable and delivered late.
    # Flagged so a burst of backfilled heartbeats is not read as a live spike.
    is_backfilled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        # The two access patterns: the latest state of one device, and a fleet
        # sweep for devices that have gone quiet.
        Index("ix_device_heartbeats_device_reported", "device_id", "reported_at"),
        Index("ix_device_heartbeats_org_reported", "organization_id", "reported_at"),
    )

    def __repr__(self) -> str:
        return f"<DeviceHeartbeat device={self.device_id} at={self.reported_at}>"


class EndpointTask(AuditableMixin, Base):
    """
    One unit of work queued for an endpoint to perform on itself.

    The management plane never executes anything on a device. It queues a
    *typed* operation drawn from a fixed allowlist, and the endpoint validates,
    authorizes, and runs it locally. That distinction is the whole security
    argument for the feature: a queue of arbitrary commands would make the
    management server a remote shell for every machine in the estate, and
    compromising the console would compromise the fleet.

    Remediation tasks additionally carry an approval reference and cannot be
    claimed without one.
    """

    __tablename__ = "endpoint_tasks"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # A member of app.management.operations.EndpointOperation — never free text.
    operation: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    # Validated against that operation's schema before the row is written, so a
    # malformed task is rejected at the console rather than on the endpoint.
    parameters: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued", index=True)
    # queued | dispatched | accepted | running | completed | failed | cancelled | expired
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=5, index=True)

    # Set for any task that changes endpoint state. The queue refuses to hand
    # one out unless it references an approval that has actually been granted.
    approval_request_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("approval_requests.id", ondelete="SET NULL"), nullable=True
    )
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    schedule_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True, index=True)

    dispatched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # A task nobody collected must not sit in the queue forever: an endpoint
    # that comes back after a fortnight should not immediately run a scan
    # somebody queued and forgot.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)

    # Idempotency. An endpoint that completes a task and loses the response
    # before the acknowledgement lands would otherwise run it again on
    # reconnect; the claim token makes a repeated report recognizable.
    claim_token: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)

    result: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)

    __table_args__ = (
        # The claim query: this device's oldest live task, highest priority first.
        Index("ix_endpoint_tasks_device_status", "device_id", "status", "priority"),
        Index("ix_endpoint_tasks_org_created", "organization_id", "created_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<EndpointTask op={self.operation!r} device={self.device_id} "
            f"status={self.status!r}>"
        )


class EndpointEvent(AuditableMixin, Base):
    """
    A security-relevant event an endpoint decided was worth reporting.

    Filtered at source. Streaming every process start from every laptop would
    cost more bandwidth and storage than the signal is worth, and would turn
    the management plane into an activity log of everyone's workday. The
    endpoint applies local risk filtering first and sends only what crosses it.

    Deduplicated on arrival: a beaconing implant produces the same event every
    thirty seconds, and a thousand identical rows is a worse description of
    that than one row with a count and a time range.
    """

    __tablename__ = "endpoint_events"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )

    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="low", index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    payload: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    # Endpoint-supplied identity for the condition, so repeats collapse.
    dedupe_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )

    # Set once the event has been correlated into a finding, so the live stream
    # can show which alerts have been picked up and which are still raw.
    finding_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledged_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    sequence: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    __table_args__ = (
        UniqueConstraint("device_id", "dedupe_key", name="uq_endpoint_event_dedupe"),
        Index("ix_endpoint_events_org_last_seen", "organization_id", "last_seen_at"),
        Index("ix_endpoint_events_device_severity", "device_id", "severity"),
    )

    def __repr__(self) -> str:
        return (
            f"<EndpointEvent type={self.event_type!r} severity={self.severity!r} "
            f"device={self.device_id}>"
        )

from __future__ import annotations

import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional, Sequence

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.audit_engine import AuditEngine
from app.core.permissions import ROLE_RANK, role_rank
from app.exceptions import AIESOBaseError
from app.management.operations import (
    EndpointOperation,
    OperationError,
    get_spec,
    validate_parameters,
)
from app.models.device import Device
from app.models.management import (
    DeviceGroupMembership,
    EndpointTask,
)
from app.models.workflow import ApprovalRequest
from app.observability.context import correlation_id
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Terminal states. A task that has reached one of these is never handed out
# again, whatever an endpoint asks for.
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled", "expired"})
CLAIMABLE_STATUSES = frozenset({"queued"})

# How long a claimed-but-unreported task waits before it is considered
# abandoned. Generous relative to the operation's own timeout, because an
# endpoint that is mid-deep-scan and slow is not the same as one that crashed.
_ABANDON_GRACE_SECONDS = 300

_MAX_FANOUT = 5_000


class TaskQueueError(AIESOBaseError):
    """A task could not be queued, claimed, or reported."""

    def __init__(self, message: str, code: str = "TASK_QUEUE_ERROR") -> None:
        super().__init__(message, code=code)


@dataclass(frozen=True)
class ClaimedTask:
    """A task handed to an endpoint, with the token it must report back with."""

    task_id: uuid.UUID
    operation: str
    parameters: dict[str, Any]
    claim_token: str
    execution_timeout_seconds: int
    correlation_id: Optional[str]
    approval_request_id: Optional[uuid.UUID]

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": str(self.task_id),
            "operation": self.operation,
            "parameters": self.parameters,
            "claim_token": self.claim_token,
            "execution_timeout_seconds": self.execution_timeout_seconds,
            "correlation_id": self.correlation_id,
            "approval_request_id": (
                str(self.approval_request_id) if self.approval_request_id else None
            ),
        }


@dataclass(frozen=True)
class DispatchResult:
    """The outcome of queuing one operation across a set of endpoints."""

    operation: str
    queued: int
    skipped: int
    task_ids: tuple[uuid.UUID, ...]
    skipped_reasons: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "queued": self.queued,
            "skipped": self.skipped,
            "task_ids": [str(task_id) for task_id in self.task_ids],
            "skipped_reasons": self.skipped_reasons,
        }


class EndpointTaskQueue:
    """
    The central queue between the management plane and its endpoints.

    Three properties define it:

    *It queues, it does not execute.* Every task names an operation from a
    fixed allowlist. The endpoint validates and runs it locally under its own
    privilege checks. There is no path from this class to a command string.

    *It is pull-based.* Endpoints ask for work; the server never opens a
    connection to a device. That means an endpoint behind NAT, asleep, or on a
    home network works identically to one in the office, and there is no
    inbound port on a laptop for anyone to find.

    *State changes need an approval that was actually granted.* A task whose
    operation changes the endpoint is refused at claim time unless its
    `ApprovalRequest` is approved and unexpired — so a queued remediation
    cannot outlive the decision that authorized it.
    """

    def __init__(self, db: AsyncSession, audit: Optional[AuditEngine] = None) -> None:
        self._db = db
        self._audit = audit
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Queuing
    # ------------------------------------------------------------------

    async def dispatch(
        self,
        user: CurrentUser,
        operation: str | EndpointOperation,
        organization_id: uuid.UUID,
        device_ids: Optional[Sequence[uuid.UUID]] = None,
        group_id: Optional[uuid.UUID] = None,
        parameters: Optional[dict[str, Any]] = None,
        approval_request_id: Optional[uuid.UUID] = None,
        priority: int = 5,
        schedule_id: Optional[uuid.UUID] = None,
    ) -> DispatchResult:
        """
        Queue one operation for a device, a group, or an explicit set.

        Devices that cannot take the task are *skipped with a reason* rather
        than failing the whole dispatch. A fleet-wide scan where one laptop is
        isolated should scan the rest and say which it left out; refusing
        everything because of one exception would make bulk operations unusable
        in exactly the estate they exist for.
        """
        spec = get_spec(operation)
        validated = validate_parameters(spec.operation, parameters)

        self._assert_may_queue(user, spec)

        if spec.changes_state:
            if approval_request_id is None:
                raise TaskQueueError(
                    f"'{spec.operation.value}' changes endpoint state and requires an "
                    f"approved request before it can be queued.",
                    code="APPROVAL_REQUIRED",
                )
            await self._assert_approval_is_granted(organization_id, approval_request_id)

        targets = await self._resolve_targets(organization_id, device_ids, group_id)
        if not targets:
            raise TaskQueueError(
                "No devices matched this dispatch.", code="NO_TARGET_DEVICES"
            )
        if len(targets) > _MAX_FANOUT:
            raise TaskQueueError(
                f"This dispatch would target {len(targets)} devices, above the "
                f"{_MAX_FANOUT} limit. Narrow it to a group.",
                code="FANOUT_TOO_LARGE",
            )

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=spec.queue_ttl_seconds)
        trace = correlation_id()

        created: list[EndpointTask] = []
        skipped: dict[str, str] = {}

        for device in targets:
            reason = self._why_not(device, spec)
            if reason is not None:
                skipped[str(device.id)] = reason
                continue

            task = EndpointTask(
                organization_id=organization_id,
                device_id=device.id,
                operation=spec.operation.value,
                parameters=validated or None,
                status="queued",
                priority=max(1, min(10, priority)),
                requires_approval=spec.changes_state,
                approval_request_id=approval_request_id,
                created_by=user.id,
                schedule_id=schedule_id,
                expires_at=expires_at,
                correlation_id=trace,
            )
            self._db.add(task)
            created.append(task)

        # A single flush assigns every primary key, so the identifiers come
        # from the objects themselves. Re-querying by a timestamp window would
        # be both slower and wrong — a concurrent dispatch of the same
        # operation would have its tasks attributed to this call's response.
        await self._db.flush()

        queued = [task.device_id for task in created]
        task_ids = tuple(task.id for task in created)

        if self._audit:
            await self._audit.log_user_action(
                user_id=user.id,
                user_email=user.email,
                action="management.task.dispatched",
                description=(
                    f"Queued '{spec.operation.value}' for {len(queued)} endpoint(s)"
                    + (f", skipped {len(skipped)}" if skipped else "")
                    + "."
                ),
                organization_id=organization_id,
                resource_type="endpoint_task",
                severity="warning" if spec.changes_state else "info",
                metadata={
                    "operation": spec.operation.value,
                    "queued": len(queued),
                    "skipped": len(skipped),
                    "changes_state": spec.changes_state,
                    "approval_request_id": (
                        str(approval_request_id) if approval_request_id else None
                    ),
                },
            )

        logger.info(
            "Queued '%s' for %d endpoint(s) in organization %s (%d skipped).",
            spec.operation.value,
            len(queued),
            organization_id,
            len(skipped),
        )

        return DispatchResult(
            operation=spec.operation.value,
            queued=len(queued),
            skipped=len(skipped),
            task_ids=task_ids,
            skipped_reasons=skipped,
        )

    # ------------------------------------------------------------------
    # Claiming
    # ------------------------------------------------------------------

    async def claim(
        self, device_id: uuid.UUID, organization_id: uuid.UUID, limit: int = 5
    ) -> list[ClaimedTask]:
        """
        Hand this endpoint its outstanding work.

        Scoped to the calling device by primary key, so there is no filter to
        forget and no way to ask for another machine's tasks. Each claim gets a
        fresh token, which is what makes a duplicate report — the endpoint
        finished but lost the response — recognizable rather than a second
        execution.
        """
        limit = max(1, min(20, limit))
        now = datetime.now(timezone.utc)

        # Expire before selecting, so a stale task is never handed out on the
        # same call that would have retired it.
        await self.expire_stale(organization_id=organization_id)

        candidates = (
            await self._db.execute(
                select(EndpointTask)
                .where(
                    EndpointTask.device_id == device_id,
                    EndpointTask.organization_id == organization_id,
                    EndpointTask.status.in_(CLAIMABLE_STATUSES),
                    EndpointTask.expires_at > now,
                )
                .order_by(EndpointTask.priority.asc(), EndpointTask.created_at.asc())
                .limit(limit)
            )
        ).scalars().all()

        claimed: list[ClaimedTask] = []
        for task in candidates:
            spec = get_spec(task.operation)

            if spec.changes_state:
                # Re-checked here, not only at dispatch. An approval can be
                # revoked, expire, or be superseded between queuing and
                # collection, and the endpoint must not act on a decision that
                # is no longer in force.
                granted = await self._approval_is_granted(
                    organization_id, task.approval_request_id
                )
                if not granted:
                    task.status = "cancelled"
                    task.completed_at = now
                    task.error = (
                        "The approval authorizing this change is no longer valid."
                    )
                    logger.warning(
                        "Cancelled task %s at claim time: approval no longer valid.",
                        task.id,
                    )
                    continue

            token = secrets.token_urlsafe(32)
            task.status = "dispatched"
            task.claim_token = token
            task.dispatched_at = now
            task.attempt += 1

            claimed.append(
                ClaimedTask(
                    task_id=task.id,
                    operation=task.operation,
                    parameters=dict(task.parameters or {}),
                    claim_token=token,
                    execution_timeout_seconds=spec.execution_timeout_seconds,
                    correlation_id=task.correlation_id,
                    approval_request_id=task.approval_request_id,
                )
            )

        if candidates:
            await self._db.flush()

        return claimed

    async def acknowledge(
        self, device_id: uuid.UUID, task_id: uuid.UUID, claim_token: str
    ) -> EndpointTask:
        """Endpoint confirms it has accepted the task and is starting work."""
        task = await self._require_claimed(device_id, task_id, claim_token)
        now = datetime.now(timezone.utc)
        task.status = "running"
        task.accepted_at = task.accepted_at or now
        task.started_at = now
        await self._db.flush()
        return task

    async def report(
        self,
        device_id: uuid.UUID,
        task_id: uuid.UUID,
        claim_token: str,
        status: str,
        result: Optional[dict[str, Any]] = None,
        error: Optional[str] = None,
        scan_id: Optional[uuid.UUID] = None,
    ) -> EndpointTask:
        """
        Record an endpoint's outcome for a task.

        A repeated report for a task already in a terminal state is accepted
        and ignored rather than rejected. The endpoint may have completed the
        work and lost the response; answering with an error would push it to
        retry an operation it has already performed, which for a remediation
        means doing it twice.
        """
        if status not in ("completed", "failed"):
            raise TaskQueueError(
                "An endpoint may only report 'completed' or 'failed'.",
                code="INVALID_TASK_STATUS",
            )

        task = (
            await self._db.execute(
                select(EndpointTask).where(
                    EndpointTask.id == task_id, EndpointTask.device_id == device_id
                )
            )
        ).scalar_one_or_none()

        if task is None:
            raise TaskQueueError("Task not found.", code="TASK_NOT_FOUND")
        if task.claim_token != claim_token:
            # Wrong token means this device did not claim this task, or claimed
            # an earlier attempt of it. Either way the report is not about work
            # this task is currently waiting on.
            raise TaskQueueError(
                "This task was not claimed with that token.", code="INVALID_CLAIM_TOKEN"
            )
        if task.status in TERMINAL_STATUSES:
            logger.info(
                "Ignoring duplicate report for task %s already in state %r.",
                task_id,
                task.status,
            )
            return task

        now = datetime.now(timezone.utc)
        task.status = status
        task.completed_at = now
        task.result = result
        task.error = (error or None) if status == "failed" else None
        task.scan_id = scan_id
        await self._db.flush()

        try:
            self._instruments.agent_tasks.inc(
                agent_type=f"endpoint:{task.operation}", outcome=status
            )
            if task.started_at is not None:
                started = task.started_at
                if started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                self._instruments.agent_task_duration_ms.observe(
                    (now - started).total_seconds() * 1000.0,
                    agent_type=f"endpoint:{task.operation}",
                )
        except Exception as exc:  # pragma: no cover - instrumentation is never fatal
            logger.debug("Task metric update failed: %s", exc)

        if self._audit and get_spec(task.operation).changes_state:
            await self._audit.log(
                action="management.task.completed",
                description=(
                    f"Endpoint reported '{task.operation}' as {status}."
                ),
                actor_type="device",
                actor_id=str(device_id),
                organization_id=task.organization_id,
                resource_type="endpoint_task",
                resource_id=str(task.id),
                outcome="success" if status == "completed" else "failure",
                severity="warning",
                metadata={"operation": task.operation, "error": error},
            )

        return task

    # ------------------------------------------------------------------
    # Management
    # ------------------------------------------------------------------

    async def cancel(
        self,
        user: CurrentUser,
        organization_id: uuid.UUID,
        task_id: uuid.UUID,
        reason: str = "cancelled by operator",
    ) -> EndpointTask:
        """
        Withdraw a task.

        A task already running on an endpoint is marked cancelled here, but the
        endpoint is not interrupted — stopping a remediation halfway is more
        dangerous than letting it finish and verify. The cancellation prevents
        a retry and records the intent.
        """
        task = (
            await self._db.execute(
                select(EndpointTask).where(
                    EndpointTask.id == task_id,
                    EndpointTask.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if task is None:
            raise TaskQueueError("Task not found.", code="TASK_NOT_FOUND")
        if task.status in TERMINAL_STATUSES:
            raise TaskQueueError(
                f"This task already finished as '{task.status}'.",
                code="TASK_ALREADY_TERMINAL",
            )

        was_running = task.status == "running"
        task.status = "cancelled"
        task.completed_at = datetime.now(timezone.utc)
        task.error = reason[:500]
        await self._db.flush()

        if self._audit:
            await self._audit.log_user_action(
                user_id=user.id,
                user_email=user.email,
                action="management.task.cancelled",
                description=(
                    f"Cancelled '{task.operation}' on device {task.device_id}: {reason}"
                    + (" (already running on the endpoint)" if was_running else "")
                ),
                organization_id=organization_id,
                resource_type="endpoint_task",
                resource_id=str(task.id),
                severity="warning",
            )
        return task

    async def expire_stale(
        self, organization_id: Optional[uuid.UUID] = None
    ) -> int:
        """
        Retire tasks nobody collected, and reclaim ones nobody reported.

        Both matter for different reasons. An uncollected task must not ambush
        a laptop that returns from three weeks of leave. An unreported one
        would otherwise occupy the queue forever, because the endpoint that
        claimed it may have been reimaged mid-task.
        """
        now = datetime.now(timezone.utc)
        expired = 0

        stale_filter = [
            EndpointTask.status.in_(("queued", "dispatched")),
            EndpointTask.expires_at <= now,
        ]
        if organization_id is not None:
            stale_filter.append(EndpointTask.organization_id == organization_id)

        result = await self._db.execute(
            update(EndpointTask)
            .where(*stale_filter)
            .values(
                status="expired",
                completed_at=now,
                error="Expired before an endpoint collected it.",
            )
        )
        expired += result.rowcount or 0

        abandoned_filter = [
            EndpointTask.status.in_(("dispatched", "running")),
            EndpointTask.dispatched_at.is_not(None),
            EndpointTask.dispatched_at
            <= now - timedelta(seconds=_ABANDON_GRACE_SECONDS + 3_600),
        ]
        if organization_id is not None:
            abandoned_filter.append(EndpointTask.organization_id == organization_id)

        result = await self._db.execute(
            update(EndpointTask)
            .where(*abandoned_filter)
            .values(
                status="failed",
                completed_at=now,
                error="The endpoint never reported an outcome for this task.",
            )
        )
        expired += result.rowcount or 0

        if expired:
            logger.info("Retired %d stale endpoint task(s).", expired)
        return expired

    async def queue_depth(self, organization_id: uuid.UUID) -> dict[str, int]:
        rows = (
            await self._db.execute(
                select(EndpointTask.status, func.count(EndpointTask.id))
                .where(EndpointTask.organization_id == organization_id)
                .group_by(EndpointTask.status)
            )
        ).all()
        return {row[0]: int(row[1]) for row in rows}

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    @staticmethod
    def _assert_may_queue(user: CurrentUser, spec) -> None:
        """
        Two independent checks, not one.

        The permission answers "may this role do this kind of thing at all";
        the rank answers "is this role senior enough for this particular
        operation". An analyst holds `scan:run` and may queue a quick scan, but
        a fleet-wide deep scan is a capacity decision that needs a manager —
        and that distinction cannot be expressed as a permission without
        inventing one per operation.
        """
        if not user.has(spec.required_permission):
            raise TaskQueueError(
                f"Your role '{user.role}' does not grant "
                f"'{spec.required_permission.value}'.",
                code="FORBIDDEN",
            )
        if role_rank(user.role) < ROLE_RANK[spec.minimum_role]:
            raise TaskQueueError(
                f"Queuing '{spec.operation.value}' requires the "
                f"'{spec.minimum_role.value}' role or higher; yours is '{user.role}'.",
                code="FORBIDDEN",
            )

    @staticmethod
    def _why_not(device: Device, spec) -> Optional[str]:
        """Why this device cannot take this task, or None if it can."""
        if device.is_isolated and not spec.allowed_while_isolated:
            return "The device is isolated; only management operations are accepted."
        if device.agent_status == "maintenance":
            return "The device is in maintenance mode."
        return None

    async def _resolve_targets(
        self,
        organization_id: uuid.UUID,
        device_ids: Optional[Sequence[uuid.UUID]],
        group_id: Optional[uuid.UUID],
    ) -> list[Device]:
        """
        Expand a dispatch target into devices, always organization-scoped.

        The organization filter is part of the query rather than checked after,
        so a manager cannot reach another tenant's fleet by supplying its
        device ids — the query simply returns nothing for them.
        """
        if device_ids and group_id:
            raise TaskQueueError(
                "Target either a device set or a group, not both.",
                code="AMBIGUOUS_TARGET",
            )

        query = select(Device).where(Device.organization_id == organization_id)

        if device_ids:
            query = query.where(Device.id.in_(list(device_ids)))
        elif group_id is not None:
            member_ids = select(DeviceGroupMembership.device_id).where(
                DeviceGroupMembership.group_id == group_id,
                DeviceGroupMembership.organization_id == organization_id,
            )
            query = query.where(Device.id.in_(member_ids))

        return list((await self._db.execute(query)).scalars().all())

    async def _approval_is_granted(
        self, organization_id: uuid.UUID, approval_request_id: Optional[uuid.UUID]
    ) -> bool:
        if approval_request_id is None:
            return False
        approval = (
            await self._db.execute(
                select(ApprovalRequest).where(
                    ApprovalRequest.id == approval_request_id,
                    ApprovalRequest.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if approval is None or approval.status != "approved":
            return False

        expires_at = approval.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at < datetime.now(timezone.utc):
                return False
        return True

    async def _assert_approval_is_granted(
        self, organization_id: uuid.UUID, approval_request_id: uuid.UUID
    ) -> None:
        if not await self._approval_is_granted(organization_id, approval_request_id):
            raise TaskQueueError(
                "That approval is not granted, has expired, or belongs to another "
                "organization.",
                code="APPROVAL_NOT_GRANTED",
            )

    async def _require_claimed(
        self, device_id: uuid.UUID, task_id: uuid.UUID, claim_token: str
    ) -> EndpointTask:
        task = (
            await self._db.execute(
                select(EndpointTask).where(
                    EndpointTask.id == task_id,
                    EndpointTask.device_id == device_id,
                    EndpointTask.claim_token == claim_token,
                )
            )
        ).scalar_one_or_none()
        if task is None:
            raise TaskQueueError(
                "Task not found for this device and claim token.",
                code="TASK_NOT_FOUND",
            )
        if task.status in TERMINAL_STATUSES:
            raise TaskQueueError(
                f"This task already finished as '{task.status}'.",
                code="TASK_ALREADY_TERMINAL",
            )
        return task

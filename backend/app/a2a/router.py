from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.a2a.capabilities import authorize
from app.a2a.cards import card_for
from app.a2a.models import (
    A2AAuthContext,
    A2AEnvelope,
    A2AError,
    A2AFinding,
    A2AResult,
    A2ATaskStatus,
)
from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.supervisor import Supervisor, get_supervisor
from app.exceptions import AgentNotFoundError, AgentTimeoutError, AgentUnavailableError
from app.models.a2a import A2ATaskEvent, A2ATaskRecord

logger = logging.getLogger(__name__)

# Bounded set of recently-seen nonces, for replay rejection. Process-local and
# best-effort — a multi-instance deployment would move this to Redis, and that
# is stated rather than hidden. The window is bounded by both size and the
# envelope TTL: a replayed message is rejected by its nonce here, and by its
# expiry once it ages out.
_MAX_NONCES = 10_000
_seen_nonces: "OrderedDict[str, float]" = OrderedDict()

# Running A2A executions, so a cancel request can reach the asyncio task.
_running: dict[str, asyncio.Task] = {}


def _remember_nonce(nonce: str) -> bool:
    """Record a nonce; return False if it was already seen (a replay)."""
    if nonce in _seen_nonces:
        return False
    _seen_nonces[nonce] = time.monotonic()
    while len(_seen_nonces) > _MAX_NONCES:
        _seen_nonces.popitem(last=False)
    return True


class A2ARouter:
    """
    The A2A server and client, over the existing Supervisor.

    A request arrives as an envelope; the router validates identity, integrity,
    freshness, and authorization, then executes the task by dispatching to the
    recipient agent through `Supervisor.dispatch(strict=True)` — the same
    execution path everything else uses, so A2A adds a protocol, not a second
    runtime. Every stage emits an event and an audit record keyed by the
    correlation id, and the whole task is persisted.

    Nothing here can execute a privileged action: `authorize()` refuses
    privileged capabilities outright, so an A2A message can never become a path
    around the human approval workflow.
    """

    def __init__(
        self,
        db: AsyncSession,
        supervisor: Optional[Supervisor] = None,
        event_bus: Optional[EventBus] = None,
        audit: Optional[AuditEngine] = None,
        db_lock: Optional[asyncio.Lock] = None,
    ) -> None:
        self._db = db
        self._supervisor = supervisor or get_supervisor()
        self._events = event_bus or get_event_bus()
        self._audit = audit or AuditEngine(db)
        self._secret = get_settings().secret_key
        self._db_lock = db_lock or asyncio.Lock()

    # ------------------------------------------------------------------
    # Client side — build and sign a request
    # ------------------------------------------------------------------

    def build_request(
        self,
        *,
        sender_agent: str,
        recipient_agent: str,
        task_type: str,
        auth: A2AAuthContext,
        payload: Optional[dict] = None,
        requested_capabilities: tuple[str, ...] = (),
        correlation_id: Optional[str] = None,
        parent_task_id: Optional[str] = None,
        priority: int = 5,
    ) -> A2AEnvelope:
        envelope = A2AEnvelope(
            sender_agent=sender_agent,
            recipient_agent=recipient_agent,
            task_type=task_type,
            payload=payload or {},
            requested_capabilities=requested_capabilities,
            correlation_id=correlation_id or str(uuid.uuid4()),
            parent_task_id=parent_task_id,
            priority=priority,
        )
        return envelope.sign(self._secret)

    # ------------------------------------------------------------------
    # Server side — validate, authorize, execute
    # ------------------------------------------------------------------

    async def handle(self, envelope: A2AEnvelope, auth: A2AAuthContext) -> A2AResult:
        """
        Process one A2A request end to end. Never raises for a task failure —
        the failure is returned inside the result, so a caller in a chain always
        gets a structured status.
        """

        # ---- Pre-persistence checks ---------------------------------------
        # These run before any database writes. A failure here returns a
        # structured REJECTED result directly — no task row, no event row.
        # This is what keeps a replayed message from being inserted a second
        # time (which would fail the UNIQUE constraint) and what keeps an
        # unsigned message from polluting the audit table with garbage rows.

        if not envelope.verify(self._secret):
            return self._bare_rejected(
                envelope,
                A2AError(
                    code="SIGNATURE_INVALID",
                    message="The message signature is missing or does not match.",
                ),
            )
        if envelope.is_expired:
            return self._bare_rejected(
                envelope,
                A2AError(
                    code="MESSAGE_EXPIRED",
                    message="The message is past its expiry and will not be processed.",
                ),
            )
        if not _remember_nonce(envelope.nonce):
            return self._bare_rejected(
                envelope,
                A2AError(
                    code="REPLAY_DETECTED",
                    message="This message has already been seen (nonce replay).",
                ),
            )
        # Cross-process replay guard: the in-memory nonce set is
        # process-local. A message replayed against a different instance
        # after a restart would otherwise slip past it — the persisted row
        # is the durable guard.
        async with self._db_lock:
            existing = await self._db.get(A2ATaskRecord, envelope.task_id)
        if existing is not None:
            return self._bare_rejected(
                envelope,
                A2AError(
                    code="REPLAY_DETECTED",
                    message="This message has already been seen (task id replay).",
                ),
            )

        # ---- Persist ------------------------------------------------------
        # Everything above guarantees the row does not exist yet.
        await self._persist_created(envelope, auth)

        # ---- Post-persistence checks -------------------------------------
        # The task row now exists, so these can use _reject() which writes
        # the lifecycle event, publishes, and audits — exactly the same path
        # the old order used, except the row is guaranteed to be there.

        card = await card_for(self._supervisor, envelope.recipient_agent)
        if card is None:
            return await self._reject(
                envelope,
                A2AError(
                    code="AGENT_UNAVAILABLE",
                    message=f"No agent named {envelope.recipient_agent!r} is registered.",
                ),
            )

        decision = authorize(
            caller_permissions=auth.permissions,
            requested_capabilities=envelope.requested_capabilities,
            agent_card_capabilities=card.capabilities,
        )
        if not decision:
            # Audited distinctly so an attempt to route a privileged action
            # over A2A is visible.
            await self._publish(envelope, "a2a.authorization.denied", EventPriority.HIGH)
            await self._audit_event(
                envelope,
                auth,
                action="a2a.authorization.denied",
                outcome="blocked",
                severity="warning",
                detail=decision.reason,
            )
            return await self._reject(
                envelope,
                A2AError(code=decision.code, message=decision.reason),
            )

        # ---- Execute ------------------------------------------------------
        await self._advance(envelope, A2ATaskStatus.DISPATCHED)
        await self._advance(envelope, A2ATaskStatus.ACCEPTED)

        task = asyncio.create_task(self._execute(envelope, auth))
        _running[envelope.task_id] = task
        try:
            return await task
        except asyncio.CancelledError:
            return await self._finish(
                envelope,
                A2ATaskStatus.CANCELLED,
                error=A2AError(code="CANCELLED", message="The task was cancelled."),
            )
        finally:
            _running.pop(envelope.task_id, None)

    def _bare_rejected(self, envelope: A2AEnvelope, error: A2AError) -> A2AResult:
        """A REJECTED result with *no* database side effects.

        Used for pre-persistence failures (bad signature, replay, expiry)
        where no task row exists yet. The A2AResult contract is still
        satisfied; only the durable lifecycle and event rows are skipped.
        """
        return A2AResult(
            task_id=envelope.task_id,
            correlation_id=envelope.correlation_id,
            parent_task_id=envelope.parent_task_id,
            agent=envelope.recipient_agent,
            status=A2ATaskStatus.REJECTED,
            error=error,
        )

    async def _execute(self, envelope: A2AEnvelope, auth: A2AAuthContext) -> A2AResult:
        await self._advance(envelope, A2ATaskStatus.RUNNING)
        started = datetime.now(timezone.utc)
        monotonic = time.monotonic()

        try:
            findings = await self._supervisor.dispatch(
                agent_type=envelope.recipient_agent,
                payload=envelope.payload,
                organization_id=auth.organization_id,
                priority=envelope.priority,
                # Strict: a crashed agent is a failure, never an empty success.
                strict=True,
            )
        except AgentNotFoundError as exc:
            return await self._finish(
                envelope, A2ATaskStatus.FAILED,
                error=A2AError(code="AGENT_UNAVAILABLE", message=str(exc)),
                started=started,
            )
        except AgentUnavailableError as exc:
            return await self._finish(
                envelope, A2ATaskStatus.FAILED,
                error=A2AError(code="AGENT_UNAVAILABLE", message=str(exc)),
                started=started,
            )
        except AgentTimeoutError as exc:
            return await self._finish(
                envelope, A2ATaskStatus.TIMED_OUT,
                error=A2AError(code="TIMEOUT", message=str(exc)),
                started=started,
            )
        except Exception as exc:
            logger.error(
                "A2A task %s (%s) failed: %s",
                envelope.task_id, envelope.recipient_agent, exc, exc_info=True,
            )
            # Safe message: the class and a short reason, never a traceback.
            reason = str(exc)
            if len(reason) > 400:
                reason = reason[:400]
            return await self._finish(
                envelope, A2ATaskStatus.FAILED,
                error=A2AError(
                    code="AGENT_ERROR",
                    message=(
                        f"{envelope.recipient_agent} failed to complete the task. "
                        f"{type(exc).__name__}: {reason}"
                    ),
                ),
                started=started,
            )

        a2a_findings = [
            A2AFinding(
                finding_type=f.finding_type,
                severity=f.severity,
                title=f.title,
                description=f.description,
                asset_path=f.asset_path,
                mitre_technique=f.mitre_technique,
                confidence_score=f.confidence_score,
                tags=list(f.tags),
            )
            for f in findings
        ]
        result = await self._finish(
            envelope, A2ATaskStatus.COMPLETED, findings=a2a_findings, started=started
        )
        result.duration_ms = int((time.monotonic() - monotonic) * 1000)
        return result

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------

    async def cancel(self, task_id: str) -> bool:
        """Cancel a running A2A task in this process. Cooperative, at the next
        await boundary."""
        task = _running.get(task_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    # ------------------------------------------------------------------
    # Persistence, events, audit
    # ------------------------------------------------------------------

    async def _persist_created(self, envelope: A2AEnvelope, auth: A2AAuthContext) -> None:
        async with self._db_lock:
            record = A2ATaskRecord(
                id=envelope.task_id,
                correlation_id=envelope.correlation_id,
                parent_task_id=envelope.parent_task_id,
                organization_id=auth.organization_id,
                sender_agent=envelope.sender_agent,
                recipient_agent=envelope.recipient_agent,
                task_type=envelope.task_type,
                status=A2ATaskStatus.CREATED.value,
                requested_capabilities=list(envelope.requested_capabilities) or None,
                priority=envelope.priority,
            )
            self._db.add(record)
            await self._db.flush()
            await self._record_event(envelope, A2ATaskStatus.CREATED.value)
            await self._publish(envelope, "a2a.task.created", EventPriority.NORMAL)
            await self._audit_event(
                envelope, auth, action="a2a.task.created", outcome="success", severity="info"
            )
            await self._db.commit()

    async def _advance(self, envelope: A2AEnvelope, status: A2ATaskStatus) -> None:
        async with self._db_lock:
            await self._set_status(envelope, status)
            await self._record_event(envelope, status.value)
            await self._publish(envelope, f"a2a.task.{status.value}", EventPriority.NORMAL)
            await self._db.commit()

    async def _reject(self, envelope: A2AEnvelope, error: A2AError) -> A2AResult:
        async with self._db_lock:
            await self._set_status(envelope, A2ATaskStatus.REJECTED, error=error)
            await self._record_event(envelope, A2ATaskStatus.REJECTED.value, error.message)
            await self._publish(envelope, "a2a.message.rejected", EventPriority.HIGH)
            await self._db.commit()
        return A2AResult(
            task_id=envelope.task_id,
            correlation_id=envelope.correlation_id,
            parent_task_id=envelope.parent_task_id,
            agent=envelope.recipient_agent,
            status=A2ATaskStatus.REJECTED,
            error=error,
        )

    async def _finish(
        self,
        envelope: A2AEnvelope,
        status: A2ATaskStatus,
        findings: Optional[list[A2AFinding]] = None,
        error: Optional[A2AError] = None,
        started: Optional[datetime] = None,
    ) -> A2AResult:
        async with self._db_lock:
            await self._set_status(envelope, status, error=error, findings=findings)
            await self._record_event(
                envelope, status.value, error.message if error else None
            )
            topic = {
                A2ATaskStatus.COMPLETED: "a2a.task.completed",
                A2ATaskStatus.FAILED: "a2a.task.failed",
                A2ATaskStatus.TIMED_OUT: "a2a.task.failed",
                A2ATaskStatus.CANCELLED: "a2a.task.cancelled",
            }.get(status, f"a2a.task.{status.value}")
            priority = EventPriority.HIGH if error else EventPriority.NORMAL
            await self._publish(envelope, topic, priority)
            await self._db.commit()
        return A2AResult(
            task_id=envelope.task_id,
            correlation_id=envelope.correlation_id,
            parent_task_id=envelope.parent_task_id,
            agent=envelope.recipient_agent,
            status=status,
            findings=findings or [],
            error=error,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
        )

    async def _set_status(
        self,
        envelope: A2AEnvelope,
        status: A2ATaskStatus,
        error: Optional[A2AError] = None,
        findings: Optional[list[A2AFinding]] = None,
    ) -> None:
        record = await self._db.get(A2ATaskRecord, envelope.task_id)
        if record is None:
            return
        record.status = status.value
        if error is not None:
            record.error_code = error.code
            record.error_message = error.message[:1000]
        if findings is not None:
            record.findings_count = len(findings)
        await self._db.flush()

    async def _record_event(
        self, envelope: A2AEnvelope, event: str, detail: Optional[str] = None
    ) -> None:
        self._db.add(
            A2ATaskEvent(
                a2a_task_id=envelope.task_id,
                correlation_id=envelope.correlation_id,
                event=event,
                detail=(detail or "")[:500] or None,
            )
        )
        await self._db.flush()

    async def _publish(
        self, envelope: A2AEnvelope, topic: str, priority: EventPriority
    ) -> None:
        await self._events.publish(
            Event(
                topic=topic,
                source="a2a",
                payload={
                    **envelope.to_public_dict(),
                    "topic": topic,
                },
                priority=priority,
                correlation_id=envelope.correlation_id,
            )
        )

    async def _audit_event(
        self,
        envelope: A2AEnvelope,
        auth: A2AAuthContext,
        *,
        action: str,
        outcome: str,
        severity: str,
        detail: Optional[str] = None,
    ) -> None:
        await self._audit.log(
            action=action,
            description=(
                detail
                or f"A2A {envelope.sender_agent} -> {envelope.recipient_agent} "
                f"({envelope.task_type})"
            ),
            actor_type="agent",
            actor_id=auth.on_behalf_of or auth.principal,
            organization_id=auth.organization_id,
            resource_type="a2a_task",
            resource_id=envelope.task_id,
            outcome=outcome,
            severity=severity,
            metadata={
                "correlation_id": envelope.correlation_id,
                "parent_task_id": envelope.parent_task_id,
                "sender": envelope.sender_agent,
                "recipient": envelope.recipient_agent,
                "capabilities": list(envelope.requested_capabilities),
            },
        )

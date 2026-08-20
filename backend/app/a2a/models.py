from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

# ----------------------------------------------------------------------
# The A2A (Agent-to-Agent) message and task model.
#
# A2A is a *communication layer* over the existing Supervisor and agents, not a
# replacement for either. An envelope is how one participant (the Supervisor,
# or an agent acting on behalf of a workflow) asks another agent to do work,
# with the identity, capability, authorization, and correlation context that a
# bare `supervisor.dispatch()` call does not carry.
#
# Strongly typed on purpose. The prompt's warning — "do not create loose
# dictionaries everywhere" — is the right instinct: an envelope validated once
# at the boundary cannot carry a malformed field into an agent, and a typed
# result cannot quietly drop the error that explains a failure.
# ----------------------------------------------------------------------

# An envelope older than this is refused. Combined with the nonce, this is the
# replay window: a captured message is useless once it expires, and useless
# before then because its nonce has already been seen.
DEFAULT_TTL_SECONDS = 120

# Ceiling on a serialized payload. A2A carries task parameters, not bulk data;
# anything approaching this is a misuse, and unbounded payloads are a memory
# exhaustion vector.
MAX_PAYLOAD_BYTES = 256 * 1024


def _now() -> datetime:
    return datetime.now(timezone.utc)


class A2AMessageType(str, Enum):
    TASK_REQUEST = "task_request"
    TASK_RESULT = "task_result"
    TASK_ERROR = "task_error"
    TASK_CANCEL = "task_cancel"
    TASK_PROGRESS = "task_progress"


class A2ATaskStatus(str, Enum):
    CREATED = "created"
    DISPATCHED = "dispatched"
    ACCEPTED = "accepted"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"
    TIMED_OUT = "timed_out"


TERMINAL_STATUSES = frozenset(
    {
        A2ATaskStatus.COMPLETED,
        A2ATaskStatus.FAILED,
        A2ATaskStatus.CANCELLED,
        A2ATaskStatus.REJECTED,
        A2ATaskStatus.TIMED_OUT,
    }
)


class A2AAuthContext(BaseModel):
    """
    Who is asking, and with what authority.

    Reuses the platform's own identity — a principal id, organization, role, and
    the resolved permission set — rather than inventing a second auth system.
    The A2A server authorizes against *these* permissions, so an A2A task can
    never grant more than the caller already holds.
    """

    model_config = ConfigDict(frozen=True)

    principal: str  # user id, or a system principal like "supervisor"
    organization_id: Optional[uuid.UUID] = None
    role: Optional[str] = None
    permissions: tuple[str, ...] = ()
    # When a workflow acts for a user, the user it acts for — so an audit reads
    # "the supervisor ran this on behalf of alice", not just "the supervisor".
    on_behalf_of: Optional[str] = None

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions


class A2AError(BaseModel):
    """A structured, safe-to-surface failure. Never a stack trace."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


class A2AEnvelope(BaseModel):
    """
    One A2A message. A task request carries everything the recipient needs to
    validate the sender, the capability, and the authorization before running.
    """

    model_config = ConfigDict(use_enum_values=False)

    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    correlation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    # The task that spawned this one, so a chain (Supervisor → Security →
    # Vulnerability → …) is reconstructable end to end.
    parent_task_id: Optional[str] = None

    sender_agent: str
    recipient_agent: str
    message_type: A2AMessageType = A2AMessageType.TASK_REQUEST
    task_type: str

    priority: int = Field(default=5, ge=1, le=10)
    timestamp: datetime = Field(default_factory=_now)
    expires_at: datetime = Field(
        default_factory=lambda: _now() + timedelta(seconds=DEFAULT_TTL_SECONDS)
    )
    # Replay defence: unique per message, checked against a recently-seen set.
    nonce: str = Field(default_factory=lambda: uuid.uuid4().hex)

    requested_capabilities: tuple[str, ...] = ()
    payload: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    # Set by `sign()`; verified by the server. Excluded from the signed bytes.
    signature: Optional[str] = None

    @field_validator("sender_agent", "recipient_agent", "task_type")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must not be empty")
        return value.strip()

    @field_validator("payload")
    @classmethod
    def _bounded_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        size = len(json.dumps(value, default=str))
        if size > MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"payload is {size} bytes; the A2A limit is {MAX_PAYLOAD_BYTES}"
            )
        return value

    @property
    def is_expired(self) -> bool:
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires < _now()

    def signing_bytes(self) -> bytes:
        """
        Canonical bytes covered by the signature — everything identity- and
        intent-bearing, excluding the signature itself. Sorted keys so the same
        envelope always produces the same bytes on both sides.
        """
        material = {
            "task_id": self.task_id,
            "correlation_id": self.correlation_id,
            "parent_task_id": self.parent_task_id,
            "sender_agent": self.sender_agent,
            "recipient_agent": self.recipient_agent,
            "message_type": self.message_type.value,
            "task_type": self.task_type,
            "nonce": self.nonce,
            "expires_at": self.expires_at.isoformat(),
            "requested_capabilities": list(self.requested_capabilities),
            "payload": self.payload,
        }
        return json.dumps(material, sort_keys=True, default=str).encode("utf-8")

    def sign(self, secret: str) -> "A2AEnvelope":
        """
        Attach an HMAC-SHA256 signature.

        Integrity for in-process agents that share the platform secret: it
        proves the envelope was not altered between sender and recipient, and
        that it came from a holder of the secret. This is not cross-network PKI
        — the participants are components of one deployment — and that scope is
        deliberate and documented, not a gap being papered over.
        """
        self.signature = hmac.new(
            secret.encode("utf-8"), self.signing_bytes(), hashlib.sha256
        ).hexdigest()
        return self

    def verify(self, secret: str) -> bool:
        if not self.signature:
            return False
        expected = hmac.new(
            secret.encode("utf-8"), self.signing_bytes(), hashlib.sha256
        ).hexdigest()
        # Constant-time: a signature check that leaks timing is a signature
        # check an attacker can grind against.
        return hmac.compare_digest(expected, self.signature)

    def to_public_dict(self) -> dict[str, Any]:
        """For API/event surfaces — never includes the signature or secrets."""
        return {
            "task_id": self.task_id,
            "correlation_id": self.correlation_id,
            "parent_task_id": self.parent_task_id,
            "sender_agent": self.sender_agent,
            "recipient_agent": self.recipient_agent,
            "message_type": self.message_type.value,
            "task_type": self.task_type,
            "priority": self.priority,
            "requested_capabilities": list(self.requested_capabilities),
            "timestamp": self.timestamp.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }


class A2AFinding(BaseModel):
    """A finding as it travels over A2A. Mirrors the agent finding, flattened."""

    finding_type: str
    severity: str
    title: str
    description: str = ""
    asset_path: Optional[str] = None
    mitre_technique: Optional[str] = None
    confidence_score: float = 1.0
    tags: list[str] = Field(default_factory=list)


class A2AResult(BaseModel):
    """
    The typed outcome of an A2A task.

    Carries the error *inside* the result rather than raising across the
    boundary, so a caller in a chain always gets a structured status — the
    Supervisor never has to tell "the agent found nothing" from "the call blew
    up" by inspecting an exception.
    """

    task_id: str
    correlation_id: str
    parent_task_id: Optional[str] = None
    agent: str
    status: A2ATaskStatus
    findings: list[A2AFinding] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    error: Optional[A2AError] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_ms: int = 0

    @property
    def succeeded(self) -> bool:
        return self.status == A2ATaskStatus.COMPLETED

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "correlation_id": self.correlation_id,
            "parent_task_id": self.parent_task_id,
            "agent": self.agent,
            "status": self.status.value,
            "findings": [f.model_dump() for f in self.findings],
            "evidence": self.evidence,
            "error": self.error.to_dict() if self.error else None,
            "duration_ms": self.duration_ms,
        }

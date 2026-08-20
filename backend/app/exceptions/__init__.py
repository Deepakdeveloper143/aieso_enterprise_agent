from __future__ import annotations

from typing import Any, Optional


class AIESOBaseError(Exception):
    """Root exception for all AI-ESO errors."""

    def __init__(self, message: str, code: str = "AIES0_ERROR", detail: Optional[Any] = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.detail = detail

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(code={self.code!r}, message={self.message!r})"


# ------------------------------------------------------------------
# Agent Errors
# ------------------------------------------------------------------

class AgentError(AIESOBaseError):
    """An agent encountered an unrecoverable error."""


class AgentNotFoundError(AgentError):
    def __init__(self, agent_id: str) -> None:
        super().__init__(f"Agent not found: {agent_id}", code="AGENT_NOT_FOUND")


class AgentUnavailableError(AgentError):
    def __init__(self, agent_id: str) -> None:
        super().__init__(f"Agent unavailable: {agent_id}", code="AGENT_UNAVAILABLE")


class AgentTimeoutError(AgentError):
    def __init__(self, agent_id: str, timeout: int) -> None:
        super().__init__(
            f"Agent {agent_id} timed out after {timeout}s", code="AGENT_TIMEOUT"
        )


# ------------------------------------------------------------------
# Workflow Errors
# ------------------------------------------------------------------

class WorkflowError(AIESOBaseError):
    """Workflow state machine error."""


class InvalidStateTransitionError(WorkflowError):
    def __init__(self, from_state: str, to_state: str) -> None:
        super().__init__(
            f"Invalid workflow transition: {from_state} → {to_state}",
            code="INVALID_TRANSITION",
        )


class WorkflowNotFoundError(WorkflowError):
    def __init__(self, workflow_id: str) -> None:
        super().__init__(f"Workflow not found: {workflow_id}", code="WORKFLOW_NOT_FOUND")


class ApprovalRequiredError(WorkflowError):
    def __init__(self, workflow_id: str) -> None:
        super().__init__(
            f"Workflow {workflow_id} requires human approval before execution.",
            code="APPROVAL_REQUIRED",
        )


class ApprovalExpiredError(WorkflowError):
    def __init__(self, workflow_id: str) -> None:
        super().__init__(
            f"Approval for workflow {workflow_id} has expired.",
            code="APPROVAL_EXPIRED",
        )


# ------------------------------------------------------------------
# PromptPurify Errors
# ------------------------------------------------------------------

class PromptPurifyError(AIESOBaseError):
    """PromptPurify blocked or transformed a request."""


class PromptInjectionError(PromptPurifyError):
    def __init__(self, pattern: str) -> None:
        super().__init__(
            f"Prompt injection detected: {pattern}", code="PROMPT_INJECTION"
        )


class JailbreakDetectedError(PromptPurifyError):
    def __init__(self, pattern: str) -> None:
        super().__init__(f"Jailbreak attempt detected: {pattern}", code="JAILBREAK")


class PIIDetectedError(PromptPurifyError):
    def __init__(self, pii_types: list[str]) -> None:
        super().__init__(
            f"PII detected and redacted: {', '.join(pii_types)}", code="PII_DETECTED"
        )


class SecretDetectedError(PromptPurifyError):
    def __init__(self, secret_types: list[str]) -> None:
        super().__init__(
            f"Secrets detected and redacted: {', '.join(secret_types)}",
            code="SECRET_DETECTED",
        )


# ------------------------------------------------------------------
# LLM Errors
# ------------------------------------------------------------------

class LLMError(AIESOBaseError):
    """LLM call failure."""


class LLMRateLimitError(LLMError):
    def __init__(self) -> None:
        super().__init__("LLM rate limit exceeded.", code="LLM_RATE_LIMIT")


class LLMContextLimitError(LLMError):
    def __init__(self, tokens: int, limit: int) -> None:
        super().__init__(
            f"Prompt too long: {tokens} tokens exceeds limit of {limit}.",
            code="LLM_CONTEXT_LIMIT",
        )


# ------------------------------------------------------------------
# Cost / Budget Errors
# ------------------------------------------------------------------

class CostError(AIESOBaseError):
    """Cost accounting or budget failure."""


class BudgetExceededError(CostError):
    """
    An enforced spending limit would be breached by this call.

    Carries the figures rather than only a message so the caller can render a
    useful refusal — "you are at $412 of a $400 monthly limit" is actionable
    where "budget exceeded" is not.
    """

    def __init__(
        self,
        period: str,
        spent_usd: float,
        limit_usd: float,
        operation: str = "all operations",
    ) -> None:
        super().__init__(
            f"The {period} AI budget for {operation} has been reached: "
            f"${spent_usd:.2f} spent against a ${limit_usd:.2f} limit. "
            f"Security scanning and findings are unaffected.",
            code="BUDGET_EXCEEDED",
        )
        self.period = period
        self.spent_usd = spent_usd
        self.limit_usd = limit_usd
        self.operation = operation


# ------------------------------------------------------------------
# Memory Store Errors
# ------------------------------------------------------------------

class MemoryError_(AIESOBaseError):
    """
    Session memory store failure.

    Named with a trailing underscore to avoid shadowing the builtin
    `MemoryError`, which means something entirely different and would be
    caught by mistake by any `except MemoryError` in a dependency.
    """

    def __init__(self, message: str, code: str = "MEMORY_ERROR") -> None:
        super().__init__(message, code=code)


class SessionNotFoundError(MemoryError_):
    def __init__(self, session_id: str) -> None:
        super().__init__(
            f"Conversation session not found: {session_id}", code="SESSION_NOT_FOUND"
        )


# ------------------------------------------------------------------
# Evaluation Errors
# ------------------------------------------------------------------

class EvaluationError(AIESOBaseError):
    """Agent evaluation harness failure."""

    def __init__(self, message: str, code: str = "EVALUATION_ERROR") -> None:
        super().__init__(message, code=code)


class EvaluationSuiteNotFoundError(EvaluationError):
    def __init__(self, suite: str) -> None:
        super().__init__(
            f"No evaluation suite registered under the name {suite!r}.",
            code="EVALUATION_SUITE_NOT_FOUND",
        )


# ------------------------------------------------------------------
# Database / Repository Errors
# ------------------------------------------------------------------

class RepositoryError(AIESOBaseError):
    """Data access error."""


class RecordNotFoundError(RepositoryError):
    def __init__(self, entity: str, record_id: str) -> None:
        super().__init__(
            f"{entity} with id {record_id} not found.", code="RECORD_NOT_FOUND"
        )


class DatabaseError(AIESOBaseError):
    """Database connectivity or schema-state failure."""

    def __init__(self, message: str, code: str = "DATABASE_ERROR") -> None:
        super().__init__(message, code=code)


class DatabaseUnavailableError(DatabaseError):
    """
    The database could not be reached.

    Distinct from a failed statement: nothing about the request was wrong, so
    the caller is told to retry rather than shown an internal error.
    """

    def __init__(self, detail: str = "") -> None:
        super().__init__(
            "The database is temporarily unreachable. Please retry in a moment.",
            code="DATABASE_UNAVAILABLE",
        )
        self.detail = detail


class SchemaOutOfDateError(DatabaseError):
    """The database schema does not match the revision the code expects."""

    def __init__(self, current: str | None, expected: str) -> None:
        super().__init__(
            f"Database schema is out of date: the database is at "
            f"{current or 'no revision (never migrated)'} but the code expects "
            f"{expected}. Run 'alembic upgrade head' before starting AI-ESO.",
            code="SCHEMA_OUT_OF_DATE",
        )
        self.current = current
        self.expected = expected


# ------------------------------------------------------------------
# Auth / Authorization Errors
# ------------------------------------------------------------------

class AuthError(AIESOBaseError):
    """Authentication or authorization failure."""


class UnauthorizedError(AuthError):
    def __init__(self) -> None:
        super().__init__("Authentication required.", code="UNAUTHORIZED")


class ForbiddenError(AuthError):
    def __init__(self, resource: str) -> None:
        super().__init__(f"Access denied to resource: {resource}", code="FORBIDDEN")


# ------------------------------------------------------------------
# Multi-factor Authentication Errors
#
# Subclasses of AuthError so the existing handler maps them to 401/403
# without a new registration, while keeping distinct codes the client can
# branch on — "enrol first" and "that code was wrong" call for different UI.
# ------------------------------------------------------------------

class MFAError(AuthError):
    """Multi-factor authentication failure."""


class MFARequiredError(MFAError):
    def __init__(self) -> None:
        super().__init__(
            "Multi-factor authentication is required for this account.",
            code="MFA_REQUIRED",
        )


class MFANotEnrolledError(MFAError):
    def __init__(self) -> None:
        super().__init__(
            "This account has not completed multi-factor enrolment.",
            code="MFA_NOT_ENROLLED",
        )


class InvalidMFACodeError(MFAError):
    def __init__(self) -> None:
        # Deliberately identical whether the code was malformed, wrong, or
        # already used. Distinguishing them tells an attacker which of those
        # they achieved, and replay in particular confirms a valid code was
        # captured.
        super().__init__(
            "That verification code is not valid.", code="MFA_INVALID_CODE"
        )

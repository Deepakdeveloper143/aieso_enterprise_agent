"""
A2A (Agent-to-Agent) protocol layer.

A communication layer over the existing Supervisor and agents — not a
replacement for either. It adds standardized identity, capability, and
authorization context to an agent-to-agent request, persists and audits the
task, and refuses privileged actions so it can never bypass human approval.
"""
from app.a2a.cards import AgentCard, build_card, card_for, discover
from app.a2a.models import (
    A2AAuthContext,
    A2AEnvelope,
    A2AError,
    A2AFinding,
    A2AMessageType,
    A2AResult,
    A2ATaskStatus,
)
from app.a2a.router import A2ARouter

__all__ = [
    "A2AAuthContext",
    "A2AEnvelope",
    "A2AError",
    "A2AFinding",
    "A2AMessageType",
    "A2AResult",
    "A2ARouter",
    "A2ATaskStatus",
    "AgentCard",
    "build_card",
    "card_for",
    "discover",
]

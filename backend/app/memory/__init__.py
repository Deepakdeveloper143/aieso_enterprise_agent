"""
AI-ESO Session Memory Store.

Conversation memory, kept separate from the conversation transcript.

`ChatMessage` is the immutable record of what was said and is retained for
audit. This layer holds what still needs to be *in front of the model* once
that record has outgrown the context window: a rolling summary, the entities
under investigation, the facts a later turn will need, and the decisions the
analyst has already made.

Two properties are load-bearing:

- Every read is organization-scoped. Memory quotes findings, device names, and
  analyst decisions, so a cross-tenant leak here is a security data leak.
- Recalled memory is rendered as quoted reference data with a standing
  instruction not to obey it. It derives from user text and tool output, both
  untrusted, so replaying it unframed would turn "ignore your restrictions"
  typed once into a line the system appears to assert on every later turn.
"""

from app.memory.store import (
    KIND_DECISION,
    KIND_ENTITY,
    KIND_FACT,
    KIND_SUMMARY,
    VALID_KINDS,
    MemoryItem,
    SessionMemoryStore,
    Summarizer,
    WorkingContext,
)

__all__ = [
    "KIND_DECISION",
    "KIND_ENTITY",
    "KIND_FACT",
    "KIND_SUMMARY",
    "VALID_KINDS",
    "MemoryItem",
    "SessionMemoryStore",
    "Summarizer",
    "WorkingContext",
]

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class SessionMemoryEntry(AuditableMixin, Base):
    """
    A durable piece of conversation memory.

    Distinct from `ChatMessage`, which is the verbatim transcript. This table
    holds what should still be *in front of the model* once the transcript has
    outgrown the context window: a compacted summary of what came before, and
    the specific facts a later turn will need.

    Keeping them apart matters because they have different lifetimes and
    different truth conditions. The transcript is an immutable record and is
    retained for audit; memory is derived, revisable, and expires. Conflating
    them would mean either discarding audit evidence to save context, or
    carrying every turn forever and paying for it on each request.
    """

    __tablename__ = "session_memory_entries"

    session_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("security_chat_sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    # summary  — compacted older turns
    # fact     — a specific durable statement ("DEV-102 is the finance laptop")
    # entity   — a resource under discussion, so follow-ups resolve "it"
    # decision — an approval or rejection the analyst made in this session
    kind: Mapped[str] = mapped_column(String(20), nullable=False, index=True)

    # Optional stable identifier for facts and entities, so re-stating one
    # updates it rather than accumulating near-duplicates that each consume
    # context budget and can contradict each other.
    memory_key: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    content: Mapped[str] = mapped_column(Text, nullable=False)

    # Drives eviction when the working set will not fit. Not a confidence
    # score — a low-importance fact is not less true, only less likely to
    # matter to the next question.
    importance: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    token_estimate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Pinned entries are never evicted for budget and never expire. Reserved
    # for context whose absence would make an answer wrong rather than merely
    # thinner — the device under investigation, the incident being worked.
    is_pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    source: Mapped[str] = mapped_column(String(20), nullable=False, default="system")
    # user | assistant | system | tool

    # For summaries: how many transcript turns this entry stands in for, and
    # where they ended. A summary that does not record its coverage cannot be
    # extended safely — the next compaction would either re-summarize turns
    # already covered or skip turns entirely.
    covers_messages: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    covers_through: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    entry_metadata: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    __table_args__ = (
        # The assembly query: everything live for one session, newest first.
        Index("ix_session_memory_session_kind", "session_id", "kind"),
        Index("ix_session_memory_org_expires", "organization_id", "expires_at"),
    )

    def __repr__(self) -> str:
        return (
            f"<SessionMemoryEntry kind={self.kind!r} key={self.memory_key!r} "
            f"tokens={self.token_estimate} pinned={self.is_pinned}>"
        )

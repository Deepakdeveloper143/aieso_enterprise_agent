from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class ChatSession(AuditableMixin, Base):
    """
    One conversation with the Security Assistant.

    Scoped to an organization as well as a user: conversation history quotes
    findings, and a user who changes organization must not carry the previous
    tenant's security data into the new one.
    """

    __tablename__ = "security_chat_sessions"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    mode: Mapped[str] = mapped_column(String(40), nullable=False, default="general")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active", index=True)
    # active | archived
    message_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_message_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    messages: Mapped[list["ChatMessage"]] = relationship(
        back_populates="session",
        cascade="all, delete-orphan",
        order_by="ChatMessage.created_at",
    )


class ChatMessage(AuditableMixin, Base):
    """
    A single turn. User turns record what PromptPurify decided about them;
    assistant turns record which model answered and whether it was degraded.
    """

    __tablename__ = "security_chat_messages"

    session_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("security_chat_sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    # user | assistant
    content: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(String(40), nullable=False, default="general")

    # PromptPurify verdict, stored on the user turn. Kept even when the message
    # was allowed: a run of escalating prompts is a signal on its own.
    purify_risk: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    purify_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    purify_detections: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)

    # Assistant turn provenance.
    model_used: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    llm_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    degraded_reason: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    session: Mapped[ChatSession] = relationship(back_populates="messages")
    tool_calls: Mapped[list["ChatToolCall"]] = relationship(
        back_populates="message", cascade="all, delete-orphan"
    )
    citations: Mapped[list["ChatCitation"]] = relationship(
        back_populates="message", cascade="all, delete-orphan"
    )


class ChatToolCall(AuditableMixin, Base):
    """
    A record of one allowlisted data lookup made while answering.

    Persisted because the assistant's answer is only as trustworthy as the data
    behind it; without this, an answer cannot be reconstructed after the fact.
    """

    __tablename__ = "security_chat_tool_calls"

    message_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("security_chat_messages.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tool_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    arguments: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)
    succeeded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    message: Mapped[ChatMessage] = relationship(back_populates="tool_calls")


class ChatCitation(AuditableMixin, Base):
    """
    What a specific answer was drawn from.

    An assistant that cannot show its sources is indistinguishable from one
    that invented them, which is why every data-backed claim carries these.
    """

    __tablename__ = "security_chat_citations"

    message_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("security_chat_messages.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)
    # finding | scan | approval | agent | posture
    source_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    label: Mapped[str] = mapped_column(String(512), nullable=False)

    message: Mapped[ChatMessage] = relationship(back_populates="citations")

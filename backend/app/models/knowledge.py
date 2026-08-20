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
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class KnowledgeDocument(AuditableMixin, Base):
    """
    One ingested source of enterprise knowledge.

    Security policies, incident response procedures, standards, runbooks. The
    corpus the assistant cites when a question is about what the organization
    has decided rather than about what a scanner observed.

    Scoped to an organization, because a policy is a statement about one
    company's obligations and quoting another's back to an analyst would be
    both wrong and a disclosure.
    """

    __tablename__ = "knowledge_documents"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(1024), nullable=False)
    # policy | procedure | standard | runbook | advisory | reference
    document_type: Mapped[str] = mapped_column(
        String(40), nullable=False, default="reference", index=True
    )

    content: Mapped[str] = mapped_column(Text, nullable=False)
    # Digest of the content. Re-ingesting an unchanged document is a no-op,
    # which matters because ingestion rebuilds the retrieval index and a
    # scheduled sync would otherwise rebuild it on every run for no reason.
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Provenance an analyst needs to judge whether an answer is current: a
    # superseded policy retrieved confidently is worse than no answer.
    version: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    effective_from: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    review_due: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    owner: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    token_estimate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    uploaded_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    tags: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    document_metadata: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True)

    chunks: Mapped[list["KnowledgeChunk"]] = relationship(
        back_populates="document",
        cascade="all, delete-orphan",
        lazy="noload",
        order_by="KnowledgeChunk.ordinal",
    )

    __table_args__ = (
        # Re-ingest detection: the same content under the same source in one
        # organization is the same document.
        UniqueConstraint(
            "organization_id", "source", "content_hash", name="uq_knowledge_document"
        ),
        Index("ix_knowledge_documents_org_active", "organization_id", "is_active"),
    )

    def __repr__(self) -> str:
        return f"<KnowledgeDocument title={self.title!r} chunks={self.chunk_count}>"


class KnowledgeChunk(AuditableMixin, Base):
    """
    A retrievable passage of a document.

    Documents are chunked because a whole policy will not fit in a prompt and,
    more importantly, because a citation should point at the paragraph that
    answers the question rather than at a forty-page PDF. A citation an analyst
    cannot verify in seconds is not really a citation.
    """

    __tablename__ = "knowledge_chunks"

    document_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("knowledge_documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    token_estimate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # The heading path this passage sits under — "3. Access Control > 3.2 MFA".
    # Carried so a citation can name where in the document it came from, which
    # is what makes it checkable.
    section: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Dense vector, when an embedding provider is configured. Nullable because
    # AI-ESO ships with no embedding model: retrieval works lexically without
    # one, and this fills in when a deployment provides a provider.
    embedding: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    embedding_model: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)

    document: Mapped[KnowledgeDocument] = relationship(back_populates="chunks")

    __table_args__ = (
        UniqueConstraint("document_id", "ordinal", name="uq_knowledge_chunk_ordinal"),
        Index("ix_knowledge_chunks_org_document", "organization_id", "document_id"),
    )

    def __repr__(self) -> str:
        return f"<KnowledgeChunk document={self.document_id} ordinal={self.ordinal}>"

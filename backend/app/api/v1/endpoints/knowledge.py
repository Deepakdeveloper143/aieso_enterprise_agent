from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.rag import KnowledgeError, KnowledgeService
from app.api.deps import CurrentUser, require_permission
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.models.knowledge import KnowledgeDocument

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/knowledge", tags=["knowledge"])

# A single document above this size is almost certainly a mistake — an
# accidental binary, or a whole document set pasted into one field. The edge
# layer caps the request body; this caps what one document may contribute to
# the retrieval index, which is a different concern.
_MAX_DOCUMENT_CHARS = 2_000_000


class IngestRequest(BaseModel):
    title: str = Field(min_length=1, max_length=512)
    # Stable identity for the document. Re-ingesting the same source replaces
    # its passages, which is what makes a scheduled sync idempotent.
    source: str = Field(min_length=1, max_length=1024)
    content: str = Field(min_length=1, max_length=_MAX_DOCUMENT_CHARS)
    document_type: str = Field(
        default="reference",
        pattern="^(policy|procedure|standard|runbook|advisory|reference)$",
    )
    version: Optional[str] = Field(default=None, max_length=40)
    owner: Optional[str] = Field(default=None, max_length=200)
    effective_from: Optional[str] = Field(default=None, max_length=40)
    review_due: Optional[str] = Field(default=None, max_length=40)
    tags: Optional[list[str]] = Field(default=None, max_length=40)


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2_000)
    limit: int = Field(default=5, ge=1, le=20)
    max_tokens: int = Field(default=2_000, ge=200, le=20_000)


def _parse_date(value: Optional[str]):
    if not value:
        return None
    from datetime import datetime, timezone

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{value!r} is not a valid ISO-8601 date.",
        )
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def ingest_document(
    payload: IngestRequest,
    user: CurrentUser = Depends(require_permission(Permission.POLICY_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Add or replace a document in this organization's corpus.

    Requires policy management rather than a read permission: what goes in here
    is what the Security Assistant will cite back to analysts as organizational
    requirement, so writing to it is a governance action.
    """
    service = KnowledgeService(db)
    try:
        document = await service.ingest(
            organization_id=user.organization_id,
            title=payload.title,
            source=payload.source,
            content=payload.content,
            document_type=payload.document_type,
            version=payload.version,
            owner=payload.owner,
            effective_from=_parse_date(payload.effective_from),
            review_due=_parse_date(payload.review_due),
            tags=payload.tags,
            uploaded_by=user.id,
        )
    except KnowledgeError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="knowledge.document.ingested",
        description=f"Ingested '{document.title}' into the knowledge base.",
        organization_id=user.organization_id,
        resource_type="knowledge_document",
        resource_id=str(document.id),
    )

    return {
        "id": str(document.id),
        "title": document.title,
        "source": document.source,
        "chunk_count": document.chunk_count,
        "token_estimate": document.token_estimate,
    }


@router.get("/documents")
async def list_documents(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    documents = (
        await db.execute(
            select(KnowledgeDocument)
            .where(
                KnowledgeDocument.organization_id == user.organization_id,
                KnowledgeDocument.is_active.is_(True),
            )
            .order_by(KnowledgeDocument.title)
            .limit(limit)
        )
    ).scalars().all()

    return {
        "documents": [
            {
                "id": str(document.id),
                "title": document.title,
                "source": document.source,
                "document_type": document.document_type,
                "version": document.version,
                "owner": document.owner,
                "chunk_count": document.chunk_count,
                "review_due": (
                    document.review_due.isoformat() if document.review_due else None
                ),
                "tags": document.tags or [],
            }
            for document in documents
        ]
    }


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
async def remove_document(
    document_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.POLICY_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> Response:
    removed = await KnowledgeService(db).remove(user.organization_id, document_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Document not found")

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="knowledge.document.removed",
        description="Removed a document from the knowledge base.",
        organization_id=user.organization_id,
        resource_type="knowledge_document",
        resource_id=str(document_id),
        severity="warning",
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/search")
async def search(
    payload: SearchRequest,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Find passages answering a question.

    `is_empty` is part of the contract, not an implementation detail. Ranking
    always returns something, so a caller must be able to distinguish "here is
    the answer" from "the corpus does not contain this" — answering from a weak
    hit is how an assistant ends up citing an irrelevant policy confidently.
    """
    result = await KnowledgeService(db).search(
        organization_id=user.organization_id,
        query=payload.query,
        limit=payload.limit,
        max_tokens=payload.max_tokens,
    )
    return result.to_dict()


@router.get("/stats")
async def stats(
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await KnowledgeService(db).stats(user.organization_id)

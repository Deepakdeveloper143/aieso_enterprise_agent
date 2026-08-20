from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission
from app.core.permissions import Permission
from app.database import get_db
from app.exceptions import SessionNotFoundError
from app.memory.store import VALID_KINDS, KIND_FACT, SessionMemoryStore
from app.models.memory import SessionMemoryEntry

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/assistant/sessions", tags=["assistant"])


class RememberRequest(BaseModel):
    """A fact to carry forward in this conversation."""

    content: str = Field(min_length=1, max_length=2_000)
    kind: str = Field(default=KIND_FACT)
    memory_key: Optional[str] = Field(default=None, max_length=200)
    importance: float = Field(default=0.5, ge=0.0, le=1.0)
    is_pinned: bool = Field(
        default=False,
        description=(
            "Pinned entries are never evicted for context budget and never "
            "expire. Reserve for context whose absence would make an answer "
            "wrong, such as the device under investigation."
        ),
    )


@router.get("/{session_id}/memory")
async def get_memory(
    session_id: uuid.UUID,
    budget_tokens: Annotated[Optional[int], Query(ge=256, le=64_000)] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    The working context that would be assembled for the next turn.

    `truncated` and the dropped counts are part of the response rather than an
    internal detail: an assistant answering from a trimmed context will do so
    just as confidently as from a complete one, and the caller needs to be able
    to say which happened.
    """
    store = SessionMemoryStore(db)
    try:
        context = await store.assemble_context(
            session_id=session_id,
            organization_id=user.organization_id,
            budget_tokens=budget_tokens,
        )
    except SessionNotFoundError:
        # 404 rather than 403 — confirming that a session id exists in another
        # organization is itself a disclosure.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found"
        )

    return context.to_dict()


@router.get("/{session_id}/memory/stats")
async def memory_stats(
    session_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """How much has been remembered, and how much has been compacted."""
    return await SessionMemoryStore(db).session_stats(session_id, user.organization_id)


@router.post("/{session_id}/memory", status_code=status.HTTP_201_CREATED)
async def remember(
    session_id: uuid.UUID,
    payload: RememberRequest,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Record a durable fact for this conversation."""
    if payload.kind not in VALID_KINDS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown memory kind. Valid kinds: {sorted(VALID_KINDS)}",
        )

    store = SessionMemoryStore(db)
    try:
        entry = await store.remember(
            session_id=session_id,
            organization_id=user.organization_id,
            content=payload.content,
            kind=payload.kind,
            memory_key=payload.memory_key,
            importance=payload.importance,
            is_pinned=payload.is_pinned,
            source="user",
            user_id=user.id,
        )
    except SessionNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found"
        )

    return {
        "id": str(entry.id),
        "kind": entry.kind,
        "memory_key": entry.memory_key,
        "token_estimate": entry.token_estimate,
        "is_pinned": entry.is_pinned,
    }


@router.get("/{session_id}/memory/entries")
async def list_entries(
    session_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    entries = (
        await db.execute(
            select(SessionMemoryEntry)
            .where(
                SessionMemoryEntry.session_id == session_id,
                SessionMemoryEntry.organization_id == user.organization_id,
            )
            .order_by(
                SessionMemoryEntry.is_pinned.desc(),
                SessionMemoryEntry.importance.desc(),
            )
        )
    ).scalars().all()

    return {
        "entries": [
            {
                "id": str(entry.id),
                "kind": entry.kind,
                "memory_key": entry.memory_key,
                "content": entry.content,
                "importance": entry.importance,
                "is_pinned": entry.is_pinned,
                "token_estimate": entry.token_estimate,
                "source": entry.source,
                "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
            }
            for entry in entries
        ]
    }


@router.delete(
    "/{session_id}/memory/{entry_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    # FastAPI infers a JSON response model from the return annotation, and a
    # 204 must not carry a body. Naming the response class explicitly is what
    # keeps the two consistent.
    response_class=Response,
)
async def forget(
    session_id: uuid.UUID,
    entry_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """
    Remove one remembered entry.

    The transcript is untouched. A user retracting a mistaken statement should
    stop it influencing later answers without erasing the audit record that
    they made it.
    """
    removed = await SessionMemoryStore(db).forget(
        session_id=session_id,
        organization_id=user.organization_id,
        entry_id=entry_id,
    )
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Memory entry not found"
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

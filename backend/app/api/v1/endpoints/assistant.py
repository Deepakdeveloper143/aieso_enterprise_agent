from __future__ import annotations

import logging
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.core.permissions import Permission
from app.core.prompt_purify import PromptPurify
from app.database import get_db
from app.models.chat import ChatMessage, ChatSession
from app.models.device import Device
from app.observability.context import correlation_id
from app.orchestration import runner
from app.orchestration.engine import InvestigationEngine
from app.services.assistant import SecurityAssistantService
from app.services.assistant.intent import (
    choose_playbook,
    extract_hostname,
    wants_action,
    wants_my_device,
)
from app.services.assistant.tools import SecurityToolbox

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/security-assistant", tags=["security-assistant"])


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    session_id: Optional[uuid.UUID] = None
    mode: str = Field(default="general", max_length=40)


class SessionCreateRequest(BaseModel):
    title: Optional[str] = Field(default=None, max_length=200)
    mode: str = Field(default="general", max_length=40)


class InvestigateRequest(BaseModel):
    """Kick off a multi-agent investigation from a free-text question.

    Playbook, device resolution, and permission gating happen here in
    Python so nothing the user writes can steer agents outside the declared
    playbooks.
    """

    query: str = Field(min_length=1, max_length=2000)
    session_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    start: bool = Field(
        default=True,
        description="Start immediately. Set false to review the plan first.",
    )


def _session_to_dict(s: ChatSession) -> dict:
    return {
        "id": str(s.id),
        "title": s.title,
        "mode": s.mode,
        "status": s.status,
        "message_count": s.message_count,
        "last_message_at": s.last_message_at.isoformat() if s.last_message_at else None,
        "created_at": s.created_at.isoformat(),
    }


def _message_to_dict(m: ChatMessage) -> dict:
    return {
        "id": str(m.id),
        "role": m.role,
        "content": m.content,
        "mode": m.mode,
        "llm_used": m.llm_used,
        "degraded_reason": m.degraded_reason,
        "created_at": m.created_at.isoformat(),
        "citations": [
            {"source_type": c.source_type, "source_id": c.source_id, "label": c.label}
            for c in m.citations
        ],
        "tools_used": [
            {"tool": t.tool_name, "succeeded": t.succeeded, "result_count": t.result_count}
            for t in m.tool_calls
        ],
    }


async def _require_session(
    service: SecurityAssistantService, user: CurrentUser, session_id: uuid.UUID
) -> ChatSession:
    session = await service.get_session(user, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return session


async def _resolve_device(
    db: AsyncSession,
    org_id: uuid.UUID,
    user: CurrentUser,
    query: str,
    explicit_device_id: Optional[uuid.UUID],
) -> Optional[uuid.UUID]:
    """Pick the device the query names, or the user's laptop if it says 'my laptop'."""
    if explicit_device_id is not None:
        row = await db.execute(
            select(Device.id).where(
                and_(Device.id == explicit_device_id, Device.organization_id == org_id)
            )
        )
        dev = row.scalar_one_or_none()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found in your organization.")
        return dev

    hostname = extract_hostname(query)
    if hostname:
        row = await db.execute(
            select(Device.id).where(
                and_(
                    Device.organization_id == org_id,
                    Device.hostname.ilike(hostname),
                )
            )
        )
        dev = row.scalar_one_or_none()
        if dev is not None:
            return dev

    if wants_my_device(query):
        row = await db.execute(
            select(Device.id).where(
                and_(
                    Device.organization_id == org_id,
                    Device.assigned_user_id == user.id,
                )
            ).limit(1)
        )
        dev = row.scalar_one_or_none()
        if dev is not None:
            return dev

    return None


@router.post("/investigate", status_code=201)
async def investigate(
    body: InvestigateRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SCAN_RUN)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Kick off a multi-agent investigation from a plain-language query.

    This is the bridge between the frontend pipeline and AI-ESO's real
    execution engine. The playbook is selected deterministically in Python;
    the user's text is used only for input and is run through PromptPurify
    before it reaches any model-assisted stage.

    Returns an investigation id the caller polls for progress plus the
    investigation's full plan.
    """
    org_id = resolve_organization_id(user, organization_id)
    text = body.query.strip()

    purify = PromptPurify()
    analysis = await purify.analyze(text, context={"surface": "security_assistant.investigate"})
    if analysis.is_blocked:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "Prompt safety checks blocked this request.",
                "detections": analysis.detections or [],
            },
        )
    sanitized = analysis.sanitized_prompt or text

    if wants_action(sanitized):
        raise HTTPException(
            status_code=422,
            detail=(
                "This assistant starts read-only investigations. Remediation, "
                "isolation, and approval actions are executed from the approval "
                "queue once findings are produced, not directly from a query."
            ),
        )

    investigation_type = choose_playbook(sanitized)
    device_id = await _resolve_device(db, org_id, user, sanitized, body.device_id)

    parameters = {
        "original_query": text[:1000],
        "sanitized_query": sanitized[:1000],
    }
    if device_id is not None:
        parameters["device_id"] = str(device_id)

    title = body.query[:200]
    engine = InvestigationEngine(db)

    try:
        investigation = await engine.create(
            org_id,
            investigation_type=investigation_type,
            title=title,
            parameters=parameters,
            device_id=device_id,
            initiated_by=user.id,
        )
    except Exception as exc:  # pragma: no cover - PlanError surfaces code field
        logger.warning("Investigation plan failed: %s", exc)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await db.commit()

    started = False
    if body.start:
        try:
            runner.launch(investigation.id, org_id, correlation=correlation_id())
            started = True
        except runner.InvestigationBusy as exc:
            logger.warning("Investigation %s planned but not started: %s", investigation.id, exc)

    return {
        "id": str(investigation.id),
        "investigation_type": investigation.investigation_type,
        "stage": investigation.stage,
        "organization_id": str(investigation.organization_id),
        "title": investigation.title,
        "device_id": str(investigation.device_id) if investigation.device_id else None,
        "started": started,
        "plan": investigation.plan,
        "parameters": investigation.parameters,
        "correlation_id": investigation.correlation_id,
        "note": (
            "Investigation running. Poll GET /investigations/{id} or watch the live stream."
            if started
            else "Investigation planned. POST /investigations/{id}/run to begin."
        ),
    }


@router.post("/chat")
async def chat(
    body: ChatRequest,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Ask the Security Assistant a question.

    The assistant reads security data and explains it. It cannot change
    anything: remediation runs only after a human approves it in the approval
    queue, through AI-ESO's own execution engine.
    """
    service = SecurityAssistantService(db)

    if body.session_id is not None:
        session = await _require_session(service, user, body.session_id)
    else:
        session = await service.create_session(user, mode=body.mode)

    try:
        reply = await service.ask(user, session, body.message)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    return reply.to_dict()


@router.post("/sessions", status_code=201)
async def create_session(
    body: SessionCreateRequest,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    service = SecurityAssistantService(db)
    session = await service.create_session(user, title=body.title, mode=body.mode)
    return _session_to_dict(session)


@router.get("/sessions")
async def list_sessions(
    limit: int = Query(50, le=200, ge=1),
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    service = SecurityAssistantService(db)
    sessions = await service.list_sessions(user, limit=limit)
    return {"total": len(sessions), "sessions": [_session_to_dict(s) for s in sessions]}


@router.get("/sessions/{session_id}")
async def get_session(
    session_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    service = SecurityAssistantService(db)
    session = await _require_session(service, user, session_id)
    messages = await service.history(session)
    return {**_session_to_dict(session), "messages": [_message_to_dict(m) for m in messages]}


@router.delete("/sessions/{session_id}")
async def archive_session(
    session_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Archive rather than delete.

    The conversation references findings and approval decisions, so it is part
    of the investigation record; hard-deleting it would remove evidence of how
    a decision was reached.
    """
    service = SecurityAssistantService(db)
    session = await _require_session(service, user, session_id)
    await service.archive_session(session)
    return {"id": str(session.id), "status": session.status}


@router.get("/capabilities")
async def capabilities(
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    What this caller's role lets the assistant look at, and suggested openers.

    Exposed so the UI can show accurate suggestions instead of offering
    questions that will come back as "your role does not have access".
    """
    toolbox = SecurityToolbox(db, user)
    available = toolbox.available()
    names = {spec.name for spec in available}

    suggestions: list[str] = []
    if "security_posture" in names:
        suggestions.append("Summarize my current security posture.")
    if "list_findings" in names:
        suggestions += [
            "What are my most critical findings?",
            "Which findings should I fix first?",
        ]
    if "list_pending_approvals" in names:
        suggestions.append("What is waiting for my approval?")
    if "recent_scans" in names:
        suggestions.append("What did the last scan find?")

    return {
        "role": user.role,
        "can_execute_remediation": False,
        "tools": [
            {"name": spec.name, "description": spec.description} for spec in available
        ],
        "suggested_questions": suggestions,
    }

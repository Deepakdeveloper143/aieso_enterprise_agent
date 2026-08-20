from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.reporting import (
    REPORT_TYPES,
    ReportError,
    ReportingService,
    UnsupportedFormatError,
    content_type_for,
    supported_formats,
)
from app.api.deps import (
    CurrentUser,
    assert_same_organization,
    require_permission,
)
from app.core.audit_engine import AuditEngine
from app.core.llm import get_llm_client
from app.core.permissions import Permission
from app.database import get_db
from app.models.audit import Report

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/reports", tags=["reports"])


class GenerateRequest(BaseModel):
    report_type: str = Field(default="executive_summary", max_length=60)
    days: int = Field(default=30, ge=1, le=400)
    output_format: str = Field(default="json", max_length=20)
    # Off makes the report purely computed. Every figure is computed either
    # way; this only controls whether a narrative is written around them.
    include_narrative: bool = True


@router.get("/types")
async def list_types(
    user: CurrentUser = Depends(require_permission(Permission.REPORT_READ)),
) -> dict[str, Any]:
    """
    What can be produced, and in what formats.

    The unsupported formats are published with their reasons so a console can
    grey out PDF with an explanation rather than offering a button that fails.
    """
    return {"report_types": list(REPORT_TYPES), "formats": supported_formats()}


@router.post("/generate")
async def generate(
    payload: GenerateRequest,
    user: CurrentUser = Depends(require_permission(Permission.REPORT_READ)),
    db: AsyncSession = Depends(get_db),
):
    """
    Build a report and return it in the requested format.

    Synchronous: a caller who asked for a report wants the document, not a job
    identifier to poll. The figures come from queries and the narrative, when
    enabled, is written around them — a model is never asked what the numbers
    are.
    """
    llm = None
    if payload.include_narrative:
        try:
            llm = get_llm_client()
        except Exception as exc:
            # A missing model key costs the narrative, not the report.
            logger.info("Reports will be generated without a narrative: %s", exc)

    service = ReportingService(db, llm=llm)
    try:
        document, record = await service.generate(
            organization_id=user.organization_id,
            report_type=payload.report_type,
            days=payload.days,
            generated_by=user.id,
            use_llm=payload.include_narrative,
        )
    except ReportError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    try:
        # Rendered to bytes for every format. PDF and XLSX cannot round-trip
        # through `str` without corruption, and branching on which formats are
        # binary at each call site is how one of them eventually gets it wrong.
        rendered = service.render_bytes(document, payload.output_format)
    except UnsupportedFormatError as exc:
        # 422, not 500: the request named a format this deployment cannot
        # produce, and the message says which package would enable it.
        raise HTTPException(status_code=422, detail=str(exc))

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="report.generated",
        description=(
            f"Generated a {payload.report_type} report covering {payload.days} day(s)."
        ),
        organization_id=user.organization_id,
        resource_type="report",
        resource_id=str(record.id),
        metadata={
            "format": payload.output_format,
            "narrative_generated": document.ai_generated_summary,
        },
    )

    if payload.output_format == "json":
        return {"report_id": str(record.id), **document.to_dict()}

    # Non-JSON formats are returned as the document itself rather than wrapped,
    # so the response can be saved straight to a file. The identifier travels
    # in a header, where it does not corrupt the payload.
    filename = (
        f"aieso-{payload.report_type}-"
        f"{document.generated_at.date().isoformat()}.{payload.output_format}"
    )
    return Response(
        content=rendered,
        media_type=content_type_for(payload.output_format),
        headers={
            "X-Report-ID": str(record.id),
            # Named so a browser saves it as a file rather than trying to
            # display a spreadsheet inline.
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@router.get("")
async def list_reports(
    report_type: Optional[str] = Query(default=None, max_length=60),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    user: CurrentUser = Depends(require_permission(Permission.REPORT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    query = select(Report).where(Report.organization_id == user.organization_id)
    if report_type:
        query = query.where(Report.report_type == report_type)

    reports = (
        await db.execute(query.order_by(Report.created_at.desc()).limit(limit))
    ).scalars().all()

    return {
        "reports": [
            {
                "id": str(report.id),
                "report_type": report.report_type,
                "title": report.title,
                "status": report.status,
                "period_start": report.period_start,
                "period_end": report.period_end,
                "model_used": report.model_used,
                "created_at": report.created_at.isoformat() if report.created_at else None,
            }
            for report in reports
        ]
    }


@router.get("/{report_id}")
async def get_report(
    report_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.REPORT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    report = (
        await db.execute(select(Report).where(Report.id == report_id))
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    assert_same_organization(user, report.organization_id, "Report")

    return {
        "id": str(report.id),
        "report_type": report.report_type,
        "title": report.title,
        "status": report.status,
        "model_used": report.model_used,
        "created_at": report.created_at.isoformat() if report.created_at else None,
        # The stored document, so a previously generated report can be
        # re-rendered without recomputing it against data that has since moved.
        "content": report.content,
    }

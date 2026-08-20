from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import (
    CurrentUser,
    assert_same_organization,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.evaluation.cases import list_suites
from app.evaluation.harness import AgentEvaluationHarness
from app.models.evaluation import EvaluationRun

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/evaluation", tags=["evaluation"])


class RunRequest(BaseModel):
    suite: str = Field(
        default="all",
        max_length=80,
        description="The suite to execute. Use GET /evaluation/suites to list them.",
    )


@router.get("/suites")
async def suites(
    user: CurrentUser = Depends(require_permission(Permission.EVALUATION_READ)),
) -> dict[str, Any]:
    """The registered evaluation suites and what each covers."""
    return {"suites": list_suites()}


@router.post("/runs", status_code=status.HTTP_201_CREATED)
async def start_run(
    payload: RunRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.EVALUATION_RUN)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Execute a suite and return its score.

    Runs synchronously. The suites are fast — they inspect synthetic hosts, not
    real ones — and a caller who asked whether detection still works should get
    the answer rather than a job identifier to poll.

    Nothing here touches the endpoint. The harness substitutes the host, so the
    agents inspect fixtures; there is no path from this route to a system
    change, which keeps it clear of the workflow's approval gate rather than
    around it.
    """
    org_id = resolve_organization_id(user, organization_id)
    harness = AgentEvaluationHarness(db)

    score, run = await harness.run_suite(
        suite=payload.suite,
        organization_id=org_id,
        triggered_by=user.id,
        persist=True,
    )

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="evaluation.run.completed",
        description=(
            f"Agent evaluation suite '{payload.suite}' scored "
            f"{score.overall_score:.3f} "
            f"({score.passed_cases}/{score.total_cases} cases passed)."
        ),
        organization_id=org_id,
        resource_type="evaluation_run",
        resource_id=str(run.id) if run else None,
        severity="warning" if run is not None and run.is_regression else "info",
        metadata={
            "precision": round(score.precision, 4),
            "recall": round(score.recall, 4),
            "regression": bool(run.is_regression) if run else False,
        },
    )

    return {
        "run_id": str(run.id) if run else None,
        "passed_threshold": bool(run.passed_threshold) if run else None,
        "is_regression": bool(run.is_regression) if run else False,
        "previous_score": run.previous_score if run else None,
        **score.to_dict(),
    }


@router.get("/runs")
async def list_runs(
    suite: Optional[str] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.EVALUATION_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Recent runs, newest first.

    The trend is the point. A single score answers "is detection working"; the
    series answers "did we break it", which is the question a scheduled run
    exists to raise.
    """
    org_id = resolve_organization_id(user, organization_id)

    query = (
        select(EvaluationRun)
        .where(EvaluationRun.organization_id == org_id)
        .order_by(EvaluationRun.created_at.desc())
        .limit(limit)
    )
    if suite:
        query = query.where(EvaluationRun.suite == suite)

    runs = (await db.execute(query)).scalars().all()

    return {
        "runs": [
            {
                "id": str(run.id),
                "suite": run.suite,
                "status": run.status,
                "overall_score": run.overall_score,
                "precision": run.precision,
                "recall": run.recall,
                "f1_score": run.f1_score,
                "severity_accuracy": run.severity_accuracy,
                "total_cases": run.total_cases,
                "passed_cases": run.passed_cases,
                "failed_cases": run.failed_cases,
                "errored_cases": run.errored_cases,
                "passed_threshold": run.passed_threshold,
                "is_regression": run.is_regression,
                "previous_score": run.previous_score,
                "duration_ms": run.duration_ms,
                "p95_case_duration_ms": run.p95_case_duration_ms,
                "created_at": run.created_at.isoformat() if run.created_at else None,
            }
            for run in runs
        ]
    }


@router.get("/runs/{run_id}")
async def get_run(
    run_id: uuid.UUID,
    user: CurrentUser = Depends(require_permission(Permission.EVALUATION_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """One run with its per-case detail."""
    run = (
        await db.execute(
            select(EvaluationRun)
            .where(EvaluationRun.id == run_id)
            .options(selectinload(EvaluationRun.case_results))
        )
    ).scalar_one_or_none()

    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found"
        )
    if run.organization_id is not None:
        assert_same_organization(user, run.organization_id, "Evaluation run")

    return {
        "id": str(run.id),
        "suite": run.suite,
        "agent_type": run.agent_type,
        "status": run.status,
        "overall_score": run.overall_score,
        "precision": run.precision,
        "recall": run.recall,
        "f1_score": run.f1_score,
        "severity_accuracy": run.severity_accuracy,
        "threshold": run.threshold,
        "passed_threshold": run.passed_threshold,
        "is_regression": run.is_regression,
        "previous_score": run.previous_score,
        "duration_ms": run.duration_ms,
        "p95_case_duration_ms": run.p95_case_duration_ms,
        "environment": run.environment,
        "failure_reason": run.failure_reason,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "cases": [
            {
                "case": result.case_name,
                "agent_type": result.agent_type,
                "category": result.category,
                "status": result.status,
                "expected": result.expected_count,
                "detected": result.detected_count,
                "true_positives": result.true_positives,
                "false_positives": result.false_positives,
                "false_negatives": result.false_negatives,
                "severity_matches": result.severity_matches,
                "duration_ms": result.duration_ms,
                "missed": result.missed_expectations or [],
                "unexpected": result.unexpected_findings or [],
                "error": result.error,
            }
            for result in run.case_results
        ],
    }

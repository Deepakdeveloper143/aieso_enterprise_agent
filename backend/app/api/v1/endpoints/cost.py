from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.cost.meter import get_cost_meter
from app.cost.pricing import known_models, micros_to_usd
from app.cost.tracker import CostTracker, period_end, period_start
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/cost", tags=["cost"])

_MAX_WINDOW_DAYS = 400


class BudgetRequest(BaseModel):
    """A spending ceiling to create or update."""

    limit_usd: float = Field(gt=0, le=1_000_000, description="The ceiling in US dollars.")
    period: str = Field(default="monthly", pattern="^(daily|weekly|monthly)$")
    operation: Optional[str] = Field(
        default=None,
        max_length=80,
        description=(
            "Scope the budget to one operation, such as 'assistant_chat'. "
            "Omit to cover all AI spend for the organization."
        ),
    )
    enforced: bool = Field(
        default=False,
        description=(
            "When true, calls are refused once the limit is reached. Detection, "
            "scanning, and remediation are never affected — only AI explanation."
        ),
    )
    alert_threshold_ratio: float = Field(default=0.8, gt=0.0, le=1.0)
    notes: Optional[str] = Field(default=None, max_length=500)


@router.get("/summary")
async def cost_summary(
    days: Annotated[int, Query(ge=1, le=_MAX_WINDOW_DAYS)] = 30,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.COST_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    What AI has cost this organization over the last `days`.

    The response separates the estimated portion from the measured one. Some
    models are priced from a fallback table rather than a published rate, and
    a total that cannot distinguish the two invites someone to bill from a
    guess.
    """
    org_id = resolve_organization_id(user, organization_id)
    since = datetime.now(timezone.utc) - timedelta(days=days)

    tracker = CostTracker(db)
    summary = await tracker.summary(org_id, since=since)
    budget = await tracker.budget_status(org_id)

    return {
        "organization_id": str(org_id),
        "window_days": days,
        **summary,
        "budget": budget.to_dict(),
    }


@router.get("/current-period")
async def current_period_cost(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.COST_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Spend against the active budget window, calendar-aligned."""
    org_id = resolve_organization_id(user, organization_id)
    tracker = CostTracker(db)
    budget = await tracker.budget_status(org_id)

    start = period_start(budget.period)
    end = period_end(budget.period)
    summary = await tracker.summary(org_id, since=start, until=end)

    return {
        "organization_id": str(org_id),
        "period": budget.period,
        "period_start": start.isoformat(),
        "period_end": end.isoformat(),
        **summary,
        "budget": budget.to_dict(),
    }


@router.get("/process")
async def process_totals(
    user: CurrentUser = Depends(require_permission(Permission.COST_READ)),
) -> dict[str, Any]:
    """
    Totals held in this process since it started.

    Distinct from the ledger: these include calls whose records have not yet
    been written, and they reset when the process does. Exposed because a
    growing `pending_persistence` or any non-zero `dropped_unpersisted` means
    the ledger is incomplete, and the ledger cannot report that about itself.
    """
    return {"process": get_cost_meter().snapshot(), "priced_models": known_models()}


@router.get("/budgets")
async def list_budgets(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.COST_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org_id = resolve_organization_id(user, organization_id)
    budgets = await CostTracker(db).list_budgets(org_id)
    return {
        "organization_id": str(org_id),
        "budgets": [
            {
                "id": str(budget.id),
                "period": budget.period,
                "operation": budget.operation,
                "limit_usd": float(micros_to_usd(budget.limit_micro_usd)),
                "enforced": budget.enforced,
                "alert_threshold_ratio": float(budget.alert_threshold_ratio),
                "is_active": budget.is_active,
                "notes": budget.notes,
            }
            for budget in budgets
        ],
    }


@router.put("/budgets")
async def upsert_budget(
    payload: BudgetRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.COST_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Create or update a budget.

    Audited with the previous and new limits: raising a cap is a financial
    decision someone may need to account for later, and an audit entry that
    records only the new value cannot show that it changed.
    """
    org_id = resolve_organization_id(user, organization_id)
    tracker = CostTracker(db)

    existing = await tracker.get_budget(org_id, payload.operation)
    before = (
        {
            "limit_usd": float(micros_to_usd(existing.limit_micro_usd)),
            "enforced": existing.enforced,
        }
        if existing is not None
        else None
    )

    budget = await tracker.upsert_budget(
        organization_id=org_id,
        limit_usd=payload.limit_usd,
        period=payload.period,
        operation=payload.operation,
        enforced=payload.enforced,
        alert_threshold_ratio=payload.alert_threshold_ratio,
        created_by=user.id,
        notes=payload.notes,
    )

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="cost.budget.updated",
        description=(
            f"AI spending budget set to ${payload.limit_usd:.2f} per {payload.period}"
            f"{f' for {payload.operation}' if payload.operation else ''}"
            f"{' (enforced)' if payload.enforced else ' (alert only)'}."
        ),
        organization_id=org_id,
        resource_type="cost_budget",
        resource_id=str(budget.id),
        severity="warning" if payload.enforced else "info",
        before_state=before,
        after_state={"limit_usd": payload.limit_usd, "enforced": payload.enforced},
    )

    status = await tracker.budget_status(org_id, payload.operation)
    return {"budget_id": str(budget.id), "status": status.to_dict()}

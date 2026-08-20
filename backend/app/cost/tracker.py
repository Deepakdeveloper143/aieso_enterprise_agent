from __future__ import annotations

import calendar
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.cost.meter import CostMeter, LLMUsage, get_cost_meter
from app.cost.pricing import micros_to_usd, usd_to_micros
from app.exceptions import BudgetExceededError
from app.models.cost import CostBudget, LLMUsageRecord
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)


def period_start(period: str, now: Optional[datetime] = None) -> datetime:
    """
    The inclusive start of the current budget window.

    Calendar-aligned rather than rolling. A rolling 30-day window is arguably
    fairer, but nobody reconciles an invoice against one — finance works in
    calendar months, and a budget that disagrees with the bill it is meant to
    predict is not useful.
    """
    reference = now or datetime.now(timezone.utc)
    normalized = period.lower()

    if normalized == "daily":
        return reference.replace(hour=0, minute=0, second=0, microsecond=0)
    if normalized == "weekly":
        # ISO weeks start on Monday.
        start_of_day = reference.replace(hour=0, minute=0, second=0, microsecond=0)
        return start_of_day - timedelta(days=start_of_day.weekday())
    # monthly, and anything unrecognized — the widest window is the safe
    # default, since a narrower one would under-report accumulated spend.
    return reference.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def period_end(period: str, now: Optional[datetime] = None) -> datetime:
    """The exclusive end of the current budget window."""
    reference = now or datetime.now(timezone.utc)
    start = period_start(period, reference)
    normalized = period.lower()

    if normalized == "daily":
        return start + timedelta(days=1)
    if normalized == "weekly":
        return start + timedelta(days=7)
    days_in_month = calendar.monthrange(start.year, start.month)[1]
    return start + timedelta(days=days_in_month)


@dataclass(frozen=True)
class BudgetStatus:
    """Where an organization stands against a budget."""

    has_budget: bool
    period: str
    operation: Optional[str]
    spent_usd: float
    limit_usd: float
    enforced: bool
    utilization: float
    over_budget: bool
    alerting: bool
    resets_at: Optional[datetime]

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_budget": self.has_budget,
            "period": self.period,
            "operation": self.operation,
            "spent_usd": round(self.spent_usd, 6),
            "limit_usd": round(self.limit_usd, 2),
            "enforced": self.enforced,
            "utilization": round(self.utilization, 4),
            "over_budget": self.over_budget,
            "alerting": self.alerting,
            "resets_at": self.resets_at.isoformat() if self.resets_at else None,
        }


UNMETERED = BudgetStatus(
    has_budget=False,
    period="monthly",
    operation=None,
    spent_usd=0.0,
    limit_usd=0.0,
    enforced=False,
    utilization=0.0,
    over_budget=False,
    alerting=False,
    resets_at=None,
)


class CostTracker:
    """
    Durable cost ledger and budget authority.

    Request-scoped: constructed with the session already open for the request,
    following the same pattern as `AuditEngine` and `WorkflowEngine`. It does
    not commit — the session's own lifecycle in `get_db` does — so a cost
    record and the work that incurred it either both land or neither does.
    """

    def __init__(self, db: AsyncSession, meter: Optional[CostMeter] = None) -> None:
        self._db = db
        self._meter = meter or get_cost_meter()
        self._settings = get_settings()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    async def persist(self, usage: LLMUsage) -> LLMUsageRecord:
        """Write one usage record."""
        record = self._to_record(usage)
        self._db.add(record)
        await self._db.flush()
        return record

    async def flush_pending(self, limit: int = 500) -> int:
        """
        Drain the process meter's queue into the database.

        Called from a background task so costs incurred by an LLM call that
        had no session — an agent explaining a finding, a scheduled report —
        still reach the ledger. On failure the batch is returned to the queue
        rather than dropped: a database that is briefly unavailable should
        delay the accounting, not erase it.
        """
        drained = self._meter.drain(limit=limit)
        if not drained:
            return 0

        try:
            for usage in drained:
                self._db.add(self._to_record(usage))
            await self._db.flush()
        except Exception as exc:
            self._meter.requeue(drained)
            logger.error(
                "Could not persist %d LLM usage records; requeued for retry: %s",
                len(drained),
                exc,
            )
            raise

        return len(drained)

    @staticmethod
    def _to_record(usage: LLMUsage) -> LLMUsageRecord:
        return LLMUsageRecord(
            organization_id=usage.organization_id,
            user_id=usage.user_id,
            provider=usage.provider,
            model=usage.model,
            operation=usage.operation,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            total_tokens=usage.total_tokens,
            cost_micro_usd=usage.cost_micro_usd,
            is_estimated_cost=usage.is_estimated_cost,
            latency_ms=usage.latency_ms,
            outcome=usage.outcome,
            error_code=usage.error_code,
            correlation_id=usage.correlation_id,
            request_id=usage.request_id,
            chat_session_id=usage.chat_session_id,
            workflow_id=usage.workflow_id,
            agent_type=usage.agent_type,
            usage_metadata=usage.metadata or None,
        )

    # ------------------------------------------------------------------
    # Spend queries
    # ------------------------------------------------------------------

    async def spend_micros(
        self,
        organization_id: uuid.UUID,
        since: datetime,
        until: Optional[datetime] = None,
        operation: Optional[str] = None,
    ) -> int:
        """
        Total micro-dollars spent in a window.

        Failed calls are included: a request that timed out after the provider
        generated tokens is still billed, and excluding it would understate
        spend in exactly the situation — provider trouble — where the retries
        make it climb fastest.
        """
        query = select(func.coalesce(func.sum(LLMUsageRecord.cost_micro_usd), 0)).where(
            LLMUsageRecord.organization_id == organization_id,
            LLMUsageRecord.created_at >= since,
        )
        if until is not None:
            query = query.where(LLMUsageRecord.created_at < until)
        if operation:
            query = query.where(LLMUsageRecord.operation == operation)

        result = await self._db.execute(query)
        return int(result.scalar_one() or 0)

    async def summary(
        self,
        organization_id: uuid.UUID,
        since: datetime,
        until: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """A cost breakdown for the reporting endpoint."""
        base_filters = [
            LLMUsageRecord.organization_id == organization_id,
            LLMUsageRecord.created_at >= since,
        ]
        if until is not None:
            base_filters.append(LLMUsageRecord.created_at < until)

        totals = (
            await self._db.execute(
                select(
                    func.count(LLMUsageRecord.id),
                    func.coalesce(func.sum(LLMUsageRecord.cost_micro_usd), 0),
                    func.coalesce(func.sum(LLMUsageRecord.prompt_tokens), 0),
                    func.coalesce(func.sum(LLMUsageRecord.completion_tokens), 0),
                ).where(*base_filters)
            )
        ).one()

        by_operation = (
            await self._db.execute(
                select(
                    LLMUsageRecord.operation,
                    func.count(LLMUsageRecord.id),
                    func.coalesce(func.sum(LLMUsageRecord.cost_micro_usd), 0),
                    func.coalesce(func.sum(LLMUsageRecord.total_tokens), 0),
                )
                .where(*base_filters)
                .group_by(LLMUsageRecord.operation)
                .order_by(func.sum(LLMUsageRecord.cost_micro_usd).desc())
            )
        ).all()

        by_model = (
            await self._db.execute(
                select(
                    LLMUsageRecord.model,
                    func.count(LLMUsageRecord.id),
                    func.coalesce(func.sum(LLMUsageRecord.cost_micro_usd), 0),
                )
                .where(*base_filters)
                .group_by(LLMUsageRecord.model)
                .order_by(func.sum(LLMUsageRecord.cost_micro_usd).desc())
            )
        ).all()

        estimated_micros = int(
            (
                await self._db.execute(
                    select(func.coalesce(func.sum(LLMUsageRecord.cost_micro_usd), 0)).where(
                        *base_filters, LLMUsageRecord.is_estimated_cost.is_(True)
                    )
                )
            ).scalar_one()
            or 0
        )

        total_micros = int(totals[1] or 0)
        return {
            "period_start": since.isoformat(),
            "period_end": until.isoformat() if until else None,
            "calls": int(totals[0] or 0),
            "cost_usd": float(micros_to_usd(total_micros)),
            "prompt_tokens": int(totals[2] or 0),
            "completion_tokens": int(totals[3] or 0),
            "total_tokens": int(totals[2] or 0) + int(totals[3] or 0),
            # Callers should know how much of the figure rests on inferred
            # rates before they treat it as a bill.
            "estimated_portion_usd": float(micros_to_usd(estimated_micros)),
            "by_operation": [
                {
                    "operation": row[0],
                    "calls": int(row[1]),
                    "cost_usd": float(micros_to_usd(int(row[2] or 0))),
                    "tokens": int(row[3] or 0),
                }
                for row in by_operation
            ],
            "by_model": [
                {
                    "model": row[0],
                    "calls": int(row[1]),
                    "cost_usd": float(micros_to_usd(int(row[2] or 0))),
                }
                for row in by_model
            ],
        }

    # ------------------------------------------------------------------
    # Budgets
    # ------------------------------------------------------------------

    async def get_budget(
        self, organization_id: uuid.UUID, operation: Optional[str] = None
    ) -> Optional[CostBudget]:
        """
        The budget governing `operation`.

        An operation-specific budget wins over the organization-wide one, so a
        tight cap on the assistant does not have to be duplicated as a cap on
        everything.
        """
        if operation:
            specific = await self._db.execute(
                select(CostBudget).where(
                    CostBudget.organization_id == organization_id,
                    CostBudget.operation == operation,
                    CostBudget.is_active.is_(True),
                )
            )
            found = specific.scalar_one_or_none()
            if found is not None:
                return found

        general = await self._db.execute(
            select(CostBudget).where(
                CostBudget.organization_id == organization_id,
                CostBudget.operation.is_(None),
                CostBudget.is_active.is_(True),
            )
        )
        return general.scalar_one_or_none()

    async def budget_status(
        self, organization_id: uuid.UUID, operation: Optional[str] = None
    ) -> BudgetStatus:
        budget = await self.get_budget(organization_id, operation)

        if budget is None:
            default_usd = self._settings.cost_default_monthly_budget_usd
            if default_usd <= 0:
                return UNMETERED
            # A configured default applies to organizations with no explicit
            # budget row, so a fresh tenant is not silently unmetered.
            limit_micros = usd_to_micros(default_usd)
            period = "monthly"
            enforced = self._settings.cost_budget_enforcement
            threshold = self._settings.cost_alert_threshold_ratio
            scope: Optional[str] = None
        else:
            limit_micros = int(budget.limit_micro_usd)
            period = budget.period
            enforced = bool(budget.enforced)
            threshold = float(budget.alert_threshold_ratio or 0.8)
            scope = budget.operation

        start = period_start(period)
        end = period_end(period)
        spent_micros = await self.spend_micros(
            organization_id, since=start, until=end, operation=scope
        )

        utilization = (spent_micros / limit_micros) if limit_micros > 0 else 0.0
        status = BudgetStatus(
            has_budget=True,
            period=period,
            operation=scope,
            spent_usd=float(micros_to_usd(spent_micros)),
            limit_usd=float(micros_to_usd(limit_micros)),
            enforced=enforced,
            utilization=utilization,
            over_budget=spent_micros >= limit_micros > 0,
            alerting=utilization >= threshold,
            resets_at=end,
        )

        try:
            self._instruments.llm_budget_utilization.set(utilization, period=period)
        except Exception as exc:  # pragma: no cover
            logger.debug("Budget utilization metric update failed: %s", exc)

        return status

    async def assert_within_budget(
        self, organization_id: uuid.UUID, operation: Optional[str] = None
    ) -> BudgetStatus:
        """
        Refuse the call when an enforced budget is already exhausted.

        Checked before the call rather than after, because the point of a hard
        cap is to not spend the money. It cannot be exact — the cost of the
        call about to be made is unknown until it returns — so a budget can be
        overshot by one invocation. That is the correct trade: the alternative
        is refusing everything once spend approaches the limit, which turns a
        soft edge into an early hard stop.

        Findings, scans, and approvals never route through here. An exhausted
        budget must degrade the explanation layer, not the security product.
        """
        status = await self.budget_status(organization_id, operation)
        if status.has_budget and status.enforced and status.over_budget:
            logger.warning(
                "Budget exhausted for organization %s (%s): $%.2f of $%.2f",
                organization_id,
                status.period,
                status.spent_usd,
                status.limit_usd,
            )
            raise BudgetExceededError(
                period=status.period,
                spent_usd=status.spent_usd,
                limit_usd=status.limit_usd,
                operation=operation or "all AI operations",
            )
        return status

    async def upsert_budget(
        self,
        organization_id: uuid.UUID,
        limit_usd: float,
        period: str = "monthly",
        operation: Optional[str] = None,
        enforced: bool = False,
        alert_threshold_ratio: float = 0.8,
        created_by: Optional[uuid.UUID] = None,
        notes: Optional[str] = None,
    ) -> CostBudget:
        """Create or update the budget for a scope."""
        if limit_usd <= 0:
            raise ValueError("A budget limit must be greater than zero.")
        if period.lower() not in ("daily", "weekly", "monthly"):
            raise ValueError(f"Unsupported budget period: {period!r}")
        if not 0.0 < alert_threshold_ratio <= 1.0:
            raise ValueError("alert_threshold_ratio must be between 0 and 1.")

        existing = await self._db.execute(
            select(CostBudget).where(
                CostBudget.organization_id == organization_id,
                CostBudget.period == period.lower(),
                CostBudget.operation.is_(None) if operation is None
                else CostBudget.operation == operation,
            )
        )
        budget = existing.scalar_one_or_none()

        if budget is None:
            budget = CostBudget(
                organization_id=organization_id,
                period=period.lower(),
                operation=operation,
            )
            self._db.add(budget)

        budget.limit_micro_usd = usd_to_micros(limit_usd)
        budget.enforced = enforced
        budget.alert_threshold_ratio = Decimal(str(alert_threshold_ratio))
        budget.is_active = True
        budget.created_by = created_by or budget.created_by
        budget.notes = notes if notes is not None else budget.notes

        await self._db.flush()
        return budget

    async def list_budgets(self, organization_id: uuid.UUID) -> Sequence[CostBudget]:
        result = await self._db.execute(
            select(CostBudget)
            .where(CostBudget.organization_id == organization_id)
            .order_by(CostBudget.operation.nulls_first(), CostBudget.period)
        )
        return result.scalars().all()

    async def prune(self, older_than_days: Optional[int] = None) -> int:
        """
        Delete usage records past the retention window.

        Aggregates are not preserved before deletion, deliberately: a summary
        row that cannot be recomputed from the underlying records is a figure
        nobody can audit. Set a long retention instead of relying on rollups.
        """
        from sqlalchemy import delete

        days = older_than_days or self._settings.cost_retention_days
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        result = await self._db.execute(
            delete(LLMUsageRecord).where(LLMUsageRecord.created_at < cutoff)
        )
        removed = result.rowcount or 0
        if removed:
            logger.info("Pruned %d LLM usage records older than %d days.", removed, days)
        return removed

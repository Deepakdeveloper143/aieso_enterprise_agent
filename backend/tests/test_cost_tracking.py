from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from app.cost.meter import CostMeter
from app.cost.pricing import (
    ModelPricing,
    estimate_tokens,
    get_pricing,
    micros_to_usd,
    register_pricing,
    usd_to_micros,
)
from app.cost.tracker import CostTracker, period_end, period_start
from app.exceptions import BudgetExceededError
from app.models.cost import LLMUsageRecord
from tests.factories import seed_org


# ----------------------------------------------------------------------
# Pricing
# ----------------------------------------------------------------------

def test_known_model_is_priced_exactly_and_not_flagged_as_an_estimate():
    pricing = get_pricing("llama-3.3-70b-versatile")
    assert pricing.provider == "groq"
    assert pricing.is_estimate is False
    # 1M prompt tokens at $0.59 plus 1M completion tokens at $0.79.
    assert pricing.cost_usd(1_000_000, 1_000_000) == Decimal("1.38")


def test_costs_are_integer_micro_dollars_so_sums_stay_exact():
    """
    Floating point currency drifts, and a budget check compares an accumulated
    total against a threshold — thousands of rounding errors are what make such
    a comparison flip at the wrong moment.
    """
    pricing = get_pricing("llama-3.3-70b-versatile")
    total = sum(pricing.cost_micros(1_000, 500) for _ in range(10_000))
    assert total == pricing.cost_micros(1_000, 500) * 10_000
    assert isinstance(total, int)


def test_a_dated_model_suffix_is_priced_from_its_base_and_marked_estimated():
    pricing = get_pricing("claude-sonnet-4-5-20250929")
    assert pricing.provider == "anthropic"
    assert pricing.prompt_usd_per_million == Decimal("3.00")
    assert pricing.is_estimate is True


def test_an_unknown_model_over_reports_rather_than_under_reports():
    """A budget that trips early is a conversation; one that trips late is an invoice."""
    unknown = get_pricing("some-model-released-next-year")
    cheap = get_pricing("llama-3.1-8b-instant")
    assert unknown.is_estimate is True
    assert unknown.cost_usd(1_000_000, 0) > cheap.cost_usd(1_000_000, 0)


def test_local_inference_is_recorded_at_zero_cost():
    pricing = get_pricing("llama3.1", provider="ollama")
    assert pricing.cost_micros(1_000_000, 1_000_000) == 0


def test_a_negotiated_rate_can_be_registered_without_a_code_change():
    register_pricing(
        ModelPricing("negotiated-model", "groq", Decimal("0.10"), Decimal("0.20"))
    )
    pricing = get_pricing("negotiated-model")
    assert pricing.is_estimate is False
    assert pricing.cost_usd(1_000_000, 0) == Decimal("0.10")


def test_micro_dollar_conversion_round_trips():
    assert usd_to_micros(1.23) == 1_230_000
    assert micros_to_usd(1_230_000) == Decimal("1.230000")


def test_token_estimation_is_conservative():
    """Used for pre-flight budget checks, so it should not under-count."""
    assert estimate_tokens("") == 0
    assert estimate_tokens("a" * 400) >= 100


# ----------------------------------------------------------------------
# Process meter
# ----------------------------------------------------------------------

def test_meter_prices_and_queues_a_call():
    meter = CostMeter()
    usage = meter.record(
        model="llama-3.3-70b-versatile",
        operation="assistant_chat",
        prompt_tokens=1_000,
        completion_tokens=500,
        latency_ms=250,
    )

    assert usage.total_tokens == 1_500
    assert usage.cost_micro_usd > 0
    assert meter.pending_count == 1
    assert meter.snapshot()["by_operation"]["assistant_chat"]["calls"] == 1


def test_a_failed_call_is_still_counted():
    """
    Recording failures keeps the call count and error rate honest, which is
    what makes a spend spike explicable.
    """
    meter = CostMeter()
    meter.record(
        model="llama-3.3-70b-versatile",
        operation="explain_finding",
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=30_000,
        outcome="rate_limited",
        error_code="LLM_RATE_LIMIT",
    )
    snapshot = meter.snapshot()
    assert snapshot["calls"] == 1
    assert snapshot["errors"] == 1
    assert snapshot["cost_usd"] == 0.0


def test_overflow_is_counted_rather_than_hidden():
    """
    An incomplete cost report that says so is usable; one that silently omits
    rows is not.
    """
    meter = CostMeter(max_pending=5)
    for _ in range(12):
        meter.record("llama-3.1-8b-instant", "op", 10, 10, 5)

    assert meter.pending_count == 5
    assert meter.dropped_count == 7
    assert meter.snapshot()["dropped_unpersisted"] == 7


def test_drained_records_can_be_requeued_after_a_write_failure():
    meter = CostMeter()
    meter.record("llama-3.1-8b-instant", "op", 10, 10, 5)
    drained = meter.drain()

    assert meter.pending_count == 0
    meter.requeue(drained)
    assert meter.pending_count == 1


def test_meter_reads_correlation_identifiers_from_ambient_context():
    from app.observability.context import request_context

    org_id = uuid.uuid4()
    meter = CostMeter()
    with request_context(organization_id=str(org_id), correlation_id="trace-9"):
        usage = meter.record("llama-3.1-8b-instant", "op", 10, 10, 5)

    assert usage.organization_id == org_id
    assert usage.correlation_id == "trace-9"


# ----------------------------------------------------------------------
# Ledger and budgets
# ----------------------------------------------------------------------

def test_budget_windows_are_calendar_aligned():
    """Finance reconciles against calendar months, not rolling 30-day windows."""
    reference = datetime(2026, 8, 12, 15, 30, tzinfo=timezone.utc)
    assert period_start("monthly", reference) == datetime(
        2026, 8, 1, tzinfo=timezone.utc
    )
    assert period_end("monthly", reference) == datetime(2026, 9, 1, tzinfo=timezone.utc)
    assert period_start("daily", reference) == datetime(2026, 8, 12, tzinfo=timezone.utc)
    # 12 August 2026 is a Wednesday; the ISO week starts on the Monday.
    assert period_start("weekly", reference) == datetime(
        2026, 8, 10, tzinfo=timezone.utc
    )


async def test_pending_usage_is_flushed_into_the_ledger(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    meter = CostMeter()
    meter.record(
        "llama-3.3-70b-versatile",
        "assistant_chat",
        1_000,
        500,
        200,
        organization_id=org.id,
    )

    written = await CostTracker(db_session, meter).flush_pending()

    assert written == 1
    assert meter.pending_count == 0
    from sqlalchemy import select

    record = (await db_session.execute(select(LLMUsageRecord))).scalar_one()
    assert record.organization_id == org.id
    assert record.operation == "assistant_chat"
    assert record.total_tokens == 1_500


async def test_spend_is_summarized_by_operation_and_model(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    tracker = CostTracker(db_session)

    for operation, prompt in (("assistant_chat", 10_000), ("explain_finding", 2_000)):
        db_session.add(
            LLMUsageRecord(
                organization_id=org.id,
                provider="groq",
                model="llama-3.3-70b-versatile",
                operation=operation,
                prompt_tokens=prompt,
                completion_tokens=0,
                total_tokens=prompt,
                cost_micro_usd=prompt * 590 // 1000,
            )
        )
    await db_session.flush()

    summary = await tracker.summary(
        org.id, since=datetime.now(timezone.utc) - timedelta(days=1)
    )

    assert summary["calls"] == 2
    assert [row["operation"] for row in summary["by_operation"]] == [
        "assistant_chat",
        "explain_finding",
    ]
    assert summary["by_model"][0]["model"] == "llama-3.3-70b-versatile"


async def test_spend_never_crosses_organization_boundaries(db_session):
    acme = await seed_org(db_session, "Acme", "acme")
    other = await seed_org(db_session, "Other", "other")

    db_session.add(
        LLMUsageRecord(
            organization_id=other.id,
            model="llama-3.3-70b-versatile",
            operation="assistant_chat",
            cost_micro_usd=5_000_000,
        )
    )
    await db_session.flush()

    spend = await CostTracker(db_session).spend_micros(
        acme.id, since=datetime.now(timezone.utc) - timedelta(days=1)
    )
    assert spend == 0


async def test_an_organization_without_a_budget_is_unmetered(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    status = await CostTracker(db_session).budget_status(org.id)
    assert status.has_budget is False
    assert status.over_budget is False


async def test_an_enforced_budget_refuses_once_exhausted(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    tracker = CostTracker(db_session)
    await tracker.upsert_budget(org.id, limit_usd=1.0, enforced=True)

    db_session.add(
        LLMUsageRecord(
            organization_id=org.id,
            model="llama-3.3-70b-versatile",
            operation="assistant_chat",
            cost_micro_usd=usd_to_micros(1.50),
        )
    )
    await db_session.flush()

    with pytest.raises(BudgetExceededError) as exc_info:
        await tracker.assert_within_budget(org.id)

    assert exc_info.value.limit_usd == pytest.approx(1.0)
    assert exc_info.value.spent_usd == pytest.approx(1.50)


async def test_an_unenforced_budget_alerts_without_refusing(db_session):
    """
    Silently disabling the assistant mid-incident is a worse failure than an
    unexpected invoice, so alert-only is the default posture.
    """
    org = await seed_org(db_session, "Acme", "acme")
    tracker = CostTracker(db_session)
    await tracker.upsert_budget(org.id, limit_usd=1.0, enforced=False)

    db_session.add(
        LLMUsageRecord(
            organization_id=org.id,
            model="llama-3.3-70b-versatile",
            operation="assistant_chat",
            cost_micro_usd=usd_to_micros(2.00),
        )
    )
    await db_session.flush()

    status = await tracker.assert_within_budget(org.id)
    assert status.over_budget is True
    assert status.alerting is True


async def test_an_operation_budget_takes_precedence_over_the_general_one(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    tracker = CostTracker(db_session)
    await tracker.upsert_budget(org.id, limit_usd=100.0)
    await tracker.upsert_budget(org.id, limit_usd=5.0, operation="assistant_chat")

    general = await tracker.budget_status(org.id)
    specific = await tracker.budget_status(org.id, operation="assistant_chat")

    assert general.limit_usd == pytest.approx(100.0)
    assert specific.limit_usd == pytest.approx(5.0)


async def test_budget_upsert_replaces_rather_than_duplicates(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    tracker = CostTracker(db_session)

    await tracker.upsert_budget(org.id, limit_usd=10.0)
    await tracker.upsert_budget(org.id, limit_usd=25.0, enforced=True)

    budgets = await tracker.list_budgets(org.id)
    assert len(budgets) == 1
    assert budgets[0].enforced is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit_usd": 0},
        {"limit_usd": 10, "period": "fortnightly"},
        {"limit_usd": 10, "alert_threshold_ratio": 1.5},
    ],
)
async def test_budget_validation_rejects_nonsense(db_session, kwargs):
    org = await seed_org(db_session, "Acme", "acme")
    with pytest.raises(ValueError):
        await CostTracker(db_session).upsert_budget(org.id, **kwargs)

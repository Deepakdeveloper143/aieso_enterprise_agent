"""
AI-ESO Cost Tracking Layer.

Answers three questions that an AI-powered security platform has to be able to
answer before anyone will run it in production:

1. What did the AI spend, and on what?
2. Is a tenant about to exceed what they agreed to spend?
3. Which figures are measured, and which are estimated from a fallback rate?

Split in two on purpose. `CostMeter` is process-local, synchronous, and has no
database dependency, so pricing a completion never blocks on storage — the LLM
client can record spend even while the database is unreachable. `CostTracker`
is request-scoped and durable, and drains the meter into the ledger where a
session exists.

Budget enforcement covers the *explanation* layer only. Detection, scanning,
findings, approvals, and remediation never consult a budget: an exhausted
spending cap must degrade the assistant, never the security product.
"""

from app.cost.meter import CostMeter, LLMUsage, get_cost_meter, reset_cost_meter
from app.cost.pricing import (
    MICROS_PER_USD,
    ModelPricing,
    estimate_tokens,
    get_pricing,
    known_models,
    micros_to_usd,
    register_pricing,
    usd_to_micros,
)
from app.cost.tracker import (
    UNMETERED,
    BudgetStatus,
    CostTracker,
    period_end,
    period_start,
)

__all__ = [
    "CostMeter",
    "LLMUsage",
    "get_cost_meter",
    "reset_cost_meter",
    "MICROS_PER_USD",
    "ModelPricing",
    "estimate_tokens",
    "get_pricing",
    "known_models",
    "micros_to_usd",
    "register_pricing",
    "usd_to_micros",
    "UNMETERED",
    "BudgetStatus",
    "CostTracker",
    "period_end",
    "period_start",
]

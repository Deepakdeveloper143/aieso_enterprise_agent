from __future__ import annotations

import logging
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from typing import Optional

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Model pricing.
#
# Money is handled as Decimal and stored as an integer count of micro-dollars.
# Floating point is wrong for currency for the usual reason — 0.1 + 0.2 is not
# 0.3 — and the error is not academic here: a budget check compares an
# accumulated total against a threshold, and thousands of accumulated
# rounding errors are exactly what makes such a comparison flip at the wrong
# moment.
#
# Published rates change. Rather than pretend this table is authoritative
# forever, an unknown model is priced from a conservative fallback and the
# resulting record is flagged as an estimate, so a cost report can say which
# figures are grounded and which are inferred.
# ----------------------------------------------------------------------

MICROS_PER_USD = Decimal(1_000_000)


@dataclass(frozen=True)
class ModelPricing:
    """Rates for one model, in US dollars per million tokens."""

    model: str
    provider: str
    prompt_usd_per_million: Decimal
    completion_usd_per_million: Decimal
    # Marks a rate carried over from a similar model rather than published for
    # this one. Surfaced on every derived figure so nobody bills from it.
    is_estimate: bool = False

    def cost_usd(self, prompt_tokens: int, completion_tokens: int) -> Decimal:
        prompt_cost = (
            Decimal(max(0, prompt_tokens)) * self.prompt_usd_per_million / Decimal(1_000_000)
        )
        completion_cost = (
            Decimal(max(0, completion_tokens))
            * self.completion_usd_per_million
            / Decimal(1_000_000)
        )
        return prompt_cost + completion_cost

    def cost_micros(self, prompt_tokens: int, completion_tokens: int) -> int:
        """
        Cost in millionths of a dollar, rounded half-up.

        Integers are what gets persisted: they sum exactly, compare exactly,
        and survive a round trip through any database without a precision
        setting having to be right.
        """
        exact = self.cost_usd(prompt_tokens, completion_tokens) * MICROS_PER_USD
        return int(exact.quantize(Decimal(1), rounding=ROUND_HALF_UP))


def _rate(value: str) -> Decimal:
    return Decimal(value)


# Published list rates in USD per million tokens, current as of the pricing
# pages at the time of writing. Treated as configuration, not as truth: verify
# against the provider's current pricing before using these figures for
# chargeback.
_PRICING: dict[str, ModelPricing] = {
    # --- Groq (the configured default provider) ------------------------
    "llama-3.3-70b-versatile": ModelPricing(
        "llama-3.3-70b-versatile", "groq", _rate("0.59"), _rate("0.79")
    ),
    "llama-3.1-8b-instant": ModelPricing(
        "llama-3.1-8b-instant", "groq", _rate("0.05"), _rate("0.08")
    ),
    "llama-3.1-70b-versatile": ModelPricing(
        "llama-3.1-70b-versatile", "groq", _rate("0.59"), _rate("0.79")
    ),
    "llama3-70b-8192": ModelPricing(
        "llama3-70b-8192", "groq", _rate("0.59"), _rate("0.79")
    ),
    "llama3-8b-8192": ModelPricing(
        "llama3-8b-8192", "groq", _rate("0.05"), _rate("0.08")
    ),
    "mixtral-8x7b-32768": ModelPricing(
        "mixtral-8x7b-32768", "groq", _rate("0.24"), _rate("0.24")
    ),
    "gemma2-9b-it": ModelPricing("gemma2-9b-it", "groq", _rate("0.20"), _rate("0.20")),
    # OpenAI open-weight models served on Groq. IDs carry the "openai/" prefix
    # exactly as the Groq API returns them, so the exact-match lookup finds them.
    "openai/gpt-oss-120b": ModelPricing(
        "openai/gpt-oss-120b", "groq", _rate("0.15"), _rate("0.75")
    ),
    "openai/gpt-oss-20b": ModelPricing(
        "openai/gpt-oss-20b", "groq", _rate("0.10"), _rate("0.50")
    ),
    # --- Anthropic (the configured fallback provider) -------------------
    "claude-opus-4-1": ModelPricing(
        "claude-opus-4-1", "anthropic", _rate("15.00"), _rate("75.00")
    ),
    "claude-sonnet-4-5": ModelPricing(
        "claude-sonnet-4-5", "anthropic", _rate("3.00"), _rate("15.00")
    ),
    "claude-haiku-4-5": ModelPricing(
        "claude-haiku-4-5", "anthropic", _rate("1.00"), _rate("5.00")
    ),
}

# Used when a model is not in the table. Priced at the most expensive tier that
# is plausible so an unrecognized model over-reports rather than under-reports:
# a budget that trips early is a conversation, a budget that trips late is an
# invoice.
_FALLBACK = ModelPricing(
    model="unknown",
    provider="unknown",
    prompt_usd_per_million=_rate("1.00"),
    completion_usd_per_million=_rate("3.00"),
    is_estimate=True,
)

# Local inference costs electricity, not API spend. Recorded at zero so token
# volume is still visible in the metrics without polluting the spend figures.
_LOCAL_PROVIDERS = ("ollama", "local", "llamacpp", "vllm")

_warned_models: set[str] = set()


def get_pricing(model: str, provider: Optional[str] = None) -> ModelPricing:
    """
    Rates for `model`, falling back to a conservative estimate.

    Matching is exact first, then by longest known prefix — providers version
    models with dated suffixes (`claude-sonnet-4-5-20250929`) that price the
    same as the base name.
    """
    if not model:
        return _FALLBACK

    normalized = model.strip().lower()

    if provider and provider.strip().lower() in _LOCAL_PROVIDERS:
        return ModelPricing(
            model=model,
            provider=provider.strip().lower(),
            prompt_usd_per_million=Decimal(0),
            completion_usd_per_million=Decimal(0),
        )

    exact = _PRICING.get(normalized)
    if exact is not None:
        return exact

    prefix_matches = [
        pricing
        for known, pricing in _PRICING.items()
        if normalized.startswith(known) or known.startswith(normalized)
    ]
    if prefix_matches:
        best = max(prefix_matches, key=lambda item: len(item.model))
        return ModelPricing(
            model=model,
            provider=best.provider,
            prompt_usd_per_million=best.prompt_usd_per_million,
            completion_usd_per_million=best.completion_usd_per_million,
            is_estimate=True,
        )

    if normalized not in _warned_models:
        _warned_models.add(normalized)
        logger.warning(
            "No pricing entry for model %r; costs will be estimated at the "
            "fallback rate and flagged as estimates.",
            model,
        )
    return ModelPricing(
        model=model,
        provider=provider or "unknown",
        prompt_usd_per_million=_FALLBACK.prompt_usd_per_million,
        completion_usd_per_million=_FALLBACK.completion_usd_per_million,
        is_estimate=True,
    )


def register_pricing(pricing: ModelPricing) -> None:
    """
    Add or override a rate at runtime.

    Exists so a deployment with negotiated pricing, or a model released after
    this table was written, does not need a code change to be costed correctly.
    """
    _PRICING[pricing.model.strip().lower()] = pricing
    _warned_models.discard(pricing.model.strip().lower())
    logger.info("Registered pricing for model %s (%s).", pricing.model, pricing.provider)


def known_models() -> list[str]:
    return sorted(_PRICING)


def micros_to_usd(micros: int) -> Decimal:
    """Convert stored micro-dollars back to a dollar amount, to the cent."""
    return (Decimal(micros) / MICROS_PER_USD).quantize(
        Decimal("0.000001"), rounding=ROUND_HALF_UP
    )


def usd_to_micros(usd: float | Decimal) -> int:
    return int(
        (Decimal(str(usd)) * MICROS_PER_USD).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    )


def estimate_tokens(text: str) -> int:
    """
    A rough token count for text that has not been sent to a model yet.

    Used for pre-flight budget checks and for sizing the memory working set,
    where the exact number is not available because tokenization happens
    provider-side. Roughly four characters per token holds well enough for
    English prose and structured JSON; it is deliberately an over-estimate for
    dense text so a budget check errs toward caution.
    """
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)

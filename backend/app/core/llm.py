from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Optional

from groq import AsyncGroq
from groq.types.chat import ChatCompletion
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from app.config import get_settings
from app.cost.meter import get_cost_meter
from app.exceptions import LLMContextLimitError, LLMError, LLMRateLimitError

logger = logging.getLogger(__name__)
settings = get_settings()


@dataclass
class LLMResponse:
    content: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_ms: int
    finish_reason: str
    # Priced at the point of the call, so a caller can surface what an answer
    # cost without repeating the pricing lookup — and so a cost is attached to
    # the response even when nothing persists it.
    cost_micro_usd: int = 0
    is_estimated_cost: bool = False

    @property
    def cost_usd(self) -> float:
        return self.cost_micro_usd / 1_000_000


class LLMClient:
    """
    Async Groq LLM client with retry, token counting, and structured prompting.

    The LLM is restricted to explanation, analysis, and recommendations only.
    It never drives system modifications. All prompts are routed through
    PromptPurify before reaching this client.
    """

    PROVIDER = "groq"

    SYSTEM_IDENTITY = (
        "You are AI-ESO's security intelligence engine. "
        "Your role is strictly to explain, analyze, correlate, and recommend. "
        "You NEVER execute system commands, delete files, modify configurations, "
        "or take any action on the operating system. "
        "You provide precise, evidence-based security analysis for enterprise SOC teams."
    )

    def __init__(self) -> None:
        self._client = AsyncGroq(api_key=settings.groq_api_key)
        self._model = settings.groq_model
        self._max_tokens = settings.groq_max_tokens
        self._temperature = settings.groq_temperature

    @property
    def model(self) -> str:
        return self._model

    def reload(
        self,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        api_key: Optional[str] = None,
    ) -> None:
        """
        Apply new runtime parameters to the live client.

        When `api_key` is given the underlying provider client is rebuilt with
        it, so a key changed through the Settings Center takes effect on the
        next completion without a restart — that is what lets the Security
        Copilot use the new credential immediately. The key is held only inside
        the provider client; it is never logged or returned. Called after a
        settings write commits, and once at startup so persisted overrides
        survive a restart.
        """
        if api_key is not None:
            self._client = AsyncGroq(api_key=api_key)
        if model is not None:
            self._model = model
        if temperature is not None:
            self._temperature = temperature
        if max_tokens is not None:
            self._max_tokens = max_tokens

    @retry(
        retry=retry_if_exception_type(LLMRateLimitError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
        reraise=True,
    )
    async def complete(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        response_format: Optional[dict[str, str]] = None,
        operation: str = "generic",
    ) -> LLMResponse:
        """
        Send one completion, recording its cost either way.

        `operation` names what the call was for. It is the dimension that makes
        a spend figure answerable — "$41 on LLM" prompts a follow-up question,
        "$38 explaining findings, $3 on the assistant" answers it. Callers pass
        a stable identifier rather than free text, since it becomes a metric
        label and a grouping key.
        """
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt or self.SYSTEM_IDENTITY},
            {"role": "user", "content": prompt},
        ]

        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "temperature": temperature if temperature is not None else self._temperature,
            "max_tokens": max_tokens or self._max_tokens,
        }
        if response_format:
            kwargs["response_format"] = response_format

        meter = get_cost_meter()
        t0 = time.monotonic()
        try:
            response: ChatCompletion = await self._client.chat.completions.create(**kwargs)
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            exc_str = str(exc).lower()
            if "rate limit" in exc_str:
                error: LLMError = LLMRateLimitError()
            elif "context" in exc_str or "token" in exc_str:
                error = LLMContextLimitError(tokens=0, limit=self._max_tokens)
            else:
                error = LLMError(f"Groq API error: {exc}")

            # A failure still consumed the request, and on a rate-limit or
            # timeout it may have consumed tokens the provider will bill for.
            # Recording it with zero tokens keeps the call count and the error
            # rate honest, which is what makes a spend spike explicable.
            meter.record(
                model=self._model,
                operation=operation,
                prompt_tokens=0,
                completion_tokens=0,
                latency_ms=latency_ms,
                provider=self.PROVIDER,
                outcome="rate_limited" if isinstance(error, LLMRateLimitError) else "error",
                error_code=error.code,
            )
            raise error from exc

        latency_ms = int((time.monotonic() - t0) * 1000)
        choice = response.choices[0]
        prompt_tokens = response.usage.prompt_tokens if response.usage else 0
        completion_tokens = response.usage.completion_tokens if response.usage else 0

        usage = meter.record(
            model=response.model or self._model,
            operation=operation,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=latency_ms,
            provider=self.PROVIDER,
            outcome="success",
        )

        return LLMResponse(
            content=choice.message.content or "",
            model=response.model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=response.usage.total_tokens if response.usage else 0,
            latency_ms=latency_ms,
            finish_reason=choice.finish_reason or "stop",
            cost_micro_usd=usage.cost_micro_usd,
            is_estimated_cost=usage.is_estimated_cost,
        )

    async def explain_finding(self, finding_context: dict[str, Any]) -> LLMResponse:
        prompt = (
            f"Analyze this security finding and provide a clear, actionable explanation:\n\n"
            f"Type: {finding_context.get('finding_type')}\n"
            f"Severity: {finding_context.get('severity')}\n"
            f"Title: {finding_context.get('title')}\n"
            f"Description: {finding_context.get('description')}\n"
            f"Asset: {finding_context.get('asset_path', 'unknown')}\n"
            f"Raw Evidence: {finding_context.get('raw_data', {})}\n\n"
            "Provide:\n"
            "1. Plain-English explanation for a SOC analyst\n"
            "2. Root cause analysis\n"
            "3. Attack chain (if applicable, map to MITRE ATT&CK)\n"
            "4. Business impact assessment\n"
            "5. Confidence assessment of this finding\n"
        )
        return await self.complete(prompt, operation="explain_finding")

    async def generate_recommendation(self, finding_context: dict[str, Any], explanation: str) -> LLMResponse:
        prompt = (
            f"Based on this security finding and analysis, provide specific remediation recommendations:\n\n"
            f"Finding: {finding_context.get('title')}\n"
            f"Severity: {finding_context.get('severity')}\n"
            f"Analysis: {explanation}\n\n"
            "Provide:\n"
            "1. Summary of recommended action\n"
            "2. Step-by-step remediation (specific, executable commands or configurations)\n"
            "3. Risk assessment of taking action\n"
            "4. Impact analysis (what could go wrong, blast radius)\n"
            "5. Rollback plan if remediation causes issues\n"
            "6. Effort estimate: immediate | hours | days | planned\n"
            "Format as JSON with keys: summary, steps, risk_assessment, impact_analysis, rollback_plan, effort_estimate"
        )
        return await self.complete(
            prompt, response_format={"type": "json_object"}, operation="generate_recommendation"
        )

    async def generate_executive_report(self, report_context: dict[str, Any]) -> LLMResponse:
        prompt = (
            "Generate an executive security briefing for the following period:\n\n"
            f"Period: {report_context.get('period')}\n"
            f"Organization: {report_context.get('org_name')}\n"
            f"Critical Findings: {report_context.get('critical_count')}\n"
            f"High Findings: {report_context.get('high_count')}\n"
            f"Incidents Resolved: {report_context.get('resolved_count')}\n"
            f"Risk Score Trend: {report_context.get('risk_trend')}\n"
            f"Top Threats: {report_context.get('top_threats')}\n"
            f"Compliance Status: {report_context.get('compliance_status')}\n\n"
            "Provide a concise executive summary (3-4 paragraphs) covering:\n"
            "- Overall security posture\n"
            "- Most significant threats and incidents\n"
            "- Remediation progress\n"
            "- Strategic recommendations for leadership\n"
            "Use non-technical language appropriate for C-suite audience."
        )
        return await self.complete(prompt, temperature=0.3, operation="executive_report")

    async def correlate_threats(self, threat_data: list[dict[str, Any]]) -> LLMResponse:
        prompt = (
            f"Analyze these {len(threat_data)} security findings for threat correlation:\n\n"
            f"{threat_data}\n\n"
            "Identify:\n"
            "1. Attack patterns and sequences\n"
            "2. Common threat actor TTPs (map to MITRE ATT&CK)\n"
            "3. Lateral movement indicators\n"
            "4. Data exfiltration attempts\n"
            "5. Unified risk score (0-100)\n"
            "6. Priority remediation order\n"
            "Format as JSON."
        )
        return await self.complete(
            prompt, response_format={"type": "json_object"}, operation="correlate_threats"
        )

    async def assess_quantum_risk(self, crypto_context: dict[str, Any]) -> LLMResponse:
        prompt = (
            f"Assess the quantum computing risk for this cryptographic asset:\n\n"
            f"Algorithm: {crypto_context.get('algorithm')}\n"
            f"Key Size: {crypto_context.get('key_size')}\n"
            f"Usage Context: {crypto_context.get('usage_context')}\n"
            f"Asset Type: {crypto_context.get('asset_type')}\n\n"
            "Provide:\n"
            "1. Quantum vulnerability assessment (is this broken by quantum computers?)\n"
            "2. Timeline estimate to practical quantum threat\n"
            "3. NIST PQC migration recommendation\n"
            "4. Recommended post-quantum replacement algorithm (ML-KEM, ML-DSA, etc.)\n"
            "5. Migration complexity (low | medium | high)\n"
            "Format as JSON."
        )
        return await self.complete(
            prompt, response_format={"type": "json_object"}, operation="assess_quantum_risk"
        )


_llm_client: Optional[LLMClient] = None


def get_llm_client() -> LLMClient:
    global _llm_client
    if _llm_client is None:
        _llm_client = LLMClient()
    return _llm_client


async def probe_groq(api_key: str, model: str) -> dict[str, Any]:
    """
    A minimal, real availability check for a specific key + model.

    Sends a one-token completion on a throwaway client so it can validate a key
    the live client is not using yet — this is what "Test Connection" and
    "Validate Model" call before a change is activated. Returns a classified
    result, never the key or a raw provider string that might carry one. A
    string that merely *looks* like a model is never reported available: only a
    successful provider response is.
    """
    client = AsyncGroq(api_key=api_key)
    t0 = time.monotonic()
    try:
        response = await client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with the single word: ok"}],
            max_tokens=5,
            temperature=0.0,
        )
    except Exception as exc:  # noqa: BLE001 — classified below, never forwarded raw
        text_l = str(exc).lower()
        if "rate limit" in text_l or "429" in text_l:
            reason, detail = "rate_limited", "The provider rate limit was reached."
        elif "auth" in text_l or "api key" in text_l or "invalid api key" in text_l or "401" in text_l or "unauthor" in text_l:
            reason, detail = "invalid_api_key", "The provider rejected the API key."
        elif "model" in text_l or "not found" in text_l or "404" in text_l or "does not exist" in text_l or "decommission" in text_l:
            reason, detail = "model_unavailable", "The model does not exist or this project has no access to it."
        elif "timeout" in text_l or "timed out" in text_l:
            reason, detail = "timeout", "The provider did not respond in time."
        elif "connect" in text_l or "network" in text_l or "getaddrinfo" in text_l:
            reason, detail = "network_unavailable", "The provider could not be reached."
        else:
            reason, detail = "provider_unavailable", "The provider returned an error."
        return {
            "ok": False,
            "reason": reason,
            "detail": detail,
            "model": model,
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }
    return {
        "ok": True,
        "reason": "ok",
        "detail": "Provider reachable and model available.",
        "model": (response.model or model),
        "latency_ms": int((time.monotonic() - t0) * 1000),
    }

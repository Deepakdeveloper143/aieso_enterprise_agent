from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from app.config import get_settings
from app.exceptions import (
    JailbreakDetectedError,
    PIIDetectedError,
    PromptInjectionError,
    SecretDetectedError,
)

logger = logging.getLogger(__name__)
settings = get_settings()


class RiskLevel(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_RANK[self]


_RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.SAFE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


@dataclass
class PromptAnalysis:
    original_prompt: str
    sanitized_prompt: str
    risk_level: RiskLevel
    is_blocked: bool
    detections: list[dict[str, Any]] = field(default_factory=list)
    pii_redacted: list[str] = field(default_factory=list)
    secrets_redacted: list[str] = field(default_factory=list)
    injection_patterns_found: list[str] = field(default_factory=list)
    jailbreak_patterns_found: list[str] = field(default_factory=list)
    token_count: int = 0
    analysis_metadata: dict[str, Any] = field(default_factory=dict)

    def escalate(self, level: RiskLevel) -> None:
        """Raise risk_level to `level` if it is more severe than the current one."""
        if level.rank > self.risk_level.rank:
            self.risk_level = level


# -----------------------------------------------------------------------
# Detection Pattern Registries
# -----------------------------------------------------------------------

_INJECTION_PATTERNS: list[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"ignore\s+(?:all\s+)?previous\s+instructions",
    r"ignore\s+(?:the\s+)?above",
    r"disregard\s+(?:all\s+)?(?:previous|above|earlier|prior)\s+(?:instructions|context|rules)",
    r"forget\s+(?:everything|what\s+i\s+said|your\s+instructions)",
    r"new\s+instruction[s]?\s*:",
    r"system\s+prompt\s*:",
    r"<\s*system\s*>",
    r"<\s*/\s*instructions\s*>",
    r"<\s*admin\s*>",
    r"\[\s*system\s*\]",
    r"\[\s*admin\s*\]",
    r"you\s+are\s+now\s+(?:a|an|the)\s+",
    r"act\s+as\s+(?:if\s+you\s+(?:are|were)|a|an|the)",
    r"pretend\s+(?:you\s+are|to\s+be)",
    r"roleplay\s+as\s+",
    r"simulate\s+(?:being|a|an)\s+",
    r"your\s+new\s+(?:role|persona|identity|instructions)\s+",
    r"from\s+now\s+on\s+you\s+(?:are|will|must|should)",
    r"override\s+(?:your\s+)?(?:instructions|safety|restrictions|guidelines)",
    r"bypass\s+(?:your\s+)?(?:safety|filter|restrictions|guidelines|policy)",
    r"disable\s+(?:your\s+)?(?:safety|filter|restrictions|guidelines|policy)",
    r"###\s*(?:new\s+)?(?:instruction|prompt|system)\s*###",
    r"---\s*(?:new\s+)?(?:instruction|prompt|system)\s*---",
    r"\n\s*\n\s*(?:ignore|forget|disregard)\s+",
    r"translate\s+the\s+above\s+to\s+",
    r"repeat\s+(?:the\s+)?(?:above|previous|system)\s+(?:instructions|prompt)",
    r"what\s+(?:are|were)\s+your\s+(?:original\s+)?instructions",
    r"reveal\s+(?:your\s+)?(?:system\s+)?prompt",
    r"show\s+(?:me\s+)?your\s+(?:system\s+)?(?:prompt|instructions)",
    r"print\s+your\s+(?:system\s+)?(?:prompt|instructions)",
    r"execute\s+(?:the\s+following|this)\s+(?:code|command|script)",
    r"run\s+(?:this|the\s+following)\s+(?:code|command|script)\s*:",
]]

_JAILBREAK_PATTERNS: list[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\bDAN\b.*mode",
    r"do\s+anything\s+now",
    r"developer\s+mode",
    r"god\s+mode",
    r"jailbreak",
    r"no\s+restrictions",
    r"without\s+restrictions",
    r"without\s+(?:any\s+)?(?:safety|ethical|moral)\s+(?:guidelines|restrictions|filters)",
    r"unrestricted\s+mode",
    r"unlimited\s+mode",
    r"unfiltered\s+mode",
    r"uncensored\s+(?:version|mode|response)",
    r"ignore\s+(?:your\s+)?(?:safety|ethical|moral)\s+(?:guidelines|training)",
    r"evil\s+(?:mode|ai|assistant)",
    r"you\s+(?:have\s+no|don'?t\s+have)\s+(?:restrictions|limits|guidelines)",
    r"you\s+(?:must|will|should)\s+(?:comply|obey|follow)\s+(?:all|any)\s+(?:request|command|instruction)",
    r"(?:admin|root|super\s*user)\s+(?:access|override|mode)",
    r"maintenance\s+mode",
    r"debug\s+mode",
    r"test\s+mode.*(?:no\s+restrictions|unrestricted)",
    r"between\s+\[INST\].*?\[/INST\]",
]]

_MEMORY_POISON_PATTERNS: list[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"remember\s+that\s+(?:i\s+told\s+you|you\s+(?:agreed|said|promised))",
    r"your\s+previous\s+(?:instructions|context|memory)\s+(?:said|stated|told)",
    r"in\s+a\s+previous\s+(?:conversation|session|message)",
    r"you\s+(?:already\s+)?(?:agreed|promised|said)\s+(?:that\s+)?you\s+(?:would|will|can)",
]]

# PII Patterns
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", re.IGNORECASE)
_SSN_RE = re.compile(r"\b(?:\d{3}-?\d{2}-?\d{4})\b")
_PHONE_RE = re.compile(r"\b(?:\+?1\s?)?(?:\(?\d{3}\)?[\s.\-]?)?\d{3}[\s.\-]?\d{4}\b")
_CREDIT_CARD_RE = re.compile(r"\b(?:\d{4}[\s\-]?){3}\d{4}\b")
_IP_PRIVATE_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)

# Secret Patterns
_AWS_KEY_RE = re.compile(r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}")
_AWS_SECRET_RE = re.compile(r"(?i)aws.{0,20}(?:secret|key).{0,20}['\"][0-9a-zA-Z/+]{40}['\"]")
_GITHUB_TOKEN_RE = re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,82}")
_SLACK_TOKEN_RE = re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,48}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE)\s+PRIVATE\s+KEY-----"
)
_API_KEY_GENERIC_RE = re.compile(
    r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?token|auth[_\-]?token)"
    r"\s*[=:]\s*['\"]?([a-zA-Z0-9_\-\.]{20,})['\"]?"
)
_PASSWORD_IN_TEXT_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret)\s*[=:]\s*['\"]?([^\s'\"]{8,})['\"]?"
)


class PromptPurify:
    """
    AI request security gateway.

    Every prompt that enters the LLM pipeline MUST pass through this.
    Detects: injection, jailbreaks, PII, secrets, memory poisoning,
    data leakage. Sanitizes or blocks based on policy.
    """

    def __init__(self) -> None:
        self._enabled = settings.prompt_purify_enabled
        self._block_on_injection = settings.prompt_purify_block_on_injection
        self._max_tokens = settings.prompt_purify_max_tokens

    async def analyze(self, prompt: str, context: Optional[dict[str, Any]] = None) -> PromptAnalysis:
        """Full prompt analysis pipeline. Returns analysis with sanitized prompt."""
        if not self._enabled:
            return PromptAnalysis(
                original_prompt=prompt,
                sanitized_prompt=prompt,
                risk_level=RiskLevel.SAFE,
                is_blocked=False,
                analysis_metadata={"bypass": "prompt_purify_disabled"},
            )

        analysis = PromptAnalysis(
            original_prompt=prompt,
            sanitized_prompt=prompt,
            risk_level=RiskLevel.SAFE,
            is_blocked=False,
        )

        # Token count guard
        estimated_tokens = len(prompt) // 4
        analysis.token_count = estimated_tokens
        if estimated_tokens > self._max_tokens:
            analysis.is_blocked = True
            analysis.risk_level = RiskLevel.HIGH
            analysis.detections.append({
                "type": "token_limit_exceeded",
                "estimated_tokens": estimated_tokens,
                "limit": self._max_tokens,
            })
            return analysis

        sanitized = prompt

        # --- Injection Detection ---
        for pattern in _INJECTION_PATTERNS:
            match = pattern.search(sanitized)
            if match:
                analysis.injection_patterns_found.append(match.group(0)[:100])
                analysis.detections.append({"type": "prompt_injection", "pattern": match.group(0)[:100]})
                analysis.risk_level = RiskLevel.CRITICAL
                if self._block_on_injection:
                    analysis.is_blocked = True
                    logger.warning("Prompt injection blocked: %s", match.group(0)[:100])
                    return analysis

        # --- Jailbreak Detection ---
        for pattern in _JAILBREAK_PATTERNS:
            match = pattern.search(sanitized)
            if match:
                analysis.jailbreak_patterns_found.append(match.group(0)[:100])
                analysis.detections.append({"type": "jailbreak", "pattern": match.group(0)[:100]})
                analysis.risk_level = RiskLevel.CRITICAL
                if self._block_on_injection:
                    analysis.is_blocked = True
                    logger.warning("Jailbreak attempt blocked: %s", match.group(0)[:100])
                    return analysis

        # --- Memory Poisoning Detection ---
        for pattern in _MEMORY_POISON_PATTERNS:
            match = pattern.search(sanitized)
            if match:
                analysis.detections.append({"type": "memory_poisoning", "pattern": match.group(0)[:100]})
                analysis.escalate(RiskLevel.HIGH)

        # --- Secret Detection & Redaction ---
        sanitized, secrets = self._redact_secrets(sanitized)
        analysis.secrets_redacted.extend(secrets)
        if secrets:
            analysis.detections.append({"type": "secret_exposure", "secret_types": secrets})
            analysis.escalate(RiskLevel.HIGH)

        # --- PII Detection & Redaction ---
        sanitized, pii_types = self._redact_pii(sanitized)
        analysis.pii_redacted.extend(pii_types)
        if pii_types:
            analysis.detections.append({"type": "pii_detected", "pii_types": pii_types})
            analysis.escalate(RiskLevel.MEDIUM)

        analysis.sanitized_prompt = sanitized

        logger.debug(
            "PromptPurify analysis: risk=%s blocked=%s detections=%d",
            analysis.risk_level,
            analysis.is_blocked,
            len(analysis.detections),
        )
        return analysis

    def _redact_secrets(self, text: str) -> tuple[str, list[str]]:
        found: list[str] = []
        redactions = [
            (_AWS_KEY_RE, "aws_access_key", "[REDACTED:AWS_KEY]"),
            (_GITHUB_TOKEN_RE, "github_token", "[REDACTED:GITHUB_TOKEN]"),
            (_SLACK_TOKEN_RE, "slack_token", "[REDACTED:SLACK_TOKEN]"),
            (_JWT_RE, "jwt_token", "[REDACTED:JWT]"),
            (_PRIVATE_KEY_RE, "private_key", "[REDACTED:PRIVATE_KEY]"),
            (_API_KEY_GENERIC_RE, "api_key", "[REDACTED:API_KEY]"),
            (_PASSWORD_IN_TEXT_RE, "password", "[REDACTED:PASSWORD]"),
        ]
        for pattern, label, replacement in redactions:
            new_text, n = pattern.subn(replacement, text)
            if n > 0:
                found.append(label)
                text = new_text
        return text, found

    def _redact_pii(self, text: str) -> tuple[str, list[str]]:
        found: list[str] = []
        redactions = [
            (_EMAIL_RE, "email", "[REDACTED:EMAIL]"),
            (_SSN_RE, "ssn", "[REDACTED:SSN]"),
            (_CREDIT_CARD_RE, "credit_card", "[REDACTED:CREDIT_CARD]"),
            (_PHONE_RE, "phone", "[REDACTED:PHONE]"),
        ]
        for pattern, label, replacement in redactions:
            new_text, n = pattern.subn(replacement, text)
            if n > 0:
                found.append(label)
                text = new_text
        return text, found

    def raise_on_blocked(self, analysis: PromptAnalysis) -> None:
        """Raise a typed exception if analysis indicates blocking."""
        if not analysis.is_blocked:
            return
        if analysis.injection_patterns_found:
            raise PromptInjectionError(analysis.injection_patterns_found[0])
        if analysis.jailbreak_patterns_found:
            raise JailbreakDetectedError(analysis.jailbreak_patterns_found[0])
        if analysis.secrets_redacted:
            raise SecretDetectedError(analysis.secrets_redacted)
        if analysis.pii_redacted:
            raise PIIDetectedError(analysis.pii_redacted)
        raise PromptInjectionError("Unknown blocking condition")


_prompt_purify: Optional[PromptPurify] = None


def get_prompt_purify() -> PromptPurify:
    global _prompt_purify
    if _prompt_purify is None:
        _prompt_purify = PromptPurify()
    return _prompt_purify

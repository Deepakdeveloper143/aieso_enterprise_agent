from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from app.core.llm import LLMClient
from app.core.prompt_purify import PromptPurify
from app.models.finding import Finding

logger = logging.getLogger(__name__)

DETERMINISTIC_MODEL = "deterministic-fallback"

# Remediation guidance keyed by finding type. This is the fallback path, and it
# is also what grounds the LLM prompt — the model refines wording, it does not
# invent the procedure.
_REMEDIATION_PLAYBOOK: dict[str, dict[str, Any]] = {
    "suspicious_process": {
        "summary": "Contain the process and determine how it was launched.",
        "steps": [
            "Capture the full command line, parent process, and loaded modules before acting.",
            "Verify the binary's digital signature and submit its hash to threat intelligence.",
            "Terminate the process if it is confirmed malicious.",
            "Quarantine the backing executable so it cannot be relaunched.",
            "Review the parent process to identify the initial access vector.",
        ],
        "rollback": (
            "A terminated process cannot be restored, but the quarantined binary can be "
            "returned to its original path, which restores the pre-remediation state."
        ),
        "effort": "immediate",
    },
    "malware": {
        "summary": "Quarantine the file and search the estate for the same indicator.",
        "steps": [
            "Quarantine the file, preserving it for analysis rather than deleting it.",
            "Record the SHA-256 hash and sweep all managed endpoints for matches.",
            "Run a full Defender scan on the affected host.",
            "Identify the delivery vector — email, removable media, or download.",
        ],
        "rollback": "Restore the file from quarantine to its original path.",
        "effort": "immediate",
    },
    "ransomware": {
        "summary": "Isolate the endpoint immediately to stop encryption spreading.",
        "steps": [
            "Network-isolate the endpoint, permitting only management traffic.",
            "Terminate the encrypting process and any recovery-destruction commands.",
            "Preserve ransom notes and encrypted samples as evidence before any cleanup.",
            "Identify the family from the note and check for a public decryptor.",
            "Verify offline backup integrity before attempting restoration.",
        ],
        "rollback": (
            "Isolation is lifted by restoring the default firewall policy and removing "
            "the isolation rules. Encryption itself is not reversible by this action."
        ),
        "effort": "immediate",
    },
    "persistence": {
        "summary": "Remove the autostart mechanism and find what installed it.",
        "steps": [
            "Record the current value or task definition before changing anything.",
            "Verify the referenced binary is not a legitimate application component.",
            "Remove the autostart entry.",
            "Quarantine the referenced binary if it is malicious.",
            "Search for sibling persistence entries — attackers typically install several.",
        ],
        "rollback": "The captured registry value or task definition is restored exactly.",
        "effort": "hours",
    },
    "misconfiguration": {
        "summary": "Restore the setting to its secure baseline.",
        "steps": [
            "Confirm whether the change was an authorized administrative action.",
            "Record the current value for rollback.",
            "Apply the secure baseline value.",
            "Deploy configuration policy so the setting cannot silently regress.",
        ],
        "rollback": "Reapply the recorded previous value.",
        "effort": "hours",
    },
    "policy_violation": {
        "summary": "Review the activity against policy and restrict if unauthorized.",
        "steps": [
            "Determine whether the activity has a documented business justification.",
            "Contact the device owner to confirm intent.",
            "Apply the relevant restriction policy if it is unauthorized.",
        ],
        "rollback": "Remove the applied restriction policy.",
        "effort": "days",
    },
}

_DEFAULT_PLAYBOOK: dict[str, Any] = {
    "summary": "Investigate the finding and apply the appropriate control.",
    "steps": [
        "Gather supporting evidence from the affected host.",
        "Determine whether the condition is expected in this environment.",
        "Apply the appropriate remediation and verify the result.",
    ],
    "rollback": "Revert the applied change using the recorded prior state.",
    "effort": "hours",
}


@dataclass
class AnalysisResult:
    explanation: str
    root_cause: Optional[str] = None
    attack_chain: Optional[str] = None
    business_impact: Optional[str] = None
    model_used: str = DETERMINISTIC_MODEL
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: int = 0
    llm_used: bool = False
    degraded_reason: Optional[str] = None


# effort_estimate is a short bucket, not prose — the column is String(50) and
# the model documents it as immediate | hours | days | planned. The LLM does
# not honour that: it returned "Immediate to hours, depending on the complexity
# of the investigation and the scope of the remediation required." (110 chars),
# which overflowed the column and failed the whole insert.
_EFFORT_BUCKETS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("immediate", "urgent", "right away", "now", "asap"), "immediate"),
    (("hour", "same day", "today"), "hours"),
    (("day", "week", "sprint"), "days"),
    (("month", "quarter", "roadmap", "long term", "long-term"), "planned"),
)

_DEFAULT_EFFORT = "hours"
MAX_EFFORT_LENGTH = 50


def normalize_effort(value: Any) -> str:
    """
    Map an effort estimate onto one of the documented buckets.

    Ordered most-urgent first so "immediate to hours" resolves to immediate
    rather than hours — an estimate spanning two buckets should be read as the
    more pressing one, since under-stating urgency is the costlier error.
    """
    text = _as_text(value).strip().lower()
    if not text:
        return _DEFAULT_EFFORT
    for markers, bucket in _EFFORT_BUCKETS:
        if any(marker in text for marker in markers):
            return bucket
    # Unrecognized but short enough to keep verbatim; otherwise fall back
    # rather than storing a truncated fragment that reads as a real value.
    return text[:MAX_EFFORT_LENGTH] if len(text) <= MAX_EFFORT_LENGTH else _DEFAULT_EFFORT


def _as_text(value: Any) -> str:
    """
    Render an LLM-supplied field as prose an operator can read.

    The model is asked for strings but does not always comply — a rollback plan
    came back as {"steps": [...]}, and calling str() on it put Python dict
    syntax in front of a human deciding whether to approve a change. Lists and
    mappings are flattened into text instead of being stringified.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, (list, tuple)):
        parts = [_as_text(item) for item in value]
        return "\n".join(f"{i}. {p}" for i, p in enumerate([p for p in parts if p], 1))
    if isinstance(value, dict):
        # A single-key wrapper such as {"steps": [...]} carries no information
        # in the key, so unwrap rather than label it.
        if len(value) == 1:
            return _as_text(next(iter(value.values())))
        return "\n".join(
            f"{str(key).replace('_', ' ').capitalize()}: {_as_text(item)}"
            for key, item in value.items()
            if _as_text(item)
        )
    return str(value).strip()


def _as_steps(value: Any) -> list[str]:
    """Normalize the steps field into a flat list of readable instructions."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, dict):
        if len(value) == 1:
            return _as_steps(next(iter(value.values())))
        return [text for text in (_as_text(v) for v in value.values()) if text]
    if isinstance(value, (list, tuple)):
        steps: list[str] = []
        for item in value:
            text = _as_text(item)
            if text:
                steps.append(text)
        return steps[:20]
    return []


@dataclass
class RecommendationResult:
    summary: str
    steps: list[str] = field(default_factory=list)
    risk_assessment: Optional[str] = None
    impact_analysis: Optional[str] = None
    rollback_plan: Optional[str] = None
    effort_estimate: str = "hours"
    llm_used: bool = False


class AnalysisService:
    """
    Produces explanations and remediation recommendations for findings.

    The LLM is an enhancement, never a dependency: every method returns a
    complete, useful result built from the finding's own evidence when the
    model is unavailable, rate-limited, or blocked by PromptPurify. A workflow
    must never stall because an external API is down.
    """

    def __init__(
        self,
        llm: Optional[LLMClient] = None,
        prompt_purify: Optional[PromptPurify] = None,
    ) -> None:
        self._llm = llm
        self._purify = prompt_purify

    # ------------------------------------------------------------------

    async def explain(self, finding: Finding) -> AnalysisResult:
        deterministic = self._deterministic_explanation(finding)

        if self._llm is None:
            deterministic.degraded_reason = "no LLM client configured"
            return deterministic

        context = {
            "finding_type": finding.finding_type,
            "severity": finding.severity,
            "title": finding.title,
            "description": finding.description,
            "asset_path": finding.asset_path,
            "raw_data": finding.raw_data or {},
        }

        # Finding descriptions embed attacker-controlled strings — command lines,
        # file paths, registry values. PromptPurify inspects that content before
        # it reaches the model.
        if self._purify is not None:
            analysis = await self._purify.analyze(
                f"{finding.title}\n{finding.description}", context
            )
            if analysis.is_blocked:
                logger.warning(
                    "PromptPurify blocked explanation for finding %s: %s",
                    finding.id,
                    analysis.detections,
                )
                deterministic.degraded_reason = "content blocked by PromptPurify"
                return deterministic

        try:
            response = await self._llm.explain_finding(context)
        except Exception as exc:
            logger.warning("LLM explanation failed for finding %s: %s", finding.id, exc)
            deterministic.degraded_reason = f"LLM unavailable: {type(exc).__name__}"
            return deterministic

        if not response.content.strip():
            deterministic.degraded_reason = "LLM returned an empty response"
            return deterministic

        return AnalysisResult(
            explanation=response.content,
            root_cause=deterministic.root_cause,
            attack_chain=deterministic.attack_chain,
            business_impact=deterministic.business_impact,
            model_used=response.model,
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            latency_ms=response.latency_ms,
            llm_used=True,
        )

    async def recommend(self, finding: Finding, explanation: str) -> RecommendationResult:
        deterministic = self._deterministic_recommendation(finding)

        if self._llm is None:
            return deterministic

        context = {
            "finding_type": finding.finding_type,
            "severity": finding.severity,
            "title": finding.title,
        }

        try:
            response = await self._llm.generate_recommendation(context, explanation)
            parsed = json.loads(response.content)
        except json.JSONDecodeError as exc:
            logger.warning("LLM recommendation was not valid JSON for %s: %s", finding.id, exc)
            return deterministic
        except Exception as exc:
            logger.warning("LLM recommendation failed for finding %s: %s", finding.id, exc)
            return deterministic

        if not isinstance(parsed, dict):
            return deterministic

        return RecommendationResult(
            summary=_as_text(parsed.get("summary")) or deterministic.summary,
            steps=_as_steps(parsed.get("steps")) or deterministic.steps,
            risk_assessment=_as_text(parsed.get("risk_assessment")) or deterministic.risk_assessment,
            impact_analysis=_as_text(parsed.get("impact_analysis")) or deterministic.impact_analysis,
            rollback_plan=_as_text(parsed.get("rollback_plan")) or deterministic.rollback_plan,
            effort_estimate=normalize_effort(
                parsed.get("effort_estimate") or deterministic.effort_estimate
            ),
            llm_used=True,
        )

    # ------------------------------------------------------------------
    # Deterministic fallbacks
    # ------------------------------------------------------------------

    @staticmethod
    def _deterministic_explanation(finding: Finding) -> AnalysisResult:
        parts = [finding.description]

        if finding.mitre_technique:
            parts.append(
                f"This maps to MITRE ATT&CK technique {finding.mitre_technique}"
                + (f" under the {finding.mitre_tactic} tactic." if finding.mitre_tactic else ".")
            )

        if finding.asset_path:
            parts.append(f"Affected asset: {finding.asset_path}")

        if finding.confidence_score < 0.7:
            parts.append(
                f"Detection confidence is {finding.confidence_score:.0%}, so corroborate "
                f"this against other signals before treating it as confirmed."
            )

        root_cause = (
            f"A {finding.finding_type.replace('_', ' ')} condition was detected on the "
            f"monitored host. The evidence recorded with this finding identifies the "
            f"specific artifact involved."
        )

        impact_by_severity = {
            "critical": (
                "Immediate risk of system compromise or data loss. This warrants "
                "containment ahead of routine work."
            ),
            "high": "Significant exposure that should be remediated within the current shift.",
            "medium": "Moderate exposure that should be scheduled into the current cycle.",
            "low": "Limited exposure; address as part of routine hardening.",
            "informational": "No direct exposure; recorded for visibility.",
        }

        return AnalysisResult(
            explanation="\n\n".join(parts),
            root_cause=root_cause,
            attack_chain=(
                f"{finding.mitre_tactic} → {finding.mitre_technique}"
                if finding.mitre_tactic and finding.mitre_technique
                else None
            ),
            business_impact=impact_by_severity.get(finding.severity, "Impact not classified."),
            model_used=DETERMINISTIC_MODEL,
            llm_used=False,
        )

    @staticmethod
    def _deterministic_recommendation(finding: Finding) -> RecommendationResult:
        playbook = _REMEDIATION_PLAYBOOK.get(finding.finding_type, _DEFAULT_PLAYBOOK)

        return RecommendationResult(
            summary=playbook["summary"],
            steps=list(playbook["steps"]),
            risk_assessment=(
                f"This finding is rated {finding.severity} with "
                f"{finding.confidence_score:.0%} detection confidence."
            ),
            impact_analysis=(
                "Remediation affects only the identified artifact. Confirm the asset is "
                "not required by a running business process before acting, since "
                "terminating a process or quarantining a file interrupts anything "
                "depending on it."
            ),
            rollback_plan=playbook["rollback"],
            effort_estimate=playbook["effort"],
            llm_used=False,
        )

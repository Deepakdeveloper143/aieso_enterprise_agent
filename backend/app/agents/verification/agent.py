from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# Quality gates upstream findings must clear before they are trusted downstream.
_MIN_CONFIDENCE = 0.5
_REQUIRED_FIELDS = ("finding_type", "severity", "title")
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "informational"}


class VerificationAgent(BaseAgent):
    """
    The last gate in an A2A chain: it validates what other agents produced
    before that output is trusted to drive a risk score or a recommendation.

    This is the concrete form of the principle that *agents must not blindly
    trust other agents*. The security, vulnerability, and threat-intelligence
    agents each hand their findings forward; this one checks that each finding
    is well-formed, carries a recognized severity, and meets a confidence floor
    — and reports the ones that do not, rather than letting a malformed or
    low-confidence finding pass silently into a decision a human will act on.

    It reads no host and calls no model. It reasons only over the findings
    handed to it in the task payload, which is exactly what makes it safe to
    place at the end of a chain: it cannot introduce a new claim, only vouch
    for or reject existing ones.

    Payload:
      payload["findings"] — a list of finding dicts from upstream agents.
    """

    agent_type = "verification"
    version = "1.0.0"
    capabilities = [
        "findings.validate",
        "quality.gate",
        "confidence.check",
    ]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        candidates = task.payload.get("findings")
        if not isinstance(candidates, list):
            candidates = []

        accepted = 0
        rejected: list[dict[str, Any]] = []

        for raw in candidates:
            if not isinstance(raw, dict):
                rejected.append({"reason": "not an object", "value": str(raw)[:80]})
                continue
            problem = _validate(raw)
            if problem is None:
                accepted += 1
            else:
                rejected.append({"reason": problem, "title": str(raw.get("title", ""))[:80]})

        if rejected:
            yield AgentFinding(
                finding_type="verification",
                # A finding that failed verification is more concerning than a
                # low one, because something downstream may already have trusted
                # it — hence medium even when the rejects were individually low.
                severity="medium",
                title=f"{len(rejected)} upstream finding(s) failed verification",
                description=(
                    f"Of {len(candidates)} finding(s) presented, {accepted} passed the "
                    f"quality gate and {len(rejected)} did not:\n\n"
                    + "\n".join(
                        f"  • {item.get('title') or item.get('value', '?')} — {item['reason']}"
                        for item in rejected[:15]
                    )
                    + "\n\nA finding that fails verification should not drive a risk "
                    "score or a recommendation until the agent that produced it is "
                    "corrected. This is the gate that keeps a malformed or "
                    "low-confidence result from reaching a human as if it were sound."
                ),
                raw_data={"accepted": accepted, "rejected": rejected[:30]},
                asset_path="Verification\\quality_gate",
                confidence_score=1.0,
                tags=["verification", "quality_gate"],
            )

        yield AgentFinding(
            finding_type="verification",
            severity="informational",
            title=f"Verification: {accepted}/{len(candidates)} finding(s) passed",
            description=(
                f"{accepted} of {len(candidates)} upstream finding(s) cleared the "
                f"quality gate — recognized severity, required fields present, and "
                f"confidence at or above {_MIN_CONFIDENCE}. The verified set is safe "
                f"to carry forward into correlation, risk, and recommendation."
            ),
            raw_data={"accepted": accepted, "presented": len(candidates)},
            asset_path="Verification\\summary",
            confidence_score=1.0,
            tags=["verification", "summary"],
        )

    async def health_check(self) -> dict[str, Any]:
        return {
            "healthy": True,
            "reads_host": False,
            "detects": False,
            "scope": (
                "validates findings produced by other agents against quality "
                "gates; it introduces no new claim, only vouches for or rejects "
                "existing ones"
            ),
        }


def _validate(finding: dict[str, Any]) -> str | None:
    """Return the reason a finding fails the gate, or None if it passes."""
    for field in _REQUIRED_FIELDS:
        value = finding.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"missing or empty {field!r}"

    severity = str(finding.get("severity", "")).lower()
    if severity not in _VALID_SEVERITIES:
        return f"unrecognized severity {severity!r}"

    confidence = finding.get("confidence_score", 1.0)
    try:
        if float(confidence) < _MIN_CONFIDENCE:
            return f"confidence {confidence} below the {_MIN_CONFIDENCE} floor"
    except (TypeError, ValueError):
        return f"non-numeric confidence {confidence!r}"

    return None

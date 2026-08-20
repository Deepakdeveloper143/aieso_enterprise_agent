from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Compliance control definitions.
#
# Each control states what must be true, how to check it, and — crucially —
# which framework clauses it maps to. Auditors do not ask "is Defender on";
# they ask "show me evidence for CIS 8.1 / ISO A.12.2.1", and a control that
# cannot answer in those terms produces work rather than saving it.
#
# One control maps to several frameworks on purpose. The underlying technical
# requirement is usually identical across CIS, ISO 27001, and NIST CSF; keeping
# a separate control per framework would mean checking the same setting three
# times and maintaining three copies of the same logic.
# ----------------------------------------------------------------------


class ControlStatus(str, Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIAL = "partial"
    NOT_APPLICABLE = "not_applicable"
    # Distinct from non-compliant, and the distinction matters: "we could not
    # determine this" is an evidence gap for an auditor to chase, while
    # "this is wrong" is a finding to remediate. Collapsing them either
    # overstates compliance or manufactures failures from missing telemetry.
    NOT_ASSESSED = "not_assessed"


class Framework(str, Enum):
    CIS_WINDOWS = "CIS Microsoft Windows Benchmark"
    ISO_27001 = "ISO/IEC 27001:2022"
    NIST_CSF = "NIST Cybersecurity Framework 2.0"
    SOC2 = "SOC 2 Trust Services Criteria"
    PCI_DSS = "PCI DSS 4.0"
    HIPAA = "HIPAA Security Rule"
    GDPR = "GDPR"


@dataclass(frozen=True)
class FrameworkMapping:
    """Where one control lands in a published framework."""

    framework: Framework
    clause: str
    title: str


@dataclass
class ControlResult:
    """The outcome of evaluating one control on one endpoint."""

    control_id: str
    status: ControlStatus
    # What was actually observed. An assessment without evidence is an
    # assertion, and an auditor cannot accept an assertion.
    evidence: list[str] = field(default_factory=list)
    # Why it failed, in terms an operator can act on.
    reason: Optional[str] = None
    observed: dict[str, Any] = field(default_factory=dict)

    @property
    def is_failure(self) -> bool:
        return self.status in (ControlStatus.NON_COMPLIANT, ControlStatus.PARTIAL)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "status": self.status.value,
            "evidence": list(self.evidence),
            "reason": self.reason,
            "observed": self.observed,
        }


# The evaluator receives collected host state and returns a result. Host state
# is gathered once for the whole assessment rather than per control, so
# thirty controls do not become thirty PowerShell invocations.
Evaluator = Callable[[dict[str, Any]], ControlResult]


@dataclass(frozen=True)
class Control:
    """One checkable requirement."""

    control_id: str
    title: str
    description: str
    # What breaks if this is not met. Written for the person deciding whether
    # to prioritize it, not for the person who already agrees it matters.
    rationale: str
    remediation: str
    severity: str  # critical | high | medium | low
    mappings: tuple[FrameworkMapping, ...]
    evaluator: Evaluator
    # Controls that depend on host data AI-ESO cannot collect on every platform
    # are skipped rather than failed — see ControlStatus.NOT_ASSESSED.
    requires: tuple[str, ...] = ()

    def frameworks(self) -> tuple[Framework, ...]:
        return tuple(dict.fromkeys(m.framework for m in self.mappings))

    def clauses_for(self, framework: Framework) -> tuple[str, ...]:
        return tuple(m.clause for m in self.mappings if m.framework is framework)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "description": self.description,
            "rationale": self.rationale,
            "remediation": self.remediation,
            "severity": self.severity,
            "mappings": [
                {
                    "framework": m.framework.value,
                    "clause": m.clause,
                    "title": m.title,
                }
                for m in self.mappings
            ],
        }


# ----------------------------------------------------------------------
# Evaluator helpers
# ----------------------------------------------------------------------

def _missing(control_id: str, what: str) -> ControlResult:
    """
    A control that could not be evaluated.

    Deliberately NOT_ASSESSED rather than NON_COMPLIANT. Absent telemetry is
    not evidence of a misconfiguration, and reporting it as one would both
    manufacture findings and — worse — train people to dismiss real failures in
    the same report as "probably just the collector again".
    """
    return ControlResult(
        control_id=control_id,
        status=ControlStatus.NOT_ASSESSED,
        reason=f"Could not evaluate: {what} was not available from this host.",
    )


def _boolean_control(
    control_id: str,
    state_key: str,
    field_name: str,
    expected: bool,
    describe_pass: str,
    describe_fail: str,
) -> Evaluator:
    """Build an evaluator for a single boolean setting."""

    def evaluate(state: dict[str, Any]) -> ControlResult:
        section = state.get(state_key)
        if not isinstance(section, dict):
            return _missing(control_id, state_key.replace("_", " "))

        value = section.get(field_name)
        if value is None:
            return _missing(control_id, f"{field_name} on this host")

        observed = bool(value)
        compliant = observed is expected
        return ControlResult(
            control_id=control_id,
            status=ControlStatus.COMPLIANT if compliant else ControlStatus.NON_COMPLIANT,
            evidence=[f"{field_name} = {observed}"],
            reason=None if compliant else describe_fail,
            observed={field_name: observed},
        )

    return evaluate


__all__ = [
    "Control",
    "ControlResult",
    "ControlStatus",
    "Evaluator",
    "Framework",
    "FrameworkMapping",
    "_boolean_control",
    "_missing",
]

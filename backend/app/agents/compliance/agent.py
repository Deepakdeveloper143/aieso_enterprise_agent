from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Optional

from app.agents.compliance.baseline import (
    BASELINE,
    controls_for,
    describe_coverage,
    supported_frameworks,
)
from app.agents.compliance.controls import (
    Control,
    ControlResult,
    ControlStatus,
    Framework,
)
from app.agents.compliance.windows_commands import (
    PS_ACCOUNT_POLICY,
    PS_BITLOCKER_VOLUMES,
    PS_UPDATE_STATUS,
)
from app.agents.quantum.windows_commands import PS_SCHANNEL_PROTOCOLS
from app.agents.windows_api import (
    PS_DEFENDER_EXCLUSIONS,
    PS_DEFENDER_STATUS,
    PS_FIREWALL_PROFILES,
    PSCommand,
    WindowsAPI,
    get_windows_api,
)
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# What each control needs, collected once for the whole assessment. Collecting
# per control would turn nine controls into nine PowerShell invocations, each
# costing a process spawn — and several of them read the same command anyway.
_COLLECTION: tuple[tuple[str, PSCommand], tuple[str, PSCommand], ...] = (  # type: ignore[assignment]
    ("defender", PS_DEFENDER_STATUS),
    ("defender_exclusions", PS_DEFENDER_EXCLUSIONS),
    ("firewall_profiles", PS_FIREWALL_PROFILES),
    ("schannel_protocols", PS_SCHANNEL_PROTOCOLS),
    ("bitlocker_volumes", PS_BITLOCKER_VOLUMES),
    ("account_policy", PS_ACCOUNT_POLICY),
    ("update_status", PS_UPDATE_STATUS),
)

_STATUS_SEVERITY: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}


class ComplianceAgent(BaseAgent):
    """
    Assesses the endpoint against configuration baselines.

    Read-only, like every scanning agent: it reports which controls the host
    fails and what would fix them. Applying the fix is a system change and goes
    through the approval workflow.

    Two design choices worth stating.

    *Host state is collected once, then every control is evaluated against that
    snapshot.* Controls are pure functions over collected state, which makes
    them individually testable without a Windows host and keeps the assessment
    internally consistent — a snapshot cannot show the firewall enabled for one
    control and disabled for the next.

    *A control that cannot be evaluated is reported as `not_assessed`, never as
    a failure.* Absent telemetry is not evidence of a misconfiguration.
    Reporting it as one both manufactures findings and — worse — trains people
    to dismiss the genuine failures beside them as collector noise.

    Payload:
      payload["framework"]  — restrict to controls mapping to one framework
      payload["controls"]   — restrict to specific control ids
    """

    agent_type = "compliance"
    version = "1.0.0"
    capabilities = [
        "cis_benchmark",
        "iso_27001_evidence",
        "nist_csf_evidence",
        "pci_dss_evidence",
        "configuration_baseline",
        "gap_analysis",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        self._windows_api = windows_api or get_windows_api()

    # ------------------------------------------------------------------

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        controls = self._select_controls(task.payload)
        if not controls:
            logger.info("ComplianceAgent: no controls selected; nothing to assess.")
            return

        if not self._windows_api.available:
            # Every control reads Windows-specific state. Yielding nothing is
            # correct: an assessment that reported failures it could not
            # observe would be worse than no assessment.
            logger.info(
                "ComplianceAgent: Windows API unavailable; skipping %d control(s).",
                len(controls),
            )
            return

        state = await self._collect(controls)

        assessed = 0
        for control in controls:
            result = self._evaluate(control, state)
            assessed += 1
            if result.status is ControlStatus.COMPLIANT:
                continue
            finding = self._to_finding(control, result)
            if finding is not None:
                yield finding

        logger.info("ComplianceAgent assessed %d control(s).", assessed)

    # ------------------------------------------------------------------

    def _select_controls(self, payload: dict[str, Any]) -> list[Control]:
        requested_ids = payload.get("controls")
        if isinstance(requested_ids, (list, tuple)) and requested_ids:
            wanted = {str(value).upper() for value in requested_ids}
            selected = [c for c in BASELINE if c.control_id.upper() in wanted]
            unknown = wanted - {c.control_id.upper() for c in BASELINE}
            if unknown:
                logger.warning(
                    "Ignoring unknown compliance control id(s): %s",
                    ", ".join(sorted(unknown)),
                )
            return selected

        requested_framework = payload.get("framework")
        if requested_framework:
            framework = self._parse_framework(str(requested_framework))
            if framework is None:
                logger.warning(
                    "Unknown compliance framework %r; assessing the full baseline.",
                    requested_framework,
                )
                return list(BASELINE)
            return list(controls_for(framework))

        return list(BASELINE)

    @staticmethod
    def _parse_framework(value: str) -> Optional[Framework]:
        """
        Resolve a framework by value or by a loose name.

        Callers write "cis" or "iso27001" far more often than the full
        published title, and rejecting those would make the filter unusable
        from a console.
        """
        candidate = value.strip().lower().replace(" ", "").replace("-", "").replace("/", "")
        for framework in Framework:
            normalized = (
                framework.value.lower().replace(" ", "").replace("-", "").replace("/", "")
            )
            if candidate == normalized or candidate in normalized:
                return framework
        aliases = {
            "cis": Framework.CIS_WINDOWS,
            "iso": Framework.ISO_27001,
            "iso27001": Framework.ISO_27001,
            "nist": Framework.NIST_CSF,
            "nistcsf": Framework.NIST_CSF,
            "soc2": Framework.SOC2,
            "pci": Framework.PCI_DSS,
            "pcidss": Framework.PCI_DSS,
            "hipaa": Framework.HIPAA,
            "gdpr": Framework.GDPR,
        }
        return aliases.get(candidate)

    async def _collect(self, controls: list[Control]) -> dict[str, Any]:
        """
        Gather host state once.

        A command that fails leaves its key absent rather than raising, so one
        unavailable cmdlet costs the controls that depend on it — which then
        report `not_assessed` — instead of the whole assessment.
        """
        state: dict[str, Any] = {}
        for key, command in _COLLECTION:
            try:
                result = await self._windows_api.run_powershell(command)
            except Exception as exc:
                logger.warning(
                    "Compliance collection step %r failed: %s", command.name, exc
                )
                continue
            if result is None:
                logger.debug("Compliance collection step %r returned nothing.", command.name)
                continue
            state[key] = self._normalize(key, result)
        return state

    @staticmethod
    def _normalize(key: str, result: Any) -> Any:
        """
        Reconcile PowerShell's single-item shape with what evaluators expect.

        `ConvertTo-Json` emits a bare object rather than a one-element array
        when a command returns exactly one item. An evaluator written for a
        list would silently see nothing — which reads as "no volumes are
        encrypted" rather than "one volume, and it is fine".
        """
        list_valued = {
            "firewall_profiles",
            "schannel_protocols",
            "bitlocker_volumes",
        }
        if key in list_valued:
            if isinstance(result, dict):
                return [result]
            return result if isinstance(result, list) else []

        # Conversely, Get-MpPreference-style commands are sometimes wrapped in
        # a single-element list by the same conversion.
        if isinstance(result, list):
            return result[0] if len(result) == 1 and isinstance(result[0], dict) else {}
        return result

    @staticmethod
    def _evaluate(control: Control, state: dict[str, Any]) -> ControlResult:
        """
        Run one control's evaluator, converting a crash into `not_assessed`.

        An evaluator that raises is a bug in this codebase, not a finding about
        the customer's endpoint — so it must not be reported as a compliance
        failure on their report.
        """
        try:
            return control.evaluator(state)
        except Exception as exc:
            logger.error(
                "Compliance control %s raised during evaluation: %s",
                control.control_id,
                exc,
                exc_info=True,
            )
            return ControlResult(
                control_id=control.control_id,
                status=ControlStatus.NOT_ASSESSED,
                reason="This control could not be evaluated because of an internal error.",
            )

    @staticmethod
    def _to_finding(control: Control, result: ControlResult) -> Optional[AgentFinding]:
        """Turn a failed or unassessed control into a finding."""
        if result.status is ControlStatus.NOT_APPLICABLE:
            return None

        if result.status is ControlStatus.NOT_ASSESSED:
            # Surfaced, but at informational severity: an evidence gap is real
            # work for an assessor and should not vanish, while treating it
            # with the urgency of a breach would bury the actual breaches.
            return AgentFinding(
                finding_type="compliance_gap",
                severity="informational",
                title=f"Control not assessed: {control.title}",
                description=(
                    f"{control.description}\n\n"
                    f"{result.reason or 'The required host state was unavailable.'}\n\n"
                    "This is an evidence gap rather than a detected failure — the "
                    "control may well be satisfied. Confirm it by another means "
                    "before signing off on the framework clauses below."
                ),
                raw_data={
                    "control": control.to_dict(),
                    "result": result.to_dict(),
                    "is_evidence_gap": True,
                },
                asset_path=f"Compliance\\{control.control_id}",
                confidence_score=0.5,
                tags=["compliance", "evidence_gap", control.control_id.lower()],
            )

        severity = _STATUS_SEVERITY.get(control.severity, "medium")
        if result.status is ControlStatus.PARTIAL:
            # Partial is drifting, not breached. Reporting it at full severity
            # would put a host that is slightly stale next to one with no
            # protection at all.
            severity = {"critical": "high", "high": "medium"}.get(severity, "low")

        clauses = ", ".join(
            f"{mapping.framework.value} {mapping.clause}" for mapping in control.mappings
        )

        return AgentFinding(
            finding_type="compliance_gap",
            severity=severity,
            title=f"{control.title} — {result.status.value.replace('_', ' ')}",
            description=(
                f"{control.description}\n\n"
                f"**Observed:** {result.reason or 'The control requirement is not met.'}\n\n"
                f"**Why this matters:** {control.rationale}\n\n"
                f"**Remediation:** {control.remediation}\n\n"
                f"**Framework clauses:** {clauses}"
            ),
            raw_data={
                "control": control.to_dict(),
                "result": result.to_dict(),
                "frameworks": [f.value for f in control.frameworks()],
            },
            asset_path=f"Compliance\\{control.control_id}",
            confidence_score=1.0,
            tags=[
                "compliance",
                control.control_id.lower(),
                *(f.name.lower() for f in control.frameworks()),
            ],
        )

    # ------------------------------------------------------------------

    async def health_check(self) -> dict[str, Any]:
        windows_available = self._windows_api.available
        return {
            # Reports healthy off-Windows: the agent works, it simply has
            # nothing it can assess, and marking it unhealthy would take it out
            # of the registry for a platform condition rather than a fault.
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "windows_api_available": windows_available,
            "controls": len(BASELINE),
            "frameworks": [f.value for f in supported_frameworks()],
            "coverage": [
                describe_coverage(framework) for framework in supported_frameworks()
            ],
            "degraded": not windows_available,
            "degraded_reason": (
                None
                if windows_available
                else "Every control reads Windows-specific state; none can be assessed here."
            ),
            "metrics": self._metrics.to_dict(),
        }

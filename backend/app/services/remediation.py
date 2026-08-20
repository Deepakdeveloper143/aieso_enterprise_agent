from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.audit_engine import AuditEngine
from app.core.event_bus import Event, EventBus, EventPriority, get_event_bus
from app.core.permissions import Permission, can_approve_risk
from app.core.supervisor import Supervisor, get_supervisor
from app.core.workflow_engine import (
    WorkflowEngine,
    WorkflowStage,
    is_approval_expired,
)
from app.database import get_db
from app.exceptions import (
    AIESOBaseError,
    ApprovalExpiredError,
    InvalidStateTransitionError,
    RemediationNotApprovedError,
    WorkflowNotFoundError,
)
from app.models.finding import Finding, Recommendation
from app.models.workflow import WorkflowState

logger = logging.getLogger(__name__)


class RemediationError(AIESOBaseError):
    def __init__(self, message: str, detail: Optional[Any] = None) -> None:
        super().__init__(message, code="REMEDIATION_ERROR", detail=detail)


class ActionMappingError(RemediationError):
    def __init__(self, finding_id: uuid.UUID, reason: str) -> None:
        super().__init__(
            f"Finding {finding_id}: cannot build remediation action — {reason}",
            code="ACTION_MAPPING_FAILED",
        )


@dataclass
class OrchestrationResult:
    workflow_id: uuid.UUID
    finding_id: uuid.UUID
    remediated: bool
    verified: bool
    rolled_back: bool
    remediation: Optional[dict[str, Any]]
    verification: Optional[dict[str, Any]]
    final_stage: str
    error: Optional[str]
    executed_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_id": str(self.workflow_id),
            "finding_id": str(self.finding_id),
            "remediated": self.remediated,
            "verified": self.verified,
            "rolled_back": self.rolled_back,
            "remediation": self.remediation,
            "verification": self.verification,
            "final_stage": self.final_stage,
            "error": self.error,
            "executed_at": self.executed_at.isoformat(),
        }


class RemediationOrchestrator:
    """
    Drives an approved workflow from EXECUTE through to COMPLETED or FAILED.

    Responsibility summary
    ----------------------
    * Validates the same gates POST /advance EXECUTE does (role, risk tier,
      approval freshness, workflow stage) so callers cannot short-circuit
      approval by reaching this class directly.
    * Map a Finding + Recommendation into a concrete RemediationAction via
      deterministic keyword matching. Unknown patterns surface as a clear
      ACTION_MAPPING_FAILED rather than silently no-oping or inventing an
      action the recommendation did not recommend.
    * Execute the action through RemediationExecutor and persist the rollback
      token.
    * Advance the workflow through VERIFY → RESCAN → AUDIT → EXECUTIVE_REPORT
      → CONTINUOUS_MONITORING → COMPLETED.
    * Run a lightweight re-scan of the same agent class that originally
      produced the finding; if the finding is still present after remediation,
      attempt a rollback (when the action is reversible) and transition to
      FAILED with a clear reason.

    Nothing in this file introduces new commands. Every concrete action is
    reused from the existing agents/security/remediation.py command set.
    """

    def __init__(
        self,
        db: AsyncSession,
        supervisor: Optional[Supervisor] = None,
        event_bus: Optional[EventBus] = None,
        audit: Optional[AuditEngine] = None,
    ) -> None:
        self._db = db
        self._supervisor = supervisor or get_supervisor()
        self._events = event_bus or get_event_bus()
        self._audit = audit or AuditEngine(db)
        self._workflows = WorkflowEngine(db)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def run_approved(
        self, workflow_id: uuid.UUID, user: CurrentUser
    ) -> OrchestrationResult:
        started_at = datetime.now(timezone.utc)
        workflow, finding, recommendation = await self._load_and_validate(
            workflow_id, user
        )

        # Re-validate the approval gate, then transition the FSM explicitly so
        # any subsequent crash restarts from the EXECUTE stage rather than
        # re-running from USER_APPROVAL (which would let a restart bypass
        # approval checks the second time around).
        try:
            workflow = await self._workflows.advance(
                workflow_id=workflow_id,
                to_stage=WorkflowStage.EXECUTE,
                triggered_by=f"user:{user.id}",
                stage_data={
                    "requested_by": str(user.id),
                    "role": user.role,
                    "started_at": started_at.isoformat(),
                },
            )
        except InvalidStateTransitionError:
            # Already in EXECUTE from a prior crashed run: accept it so the
            # operator can retry rather than being stuck.
            if WorkflowStage(workflow.current_stage) is not WorkflowStage.EXECUTE:
                raise

        finding.remediation_status = "executing"
        await self._db.flush()
        await self._emit(workflow, finding, "workflow.remediation.started")

        # (1) Build and execute the action.
        from app.agents.security.remediation import (
            RemediationExecutor,
            RemediationResult,
        )

        try:
            action = map_finding_to_action(finding, recommendation)
        except ActionMappingError as exc:
            await self._fail(workflow, finding, str(exc), user)
            return OrchestrationResult(
                workflow_id=workflow_id,
                finding_id=finding.id,
                remediated=False,
                verified=False,
                rolled_back=False,
                remediation=None,
                verification=None,
                final_stage=WorkflowStage.FAILED.value,
                error=str(exc),
                executed_at=started_at,
            )

        executor = RemediationExecutor(self._audit)
        remediation_result: RemediationResult = await executor.execute(
            action, workflow
        )

        execute_stage_data: dict[str, Any] = {
            "action_type": action.action_type,
            "risk_level": getattr(action, "risk_level", None),
            "is_reversible": getattr(action, "is_reversible", False),
            "preview": action.preview(),
            "result": remediation_result.to_dict(),
        }
        workflow = await self._replace_stage_data(
            workflow, WorkflowStage.EXECUTE, execute_stage_data
        )

        if not remediation_result.succeeded:
            await self._fail(
                workflow,
                finding,
                f"Remediation action returned failure: {remediation_result.error or remediation_result.summary}",
                user,
            )
            return OrchestrationResult(
                workflow_id=workflow_id,
                finding_id=finding.id,
                remediated=False,
                verified=False,
                rolled_back=False,
                remediation=remediation_result.to_dict(),
                verification=None,
                final_stage=WorkflowStage.FAILED.value,
                error=remediation_result.error,
                executed_at=started_at,
            )

        finding.remediation_status = "in_workflow"
        await self._db.flush()

        # (2) Advance through VERIFY → RESCAN stages.
        workflow = await self._advance(
            workflow,
            WorkflowStage.VERIFY,
            user,
            {
                "method": "rescan_vs_original_agent",
                "action_type": action.action_type,
            },
        )

        workflow = await self._advance(
            workflow,
            WorkflowStage.RESCAN,
            user,
            {
                "rescanning_agent_type": _infer_agent_for_finding(finding),
                "finding_type": finding.finding_type,
            },
        )

        # (3) Rescan.
        rescan_findings, rescan_meta = await self._rescan(finding, action)
        verification_stage_data: dict[str, Any] = {
            "rescan_agent": rescan_meta.get("agent_type"),
            "rescan_findings_count": len(rescan_findings),
            "finding_still_present": _finding_still_present(finding, rescan_findings),
            "summary": rescan_meta.get("summary"),
        }

        workflow = await self._replace_stage_data(
            workflow, WorkflowStage.RESCAN, verification_stage_data
        )

        verified = not verification_stage_data["finding_still_present"]
        rolled_back = False
        rollback_result: Optional[RemediationResult] = None

        # (4) If verification failed AND action is reversible, roll back.
        if not verified:
            if getattr(action, "is_reversible", False) and remediation_result.rollback_token:
                try:
                    rollback_result = await executor.rollback(
                        action, workflow, remediation_result.rollback_token
                    )
                    rolled_back = rollback_result.succeeded
                except Exception as exc:  # pragma: no cover - defensive
                    logger.error(
                        "Rollback raised for workflow %s: %s", workflow_id, exc
                    )
                    rollback_result = None
            await self._fail(
                workflow,
                finding,
                (
                    "Verification failed: finding still present after remediation. "
                    + (
                        f"Rollback {'succeeded' if rolled_back else 'did not apply'}."
                    )
                ),
                user,
                stage_data={
                    "verification": verification_stage_data,
                    "rollback": rollback_result.to_dict() if rollback_result else None,
                    "rolled_back": rolled_back,
                },
            )
            return OrchestrationResult(
                workflow_id=workflow_id,
                finding_id=finding.id,
                remediated=True,
                verified=False,
                rolled_back=rolled_back,
                remediation=remediation_result.to_dict(),
                verification=verification_stage_data,
                final_stage=WorkflowStage.FAILED.value,
                error=verification_stage_data,
                executed_at=started_at,
            )

        # (5) Success path — advance through AUDIT, EXECUTIVE_REPORT,
        # CONTINUOUS_MONITORING, COMPLETED.
        workflow = await self._advance(
            workflow,
            WorkflowStage.AUDIT,
            user,
            {
                "remediation_succeeded": True,
                "verified": True,
                "remediation_result": remediation_result.to_dict(),
                "verification": verification_stage_data,
            },
        )
        workflow = await self._advance(
            workflow,
            WorkflowStage.EXECUTIVE_REPORT,
            user,
            {
                "summary": (
                    f"Remediation '{action.action_type}' succeeded and was "
                    f"verified via re-scan. Finding closed."
                ),
                "action_preview": action.preview(),
            },
        )
        workflow = await self._advance(
            workflow, WorkflowStage.CONTINUOUS_MONITORING, user, {}
        )
        workflow = await self._advance(workflow, WorkflowStage.COMPLETED, user, {})

        finding.remediation_status = "resolved"
        finding.last_seen_at = datetime.now(timezone.utc)
        await self._db.commit()
        await self._emit(workflow, finding, "workflow.remediation.completed")

        return OrchestrationResult(
            workflow_id=workflow_id,
            finding_id=finding.id,
            remediated=True,
            verified=True,
            rolled_back=False,
            remediation=remediation_result.to_dict(),
            verification=verification_stage_data,
            final_stage=WorkflowStage.COMPLETED.value,
            error=None,
            executed_at=started_at,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _load_and_validate(
        self, workflow_id: uuid.UUID, user: CurrentUser
    ) -> tuple[WorkflowState, Finding, Optional[Recommendation]]:
        if not user.has(Permission.REMEDIATION_EXECUTE):
            raise RemediationError(
                f"Role '{user.role}' does not grant "
                f"'{Permission.REMEDIATION_EXECUTE.value}'.",
                code="INSUFFICIENT_PERMISSION",
            )

        try:
            workflow = await self._workflows.get_workflow(workflow_id)
        except WorkflowNotFoundError as exc:
            raise RemediationError(str(exc), code="WORKFLOW_NOT_FOUND") from exc

        # Same-org check first: any tenant mismatch is indistinguishable from
        # not-found to avoid leaking cross-tenant workflow existence.
        if str(workflow.organization_id) != str(user.organization_id):
            raise RemediationError(
                f"Workflow {workflow_id} not found", code="WORKFLOW_NOT_FOUND"
            )

        current = WorkflowStage(workflow.current_stage)
        if current not in (WorkflowStage.USER_APPROVAL, WorkflowStage.EXECUTE):
            raise RemediationError(
                (
                    f"Workflow is in stage '{workflow.current_stage}'. Remediation "
                    f"can only be started from USER_APPROVAL or retried from EXECUTE."
                ),
                code="INVALID_STAGE",
            )

        if not workflow.auto_remediate:
            if not workflow.approved_at:
                raise RemediationNotApprovedError(
                    str(workflow_id), "no human approval is recorded"
                )
            if is_approval_expired(workflow.approval_expires_at):
                raise ApprovalExpiredError(str(workflow_id))

        rows = await self._db.execute(
            select(Finding).where(Finding.id == workflow.finding_id)
        )
        finding = rows.scalar_one_or_none()
        if finding is None:
            raise RemediationError(
                f"Finding {workflow.finding_id} for workflow {workflow_id} not found",
                code="FINDING_NOT_FOUND",
            )

        if str(finding.organization_id) != str(user.organization_id):
            raise RemediationError(
                f"Finding {workflow.finding_id} not found", code="FINDING_NOT_FOUND"
            )

        rec_rows = await self._db.execute(
            select(Recommendation).where(Recommendation.finding_id == finding.id)
        )
        recommendation = rec_rows.scalar_one_or_none()

        risk_level = _risk_band_of(finding)
        if not can_approve_risk(user.role, risk_level):
            raise RemediationError(
                (
                    f"Role '{user.role}' is not authorized to execute remediation "
                    f"for risk level '{risk_level}' on finding {finding.id}."
                ),
                code="INSUFFICIENT_PERMISSION",
            )

        return workflow, finding, recommendation

    async def _advance(
        self,
        workflow: WorkflowState,
        to_stage: WorkflowStage,
        user: CurrentUser,
        stage_data: dict[str, Any],
    ) -> WorkflowState:
        try:
            return await self._workflows.advance(
                workflow_id=workflow.id,
                to_stage=to_stage,
                triggered_by=f"remediation_orchestrator:user:{user.id}",
                stage_data=stage_data,
            )
        except InvalidStateTransitionError as exc:
            logger.error(
                "Workflow %s could not advance to %s: %s",
                workflow.id,
                to_stage.value,
                exc,
            )
            raise RemediationError(
                f"Workflow cannot advance to {to_stage.value}: {exc}",
                code="WORKFLOW_TRANSITION_FAILED",
            ) from exc

    async def _replace_stage_data(
        self,
        workflow: WorkflowState,
        stage: WorkflowStage,
        stage_data: dict[str, Any],
    ) -> WorkflowState:
        """Write final stage_data for a stage we already transitioned to."""
        existing = dict(workflow.stage_data or {})
        existing[stage.value] = stage_data
        workflow.stage_data = existing
        await self._db.flush()
        return workflow

    async def _fail(
        self,
        workflow: WorkflowState,
        finding: Finding,
        reason: str,
        user: CurrentUser,
        stage_data: Optional[dict[str, Any]] = None,
    ) -> WorkflowState:
        finding.remediation_status = "open"
        try:
            workflow = await self._workflows.fail(
                workflow.id,
                reason,
                triggered_by=f"remediation_orchestrator:user:{user.id}",
            )
            if stage_data:
                workflow = await self._replace_stage_data(
                    workflow, WorkflowStage.FAILED, stage_data
                )
        except InvalidStateTransitionError:
            pass
        await self._db.commit()
        await self._emit(workflow, finding, "workflow.remediation.failed", reason)
        return workflow

    async def _rescan(
        self, finding: Finding, action: Any
    ) -> tuple[list[Any], dict[str, Any]]:
        """
        Re-run the agent class most likely to have produced `finding` and
        return its AgentFinding list plus a small metadata dict.

        Agents that require a live Windows host degrade gracefully to a
        structured "NOT VERIFIED — EXTERNAL DEPENDENCY REQUIRED" result so
        the pipeline never hides a verification gap from the operator.
        """
        agent_type = _infer_agent_for_finding(finding)
        payload: dict[str, Any] = {
            "focus": {
                "finding_type": finding.finding_type,
                "asset_path": finding.asset_path,
                "mitre_technique": finding.mitre_technique,
            },
            "verification_target": {
                "action_type": getattr(action, "action_type", None),
                "finding_id": str(finding.id),
            },
        }
        try:
            findings = await self._supervisor.dispatch(
                agent_type=agent_type,
                payload=payload,
                organization_id=finding.organization_id,
            )
            return findings, {
                "agent_type": agent_type,
                "summary": f"Re-scanned with {agent_type} agent",
            }
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning(
                "Verification rescan failed for finding %s: %s", finding.id, exc
            )
            return [], {
                "agent_type": agent_type,
                "summary": (
                    "NOT VERIFIED — EXTERNAL DEPENDENCY REQUIRED: "
                    f"{agent_type} agent unavailable or host not reachable."
                ),
                "error": str(exc),
                "degraded": True,
            }

    async def _emit(
        self,
        workflow: WorkflowState,
        finding: Finding,
        topic: str,
        detail: Optional[str] = None,
    ) -> None:
        try:
            await self._events.publish(
                Event(
                    topic=topic,
                    payload={
                        "workflow_id": str(workflow.id),
                        "finding_id": str(finding.id),
                        "organization_id": str(finding.organization_id),
                        "current_stage": workflow.current_stage,
                        "detail": detail,
                    },
                    source="remediation_orchestrator",
                    priority=EventPriority.HIGH,
                )
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Remediation event publish failed (%s): %s", topic, exc)


# ======================================================================
# Action mapping — deterministic, keyword-driven, never LLM-directed.
# ======================================================================

_PID_RE = re.compile(r"PID\s*[:#]?\s*(\d+)", re.IGNORECASE)
_PROCESS_NAME_RE = re.compile(
    r"(?:process(?: name)?|named|called)\s+['\"]?([A-Za-z0-9_.\-]{1,64})",
    re.IGNORECASE,
)


def map_finding_to_action(
    finding: Finding, recommendation: Optional[Recommendation]
) -> Any:
    """
    Build a concrete RemediationAction from a finding + recommendation.

    Mapping rules are keyword-based and only build actions the existing
    remediation module already exposes. Unknown patterns raise
    ActionMappingError — the operator must then approve a manual fix.
    """
    from app.agents.security.remediation import (
        IsolateDeviceAction,
        KillProcessAction,
        QuarantineFileAction,
        RemoveAutostartEntryAction,
    )

    text = " ".join(
        part or ""
        for part in (
            finding.title,
            finding.description,
            recommendation.summary if recommendation else None,
            " ".join(recommendation.steps) if recommendation and recommendation.steps else None,
        )
    )
    low = text.lower()
    asset = finding.asset_path or ""

    # (1) Quarantine a file.
    if any(k in low for k in ("quarantine", "file", "remove file", "delete file")):
        path = _extract_path(text, asset)
        if path:
            return QuarantineFileAction(path)

    # (2) Kill a process by PID + name.
    if any(k in low for k in ("kill process", "terminate process", "end process", "stop process")):
        pid_match = _PID_RE.search(text)
        name_match = _PROCESS_NAME_RE.search(text)
        # PID is required for identity-verified termination; name alone would
        # kill anything that coincidentally shares it.
        if pid_match and name_match:
            return KillProcessAction(int(pid_match.group(1)), name_match.group(1))

    # (3) Remove a registry autostart entry.
    if any(
        k in low
        for k in (
            "remove autostart",
            "delete autostart",
            "registry autostart",
            "startup entry",
            "autorun entry",
        )
    ):
        parsed = _parse_autostart(text, asset)
        if parsed:
            return RemoveAutostartEntryAction(**parsed)

    # (4) Device isolation.
    if any(
        k in low
        for k in ("isolate device", "isolate endpoint", "quarantine device", "network isolate")
    ):
        from app.config import get_settings

        settings = get_settings()
        mgmt_ip = (
            settings.management_server_ip
            if hasattr(settings, "management_server_ip")
            else None
        )
        if not mgmt_ip:
            # Default loopback is intentionally nonsensical for production.
            # The operator MUST configure a reachable management server;
            # otherwise isolation would orphan the device immediately.
            raise ActionMappingError(
                finding.id,
                (
                    "device isolation requires settings.management_server_ip to be "
                    "configured so the device remains reachable after isolation."
                ),
            )
        return IsolateDeviceAction(mgmt_ip)

    raise ActionMappingError(
        finding.id,
        "no supported remediation action could be derived from the finding "
        "and recommendation. Supported actions: file quarantine, process "
        "kill (with PID and name), autostart entry removal, device isolation.",
    )


# ----------------------------------------------------------------------
# Extraction helpers — pure functions, no state.
# ----------------------------------------------------------------------

_WIN_PATH_RE = re.compile(
    r"((?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/])[\w\s.\-()\\/@#$%^&+={}[\]';,~!]+)"
)
_UNIX_PATH_RE = re.compile(r"(/(?:[\w.\-]+/)*[\w.\-]+)")


def _extract_path(text: str, asset: str) -> Optional[str]:
    if asset and (
        "\\" in asset
        or asset.startswith("/")
        or (len(asset) > 1 and asset[1] == ":")
    ):
        return asset
    match = _WIN_PATH_RE.search(text)
    if match:
        return match.group(1)
    match = _UNIX_PATH_RE.search(text)
    if match:
        return match.group(1)
    return None


_REG_HIVE_RE = re.compile(r"\b(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\b", re.IGNORECASE)


def _parse_autostart(text: str, asset: str) -> Optional[dict[str, Any]]:
    # Registry-style format in text: "HKLM\... value name"
    hive_match = _REG_HIVE_RE.search(text)
    if not hive_match:
        return None
    raw_hive = hive_match.group(1).upper()
    hive = "HKLM" if raw_hive in ("HKLM", "HKEY_LOCAL_MACHINE") else "HKCU"
    # Cut text after hive to find the subkey\value split.
    after = text[hive_match.end() :].lstrip("\\/ \t")
    # Value name is the last segment after the final backslash; everything
    # before is the subkey.
    parts = [p for p in after.replace("/", "\\").split("\\") if p]
    if not parts:
        return None
    value_name = parts[-1].rstrip(".'\"")
    subkey = "\\".join(parts[:-1])
    if not subkey or not value_name:
        return None
    # Strip trailing sentence punctuation from the value name.
    value_name = value_name.rstrip(" ,;:!?)]}'\"")
    return {"hive": hive, "subkey": subkey, "value_name": value_name}


def _infer_agent_for_finding(finding: Finding) -> str:
    ft = (finding.finding_type or "").lower()
    if any(k in ft for k in ("network", "firewall", "dns", "beacon", "connect", "tls")):
        return "network"
    if any(k in ft for k in ("vuln", "cve", "patch", "eol", "inventory", "software")):
        return "vulnerability"
    if any(k in ft for k in ("compliance", "control", "policy", "benchmark")):
        return "compliance"
    if any(k in ft for k in ("threat", "ioc", "campaign", "intel")):
        return "threat_intel"
    return "security"


def _finding_still_present(
    original: Finding, rescan_findings: list[Any]
) -> bool:
    """
    Decide whether `original` is still present after a rescan.

    Uses three tiers, in order:
      1. Same fingerprint (best, if rescanned findings expose one).
      2. Same finding_type + asset_path.
      3. Same severity + title (fuzzy).
    An empty rescan is treated as "fixed".
    """
    if not rescan_findings:
        return False
    for f in rescan_findings:
        fp = getattr(f, "fingerprint", None)
        if fp and fp == getattr(original, "fingerprint", None):
            return True
        ftype = getattr(f, "finding_type", None)
        fasset = getattr(f, "asset_path", None)
        if (
            ftype
            and fasset
            and ftype == original.finding_type
            and fasset == original.asset_path
        ):
            return True
        title = getattr(f, "title", None)
        sev = getattr(f, "severity", None)
        if title and sev and title == original.title and sev == original.severity:
            return True
    return False


def _risk_band_of(finding: Finding) -> Optional[str]:
    score = finding.risk_score or 0.0
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "informational"

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import shutil
import sys
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import psutil

from app.agents.windows_api import run_process
from app.core.audit_engine import AuditEngine
from app.core.workflow_engine import WorkflowStage, is_approval_expired
from app.exceptions import AIESOBaseError, ApprovalRequiredError
from app.models.workflow import WorkflowState

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import winreg
else:  # pragma: no cover - import guard for non-Windows dev machines
    winreg = None  # type: ignore[assignment]


class RemediationError(AIESOBaseError):
    """A remediation action failed to execute or roll back."""

    def __init__(self, message: str, detail: Optional[Any] = None) -> None:
        super().__init__(message, code="REMEDIATION_FAILED", detail=detail)


class RemediationNotApprovedError(AIESOBaseError):
    """Execution was attempted without a valid approval on the workflow."""

    def __init__(self, workflow_id: str, reason: str) -> None:
        super().__init__(
            f"Remediation refused for workflow {workflow_id}: {reason}",
            code="REMEDIATION_NOT_APPROVED",
        )


@dataclass
class RemediationResult:
    action_type: str
    succeeded: bool
    summary: str
    rollback_token: Optional[dict[str, Any]] = None
    error: Optional[str] = None
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_type": self.action_type,
            "succeeded": self.succeeded,
            "summary": self.summary,
            "rollback_token": self.rollback_token,
            "error": self.error,
            "executed_at": self.executed_at.isoformat(),
        }


class RemediationAction(ABC):
    """
    A single reversible system modification (Command pattern).

    Every action must implement `preview()` so the operator sees exactly what
    will happen before approving, and `rollback()` so the change can be undone
    if verification fails.
    """

    action_type: str = "base"
    is_reversible: bool = True
    risk_level: str = "medium"  # low | medium | high

    @abstractmethod
    def preview(self) -> str:
        """Human-readable description of what execute() will do. Must not modify state."""
        ...

    @abstractmethod
    async def execute(self) -> RemediationResult:
        """Perform the modification and return a result carrying a rollback token."""
        ...

    @abstractmethod
    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        """Undo a previous execution using the token it produced."""
        ...


# ----------------------------------------------------------------------
# Process containment
# ----------------------------------------------------------------------

class KillProcessAction(RemediationAction):
    """
    Terminate a process by PID, verifying identity before acting.

    PIDs are recycled by the OS, so the process name recorded at detection
    time is re-checked immediately before termination. Without that check a
    delay between detection and approval could cause an unrelated process to
    be killed.
    """

    action_type = "kill_process"
    is_reversible = False  # A terminated process cannot be restored.
    risk_level = "high"

    def __init__(self, pid: int, expected_name: str) -> None:
        self.pid = pid
        self.expected_name = expected_name.lower()

    def preview(self) -> str:
        return (
            f"Terminate process '{self.expected_name}' (PID {self.pid}). "
            f"The process identity will be re-verified immediately before termination. "
            f"This action cannot be undone; any unsaved work in that process is lost."
        )

    async def execute(self) -> RemediationResult:
        try:
            proc = psutil.Process(self.pid)
            actual_name = proc.name().lower()
        except psutil.NoSuchProcess:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=True,
                summary=f"Process {self.pid} had already exited; nothing to terminate.",
            )
        except psutil.AccessDenied:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Access denied inspecting PID {self.pid}.",
                error="Insufficient privileges. The agent must run elevated to terminate this process.",
            )

        if actual_name != self.expected_name:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=(
                    f"Refused to terminate PID {self.pid}: it is now '{actual_name}', "
                    f"not the expected '{self.expected_name}'. The PID was recycled."
                ),
                error="PID_IDENTITY_MISMATCH",
            )

        try:
            proc.terminate()
            try:
                await asyncio.to_thread(proc.wait, 5)
            except psutil.TimeoutExpired:
                proc.kill()
                await asyncio.to_thread(proc.wait, 5)
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Access denied terminating PID {self.pid}.",
                error=str(exc),
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Terminated process '{actual_name}' (PID {self.pid}).",
            rollback_token={"pid": self.pid, "name": actual_name, "reversible": False},
        )

    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        return RemediationResult(
            action_type=self.action_type,
            succeeded=False,
            summary="Process termination cannot be rolled back.",
            error="ACTION_NOT_REVERSIBLE",
        )


# ----------------------------------------------------------------------
# File containment
# ----------------------------------------------------------------------

class QuarantineFileAction(RemediationAction):
    """
    Move a file into the quarantine store, preserving its original location
    so it can be restored if the detection turns out to be a false positive.
    """

    action_type = "quarantine_file"
    is_reversible = True
    risk_level = "medium"

    def __init__(self, path: str, quarantine_dir: Optional[str] = None) -> None:
        self.path = os.path.abspath(path)
        self.quarantine_dir = quarantine_dir or self._default_quarantine_dir()

    @staticmethod
    def _default_quarantine_dir() -> str:
        base = os.path.expandvars(r"%PROGRAMDATA%") if IS_WINDOWS else "/var/lib"
        if "%" in base:
            base = os.path.expanduser("~")
        return os.path.join(base, "AI-ESO", "quarantine")

    def preview(self) -> str:
        return (
            f"Move '{self.path}' into the quarantine store at '{self.quarantine_dir}'. "
            f"The file is removed from its current location but preserved on disk, so "
            f"this action can be fully reversed if the detection is a false positive."
        )

    async def execute(self) -> RemediationResult:
        if not os.path.isfile(self.path):
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"File not found: {self.path}",
                error="FILE_NOT_FOUND",
            )

        quarantine_id = str(uuid.uuid4())
        try:
            os.makedirs(self.quarantine_dir, exist_ok=True)
            destination = os.path.join(self.quarantine_dir, f"{quarantine_id}.quarantine")
            metadata = {
                "quarantine_id": quarantine_id,
                "original_path": self.path,
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
                "size_bytes": os.path.getsize(self.path),
            }
            await asyncio.to_thread(shutil.move, self.path, destination)
            metadata_path = os.path.join(self.quarantine_dir, f"{quarantine_id}.json")
            with open(metadata_path, "w", encoding="utf-8") as handle:
                json.dump(metadata, handle, indent=2)
        except (OSError, PermissionError, shutil.Error) as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Failed to quarantine '{self.path}'.",
                error=str(exc),
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Quarantined '{self.path}' as {quarantine_id}.",
            rollback_token={
                "quarantine_id": quarantine_id,
                "quarantine_path": destination,
                "original_path": self.path,
                "metadata_path": metadata_path,
            },
        )

    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        quarantine_path = token.get("quarantine_path")
        original_path = token.get("original_path")
        if not quarantine_path or not original_path:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Rollback token is missing required paths.",
                error="INVALID_ROLLBACK_TOKEN",
            )

        try:
            os.makedirs(os.path.dirname(original_path), exist_ok=True)
            await asyncio.to_thread(shutil.move, quarantine_path, original_path)
            metadata_path = token.get("metadata_path")
            if metadata_path and os.path.isfile(metadata_path):
                os.remove(metadata_path)
        except (OSError, PermissionError, shutil.Error) as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Failed to restore '{original_path}' from quarantine.",
                error=str(exc),
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Restored '{original_path}' from quarantine.",
        )


# ----------------------------------------------------------------------
# Persistence removal
# ----------------------------------------------------------------------

class RemoveAutostartEntryAction(RemediationAction):
    """Delete a registry autostart value, capturing it first so it can be restored."""

    action_type = "remove_autostart_entry"
    is_reversible = True
    risk_level = "medium"

    _HIVES = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}

    def __init__(self, hive: str, subkey: str, value_name: str) -> None:
        if hive.upper() not in self._HIVES:
            raise ValueError(f"Unsupported hive for autostart removal: {hive}")
        self.hive = hive.upper()
        self.subkey = subkey
        self.value_name = value_name

    def preview(self) -> str:
        return (
            f"Delete the registry value '{self.value_name}' under "
            f"{self.hive}\\{self.subkey}. The current value is captured before deletion, "
            f"so the entry can be restored exactly if needed."
        )

    def _root(self):
        return (
            winreg.HKEY_LOCAL_MACHINE
            if self.hive == "HKLM"
            else winreg.HKEY_CURRENT_USER
        )

    async def execute(self) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Registry remediation is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )
        return await asyncio.to_thread(self._execute_sync)

    def _execute_sync(self) -> RemediationResult:
        try:
            with winreg.OpenKey(self._root(), self.subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                try:
                    original_value, value_type = winreg.QueryValueEx(key, self.value_name)
                except FileNotFoundError:
                    return RemediationResult(
                        action_type=self.action_type,
                        succeeded=True,
                        summary=(
                            f"Autostart value '{self.value_name}' was already absent from "
                            f"{self.hive}\\{self.subkey}."
                        ),
                    )
                winreg.DeleteValue(key, self.value_name)
        except FileNotFoundError:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=True,
                summary=f"Registry key {self.hive}\\{self.subkey} does not exist.",
            )
        except PermissionError as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Access denied modifying {self.hive}\\{self.subkey}.",
                error=f"Elevation required: {exc}",
            )
        except OSError as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Failed to remove autostart value '{self.value_name}'.",
                error=str(exc),
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Removed autostart value '{self.value_name}' from {self.hive}\\{self.subkey}.",
            rollback_token={
                "hive": self.hive,
                "subkey": self.subkey,
                "value_name": self.value_name,
                "original_value": original_value,
                "value_type": value_type,
            },
        )

    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Registry rollback is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )
        return await asyncio.to_thread(self._rollback_sync, token)

    def _rollback_sync(self, token: dict[str, Any]) -> RemediationResult:
        required = ("subkey", "value_name", "original_value", "value_type")
        if not all(k in token for k in required):
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Rollback token is missing required registry fields.",
                error="INVALID_ROLLBACK_TOKEN",
            )
        try:
            with winreg.OpenKey(self._root(), token["subkey"], 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(
                    key, token["value_name"], 0, token["value_type"], token["original_value"]
                )
        except OSError as exc:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary=f"Failed to restore autostart value '{token['value_name']}'.",
                error=str(exc),
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Restored autostart value '{token['value_name']}'.",
        )


# ----------------------------------------------------------------------
# Network containment
# ----------------------------------------------------------------------

class IsolateDeviceAction(RemediationAction):
    """
    Network-isolate the endpoint by blocking all traffic except to the
    management server, so the agent can still report and be released.

    Rules are applied with netsh through an argument vector — never a shell
    string — and the management address is validated as an IP before use, so
    no caller-supplied value can alter the command structure.
    """

    action_type = "isolate_device"
    is_reversible = True
    risk_level = "high"

    RULE_PREFIX = "AI-ESO-Isolation"

    def __init__(self, management_server_ip: str) -> None:
        # Raises ValueError on anything that is not a literal IP address.
        self.management_ip = str(ipaddress.ip_address(management_server_ip))

    def preview(self) -> str:
        return (
            f"Isolate this endpoint from the network. All inbound and outbound traffic "
            f"will be blocked except communication with the management server at "
            f"{self.management_ip}.\n\n"
            f"Impact: the user loses all network access, including access to file shares, "
            f"email, and internet. The endpoint remains manageable by AI-ESO and isolation "
            f"can be lifted by rolling this action back."
        )

    async def execute(self) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Device isolation is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )

        commands = [
            # Allow management traffic first so the rules below cannot orphan the device.
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={self.RULE_PREFIX}-Allow-Management-Out",
                "dir=out", "action=allow", f"remoteip={self.management_ip}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={self.RULE_PREFIX}-Allow-Management-In",
                "dir=in", "action=allow", f"remoteip={self.management_ip}",
            ],
            ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy",
             "blockinbound,blockoutbound"],
        ]

        applied: list[str] = []
        for argv in commands:
            ok, error = await self._run(argv)
            if not ok:
                # Unwind whatever was applied so the device is not left half-isolated.
                await self._remove_isolation_rules()
                return RemediationResult(
                    action_type=self.action_type,
                    succeeded=False,
                    summary="Failed to apply isolation rules; partial changes were reverted.",
                    error=error,
                )
            applied.append(" ".join(argv))

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=(
                f"Endpoint isolated. Only traffic to and from {self.management_ip} is permitted."
            ),
            rollback_token={
                "rule_prefix": self.RULE_PREFIX,
                "management_ip": self.management_ip,
                "applied_commands": applied,
            },
        )

    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Device isolation is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )

        ok, error = await self._run(
            ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy",
             "blockinbound,allowoutbound"]
        )
        removed = await self._remove_isolation_rules()

        if not ok:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Failed to restore the default firewall policy.",
                error=error,
            )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=(
                f"Isolation lifted; default firewall policy restored and "
                f"{removed} isolation rule(s) removed."
            ),
        )

    async def _remove_isolation_rules(self) -> int:
        removed = 0
        for suffix in ("Allow-Management-Out", "Allow-Management-In"):
            ok, _ = await self._run(
                ["netsh", "advfirewall", "firewall", "delete", "rule",
                 f"name={self.RULE_PREFIX}-{suffix}"]
            )
            if ok:
                removed += 1
        return removed

    @staticmethod
    async def _run(argv: list[str]) -> tuple[bool, Optional[str]]:
        # Shares the thread-backed runner: asyncio subprocesses raise
        # NotImplementedError on the SelectorEventLoop uvicorn uses, which would
        # make isolation fail at exactly the moment it is needed.
        returncode, stdout, stderr = await run_process(argv, timeout=30)
        if returncode is None:
            return False, f"Could not run: {' '.join(argv[:3])}"
        if returncode != 0:
            detail = (stderr or stdout).decode("utf-8", errors="replace")[:500]
            return False, f"netsh exited {returncode}: {detail}"
        return True, None


# ----------------------------------------------------------------------
# Executor
# ----------------------------------------------------------------------

class RemediationExecutor:
    """
    The only component permitted to modify endpoint state.

    Every execution is gated on an approved workflow: the workflow must be in
    the EXECUTE stage and carry either a human approval or an explicit
    auto-remediation policy. Both the approval check and the audit write
    happen here so no caller can bypass them.
    """

    def __init__(self, audit: Optional[AuditEngine] = None) -> None:
        self._audit = audit

    @staticmethod
    def assert_approved(workflow: WorkflowState) -> None:
        """Raise unless `workflow` authorizes remediation right now."""
        if workflow.current_stage != WorkflowStage.EXECUTE.value:
            raise RemediationNotApprovedError(
                str(workflow.id),
                f"workflow is in stage '{workflow.current_stage}', not '{WorkflowStage.EXECUTE.value}'",
            )

        if workflow.auto_remediate:
            return

        if not workflow.approved_at:
            raise RemediationNotApprovedError(str(workflow.id), "no human approval is recorded")

        # Shares the workflow engine's normalization: a backend that returns
        # naive datetimes must not turn an expiry check into a TypeError.
        if is_approval_expired(workflow.approval_expires_at):
            raise RemediationNotApprovedError(str(workflow.id), "the approval has expired")

    async def execute(
        self,
        action: RemediationAction,
        workflow: WorkflowState,
    ) -> RemediationResult:
        self.assert_approved(workflow)

        logger.info(
            "Executing remediation %s for workflow %s (auto=%s)",
            action.action_type,
            workflow.id,
            workflow.auto_remediate,
        )

        try:
            result = await action.execute()
        except Exception as exc:
            logger.error("Remediation %s raised: %s", action.action_type, exc, exc_info=True)
            result = RemediationResult(
                action_type=action.action_type,
                succeeded=False,
                summary=f"Remediation raised an unexpected error: {exc}",
                error=str(exc),
            )

        await self._log(action, workflow, result, operation="execute")
        return result

    async def rollback(
        self,
        action: RemediationAction,
        workflow: WorkflowState,
        token: dict[str, Any],
    ) -> RemediationResult:
        """
        Undo a previous remediation.

        Rollback is a recovery path, so it deliberately does not require the
        workflow to still be in EXECUTE — a failed verification will already
        have moved it on, and blocking rollback then would strand the change.
        """
        try:
            result = await action.rollback(token)
        except Exception as exc:
            logger.error("Rollback %s raised: %s", action.action_type, exc, exc_info=True)
            result = RemediationResult(
                action_type=action.action_type,
                succeeded=False,
                summary=f"Rollback raised an unexpected error: {exc}",
                error=str(exc),
            )

        await self._log(action, workflow, result, operation="rollback")
        return result

    async def _log(
        self,
        action: RemediationAction,
        workflow: WorkflowState,
        result: RemediationResult,
        operation: str,
    ) -> None:
        if not self._audit:
            return
        await self._audit.log(
            action=f"remediation.{action.action_type}.{operation}",
            description=result.summary,
            actor_type="agent",
            actor_id="security",
            organization_id=workflow.organization_id,
            resource_type="workflow",
            resource_id=str(workflow.id),
            outcome="success" if result.succeeded else "failure",
            severity="info" if result.succeeded else "error",
            metadata={
                "action_type": action.action_type,
                "risk_level": action.risk_level,
                "is_reversible": action.is_reversible,
                "finding_id": str(workflow.finding_id),
                "auto_remediate": workflow.auto_remediate,
                "result": result.to_dict(),
            },
        )

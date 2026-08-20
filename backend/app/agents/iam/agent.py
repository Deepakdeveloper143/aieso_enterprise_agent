from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Optional

from app.agents.iam.scanners import (
    LocalAccountScanner,
    PasswordPolicyScanner,
    PrivilegedGroupScanner,
)
from app.agents.scanner_base import ScannerContext
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)


class IAMAgent(BaseAgent):
    """
    Identity and access posture on the endpoint.

    Answers the question the other agents do not: *who can act on this host,
    and what would it take for someone else to become them.* The security
    agent finds what is running; this finds the credentials that would let
    something run.

    Strictly read-only. It enumerates accounts, group membership, and the
    effective password policy — it never creates, disables, renames, or
    re-permissions anything. Identity changes are remediation, and remediation
    goes through approval like every other change.

    Scope is deliberately **local**. Domain identity lives in Active Directory
    and is governed there; claiming to assess it from an endpoint would report
    a fraction of the picture as though it were the whole one.
    """

    agent_type = "iam"
    version = "1.0.0"
    capabilities = [
        "local_account_inventory",
        "dormant_account_detection",
        "privileged_group_review",
        "password_policy_assessment",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        self._windows_api = windows_api or WindowsAPI()
        self._scanners = [
            LocalAccountScanner(),
            PrivilegedGroupScanner(),
            PasswordPolicyScanner(),
        ]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        ctx = ScannerContext(
            windows_api=self._windows_api,
            scan_type=str(task.payload.get("scan_type") or "quick"),
            options=dict(task.payload.get("options") or {}),
        )

        requested = task.payload.get("scanners")
        selected = [
            scanner
            for scanner in self._scanners
            if not requested or scanner.name in requested
        ]

        for scanner in selected:
            if not scanner.is_supported(ctx):
                logger.debug(
                    "Skipping %s: not supported on this host.", scanner.name
                )
                continue
            try:
                async for finding in scanner.scan(ctx):
                    yield finding
            except Exception as exc:
                # One scanner failing must not lose the others. The account
                # inventory is useful even when the policy read fails, and an
                # agent that abandons everything on a single error reports
                # nothing rather than something.
                logger.error(
                    "IAM scanner %s failed: %s", scanner.name, exc, exc_info=True
                )

    async def health_check(self) -> dict[str, Any]:
        return {
            "healthy": True,
            "windows_available": self._windows_api.available,
            "scanners": [scanner.name for scanner in self._scanners],
            # Said plainly, because an operator reading "IAM agent: healthy"
            # could reasonably assume it covers their directory.
            "scope": "local identity only; domain identity is not assessed",
        }

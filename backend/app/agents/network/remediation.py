from __future__ import annotations

import asyncio
import ipaddress
import logging
import sys
from typing import Any, Optional

from app.agents.security.remediation import RemediationAction, RemediationResult
from app.agents.windows_api import run_process

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

# Blocking one of these severs the host's ability to be managed, resolve names,
# or reach its own network. A containment action that strands the endpoint is
# worse than the connection it was meant to cut.
_UNBLOCKABLE_SCOPES = frozenset({"loopback", "link_local", "multicast", "reserved", "unspecified"})


class BlockRemoteAddressAction(RemediationAction):
    """
    Block all traffic to and from a single remote address.

    Narrower than full device isolation: the endpoint keeps working while one
    command-and-control destination is cut off. Reversible by deleting the
    rules it creates.

    The address is parsed with `ipaddress` before use and `netsh` is invoked
    with an argument vector rather than a shell string, so no caller-supplied
    value can alter the command structure.
    """

    action_type = "block_remote_address"
    is_reversible = True
    risk_level = "medium"

    RULE_PREFIX = "AI-ESO-Block"

    def __init__(self, address: str, reason: str = "") -> None:
        parsed = ipaddress.ip_address(address)

        scope = self._scope(parsed)
        if scope in _UNBLOCKABLE_SCOPES:
            raise ValueError(
                f"Refusing to block {address}: it is a {scope} address, and blocking it "
                f"would break local networking rather than contain a threat."
            )

        self.address = str(parsed)
        self.reason = reason
        self._rule_name = f"{self.RULE_PREFIX}-{self.address.replace(':', '-')}"

    @staticmethod
    def _scope(ip) -> str:
        if ip.is_loopback:
            return "loopback"
        if ip.is_link_local:
            return "link_local"
        if ip.is_multicast:
            return "multicast"
        if ip.is_unspecified:
            return "unspecified"
        if ip.is_reserved:
            return "reserved"
        if ip.is_private:
            return "private"
        return "public"

    def preview(self) -> str:
        return (
            f"Block all inbound and outbound traffic to {self.address} by adding two "
            f"Windows Firewall rules named '{self._rule_name}'.\n\n"
            + (f"Reason: {self.reason}\n\n" if self.reason else "")
            + f"Impact: only traffic to this one address is affected; the endpoint "
            f"retains all other network access. Any session currently established with "
            f"{self.address} will stop working immediately. Reversible by removing the rules."
        )

    async def execute(self) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Address blocking is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )

        commands = [
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={self._rule_name}-Out", "dir=out", "action=block",
             f"remoteip={self.address}"],
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={self._rule_name}-In", "dir=in", "action=block",
             f"remoteip={self.address}"],
        ]

        for argv in commands:
            ok, error = await self._run(argv)
            if not ok:
                # Leaving one direction blocked would be a half-applied control
                # that looks active but is not.
                await self._delete_rules()
                return RemediationResult(
                    action_type=self.action_type,
                    succeeded=False,
                    summary=f"Failed to block {self.address}; partial rules were removed.",
                    error=error,
                )

        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=f"Blocked all traffic to and from {self.address}.",
            rollback_token={"rule_name": self._rule_name, "address": self.address},
        )

    async def rollback(self, token: dict[str, Any]) -> RemediationResult:
        if not IS_WINDOWS:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Address blocking is only available on Windows.",
                error="PLATFORM_UNSUPPORTED",
            )

        rule_name = token.get("rule_name")
        if not rule_name:
            return RemediationResult(
                action_type=self.action_type,
                succeeded=False,
                summary="Rollback token is missing the rule name.",
                error="INVALID_ROLLBACK_TOKEN",
            )

        removed = await self._delete_rules(rule_name)
        return RemediationResult(
            action_type=self.action_type,
            succeeded=True,
            summary=(
                f"Unblocked {token.get('address', 'the address')}; "
                f"{removed} firewall rule(s) removed."
            ),
        )

    async def _delete_rules(self, rule_name: Optional[str] = None) -> int:
        name = rule_name or self._rule_name
        removed = 0
        for suffix in ("Out", "In"):
            ok, _ = await self._run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}-{suffix}"]
            )
            if ok:
                removed += 1
        return removed

    @staticmethod
    async def _run(argv: list[str]) -> tuple[bool, Optional[str]]:
        # Thread-backed for the same reason as every other subprocess here:
        # asyncio subprocesses are unavailable on the event loop uvicorn runs.
        returncode, stdout, stderr = await run_process(argv, timeout=30)
        if returncode is None:
            return False, f"Could not run: {' '.join(argv[:4])}"
        if returncode != 0:
            detail = (stderr or stdout).decode("utf-8", errors="replace")[:500]
            return False, f"netsh exited {returncode}: {detail}"
        return True, None

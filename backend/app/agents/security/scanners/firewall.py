from __future__ import annotations

import logging
from typing import AsyncIterator

from app.agents.security.scanners.base import BaseScanner, ScannerContext, in_suspicious_directory
from app.agents.windows_api import PS_FIREWALL_ALLOW_RULES, PS_FIREWALL_PROFILES
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Get-NetFirewallProfile reports these as integers in some PowerShell versions.
_ALLOW_INBOUND_VALUES = {"Allow", 2}
_DISABLED_VALUES = {False, 0, "False"}


class FirewallScanner(BaseScanner):
    """
    Reports Windows Firewall posture: disabled profiles, permissive default
    inbound policy, missing logging, and inbound allow rules pointing at
    binaries in user-writable directories.
    """

    name = "firewall"
    description = "Windows Firewall profile and rule analysis"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_profiles(ctx):
            yield finding
        async for finding in self._scan_allow_rules(ctx):
            yield finding

    async def _scan_profiles(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        profiles = await ctx.windows_api.run_powershell(PS_FIREWALL_PROFILES)
        if not profiles:
            return

        for profile in profiles:
            if not isinstance(profile, dict):
                continue
            name = profile.get("Name") or "Unknown"

            if profile.get("Enabled") in _DISABLED_VALUES:
                # The Public profile being off is the most dangerous case, since
                # it applies on untrusted networks.
                severity = "critical" if str(name).lower() == "public" else "high"
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity=severity,
                    title=f"Windows Firewall '{name}' profile is disabled",
                    description=(
                        f"The '{name}' firewall profile is turned off, so inbound "
                        f"connection filtering is not applied when this profile is "
                        f"active. The endpoint accepts unsolicited inbound traffic, "
                        f"exposing every listening service directly to the network."
                    ),
                    raw_data={"profile": name, "profile_settings": profile},
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1562.004",
                    asset_path=f"Windows Firewall\\{name}",
                    confidence_score=1.0,
                    tags=["firewall", "misconfiguration"],
                )

            if profile.get("DefaultInboundAction") in _ALLOW_INBOUND_VALUES:
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity="high",
                    title=f"Firewall profile '{name}' allows inbound traffic by default",
                    description=(
                        f"The '{name}' profile's default inbound action is Allow. Windows "
                        f"Firewall should deny unsolicited inbound connections by default "
                        f"and permit only explicitly required services. With an allow-by-"
                        f"default policy, any service that starts listening becomes "
                        f"immediately reachable."
                    ),
                    raw_data={"profile": name, "default_inbound_action": profile.get("DefaultInboundAction")},
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1562.004",
                    asset_path=f"Windows Firewall\\{name}",
                    confidence_score=1.0,
                    tags=["firewall", "permissive_policy"],
                )

            if profile.get("LogBlocked") in _DISABLED_VALUES:
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity="low",
                    title=f"Firewall profile '{name}' does not log blocked connections",
                    description=(
                        f"Blocked-connection logging is disabled for the '{name}' profile. "
                        f"Without these logs there is no record of rejected inbound "
                        f"attempts, which removes a useful signal for detecting scanning "
                        f"and lateral movement during an investigation."
                    ),
                    raw_data={"profile": name, "log_blocked": profile.get("LogBlocked")},
                    asset_path=f"Windows Firewall\\{name}",
                    confidence_score=1.0,
                    tags=["firewall", "logging"],
                )

    async def _scan_allow_rules(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        rules = await ctx.windows_api.run_powershell(PS_FIREWALL_ALLOW_RULES)
        if not rules:
            return

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            program = str(rule.get("Program") or "")
            if not program or program.lower() == "any":
                continue
            if not in_suspicious_directory(program):
                continue

            display_name = rule.get("DisplayName") or rule.get("Name") or "unnamed rule"
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title=f"Inbound firewall rule permits a binary in a user-writable path",
                description=(
                    f"The enabled inbound allow rule '{display_name}' grants network "
                    f"access to:\n\n{program[:500]}\n\n"
                    f"This binary resides in a directory writable without administrative "
                    f"rights. Malware commonly creates such a rule so its implant can "
                    f"receive inbound connections. Confirm the rule and the binary are "
                    f"both expected."
                ),
                raw_data={
                    "rule_name": rule.get("Name"),
                    "display_name": display_name,
                    "program": program[:2000],
                    "profile": rule.get("Profile"),
                },
                mitre_tactic="Persistence",
                mitre_technique="T1562.004",
                asset_path=program,
                confidence_score=0.8,
                tags=["firewall", "suspicious_rule"],
            )

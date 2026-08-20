from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from app.agents.security.scanners.base import BaseScanner, ScannerContext
from app.agents.windows_api import (
    PS_DEFENDER_EXCLUSIONS,
    PS_DEFENDER_STATUS,
    PS_DEFENDER_THREATS,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Protection features that must be on, with the severity of each being off.
_REQUIRED_PROTECTIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "RealTimeProtectionEnabled",
        "critical",
        "Real-time protection",
        "Files are not scanned as they are written or executed, so malware can run undetected.",
    ),
    (
        "AntivirusEnabled",
        "critical",
        "Antivirus engine",
        "The antivirus engine is inactive and no malware scanning is taking place.",
    ),
    (
        "BehaviorMonitorEnabled",
        "high",
        "Behavior monitoring",
        "Suspicious runtime behavior is not analyzed, weakening detection of fileless and novel threats.",
    ),
    (
        "OnAccessProtectionEnabled",
        "high",
        "On-access protection",
        "Files are not inspected when opened, allowing dormant malware to execute.",
    ),
    (
        "AntispywareEnabled",
        "high",
        "Antispyware",
        "Spyware and unwanted software detection is inactive.",
    ),
    (
        "IoavProtectionEnabled",
        "medium",
        "Downloaded file inspection",
        "Files downloaded from the internet and email attachments are not scanned on open.",
    ),
    (
        "NISEnabled",
        "medium",
        "Network inspection",
        "Network-level exploit protection is inactive.",
    ),
)

# Signature age thresholds in days.
_SIGNATURE_AGE_HIGH = 7
_SIGNATURE_AGE_MEDIUM = 3

# A quick scan older than this is treated as stale.
_SCAN_AGE_THRESHOLD = 14


class DefenderScanner(BaseScanner):
    """
    Reports Microsoft Defender protection state: disabled features, stale
    signatures, tamper protection, active threat detections, and exclusions
    that could be used to carve out a safe zone for malware.
    """

    name = "defender"
    description = "Microsoft Defender configuration and threat state"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_status(ctx):
            yield finding
        async for finding in self._scan_threats(ctx):
            yield finding
        async for finding in self._scan_exclusions(ctx):
            yield finding

    async def _scan_status(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        result = await ctx.windows_api.run_powershell(PS_DEFENDER_STATUS)
        if not result:
            return
        status = result[0] if isinstance(result, list) else result
        if not isinstance(status, dict):
            return

        for key, severity, label, impact in _REQUIRED_PROTECTIONS:
            value = status.get(key)
            # A missing key means Defender did not report the feature; do not
            # infer a disabled state from absent telemetry.
            if value is None or value is True:
                continue
            yield AgentFinding(
                finding_type="misconfiguration",
                severity=severity,
                title=f"Microsoft Defender: {label} is disabled",
                description=(
                    f"{label} is currently disabled on this endpoint. {impact}\n\n"
                    f"Attackers routinely disable Defender components as an early step "
                    f"after gaining access; verify whether this was an authorized "
                    f"administrative change or the result of tampering."
                ),
                raw_data={"setting": key, "value": value, "defender_status": status},
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.001",
                asset_path="Microsoft Defender",
                confidence_score=1.0,
                tags=["defender", "misconfiguration", "endpoint_protection"],
            )

        if status.get("IsTamperProtected") is False:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title="Microsoft Defender: tamper protection is disabled",
                description=(
                    "Tamper protection is disabled, which allows Defender settings to be "
                    "modified by local processes and scripts. With tamper protection off, "
                    "malware can silently disable real-time scanning or add exclusions "
                    "without administrative confirmation."
                ),
                raw_data={"setting": "IsTamperProtected", "value": False},
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.001",
                asset_path="Microsoft Defender",
                confidence_score=1.0,
                tags=["defender", "tamper_protection"],
            )

        for age_key, label in (
            ("AntivirusSignatureAge", "Antivirus"),
            ("AntispywareSignatureAge", "Antispyware"),
        ):
            age = status.get(age_key)
            if not isinstance(age, (int, float)):
                continue
            if age >= _SIGNATURE_AGE_HIGH:
                severity = "high"
            elif age >= _SIGNATURE_AGE_MEDIUM:
                severity = "medium"
            else:
                continue
            yield AgentFinding(
                finding_type="misconfiguration",
                severity=severity,
                title=f"Microsoft Defender: {label.lower()} signatures are {int(age)} days old",
                description=(
                    f"{label} definitions were last updated {int(age)} days ago. Stale "
                    f"signatures leave the endpoint unable to detect recently identified "
                    f"malware families. Confirm the device can reach Windows Update or "
                    f"the configured definition source."
                ),
                raw_data={"setting": age_key, "age_days": age},
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.001",
                asset_path="Microsoft Defender",
                confidence_score=1.0,
                tags=["defender", "stale_signatures"],
            )

        quick_scan_age = status.get("QuickScanAge")
        if isinstance(quick_scan_age, (int, float)) and quick_scan_age >= _SCAN_AGE_THRESHOLD:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="low",
                title=f"Microsoft Defender: last quick scan was {int(quick_scan_age)} days ago",
                description=(
                    f"The most recent Defender quick scan completed {int(quick_scan_age)} "
                    f"days ago. Regular scheduled scanning catches dormant threats that "
                    f"were not detected at write time, for example files that predate a "
                    f"signature update."
                ),
                raw_data={"setting": "QuickScanAge", "age_days": quick_scan_age},
                asset_path="Microsoft Defender",
                confidence_score=1.0,
                tags=["defender", "scan_hygiene"],
            )

    async def _scan_threats(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        threats = await ctx.windows_api.run_powershell(PS_DEFENDER_THREATS)
        if not threats:
            return
        for threat in threats:
            if not isinstance(threat, dict):
                continue
            resources = threat.get("Resources")
            resource_str = ", ".join(resources) if isinstance(resources, list) else str(resources or "")
            action_succeeded = threat.get("ActionSuccess")

            yield AgentFinding(
                finding_type="malware",
                severity="critical" if action_succeeded is False else "high",
                title=f"Microsoft Defender detected threat ID {threat.get('ThreatID')}",
                description=(
                    f"Defender recorded a threat detection"
                    + (f" affecting: {resource_str[:500]}" if resource_str else "")
                    + f".\n\nRemediation action "
                    + ("did NOT succeed — the threat may still be present on disk and "
                       "requires manual containment." if action_succeeded is False
                       else "was reported as successful, but the detection should still be "
                            "investigated to determine the initial access vector.")
                ),
                raw_data={
                    "threat_id": threat.get("ThreatID"),
                    "threat_status_id": threat.get("ThreatStatusID"),
                    "detection_time": str(threat.get("InitialDetectionTime")),
                    "resources": resource_str[:2000],
                    "process_name": threat.get("ProcessName"),
                    "action_success": action_succeeded,
                },
                mitre_tactic="Execution",
                mitre_technique="T1204",
                asset_path=resource_str[:1000] or "Microsoft Defender",
                confidence_score=0.95,
                tags=["defender", "malware", "active_detection"],
            )

    async def _scan_exclusions(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        result = await ctx.windows_api.run_powershell(PS_DEFENDER_EXCLUSIONS)
        if not result:
            return
        preferences = result[0] if isinstance(result, list) else result
        if not isinstance(preferences, dict):
            return

        overly_broad = self._overly_broad_exclusions(preferences.get("ExclusionPath"))
        if overly_broad:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title="Microsoft Defender: overly broad scan exclusions configured",
                description=(
                    f"Defender is configured to skip scanning these locations:\n\n"
                    + "\n".join(f"  • {path}" for path in overly_broad[:20])
                    + "\n\nBroad exclusions such as entire drives or user profile roots "
                    "create a region of the filesystem where malware can be stored and "
                    "executed without inspection. Attackers add exclusions deliberately; "
                    "verify each entry has a documented business justification."
                ),
                raw_data={"exclusion_paths": overly_broad[:100]},
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.001",
                asset_path="Microsoft Defender",
                confidence_score=0.85,
                tags=["defender", "exclusions", "misconfiguration"],
            )

    @staticmethod
    def _overly_broad_exclusions(paths: Any) -> list[str]:
        if not paths:
            return []
        if isinstance(paths, str):
            paths = [paths]
        if not isinstance(paths, list):
            return []

        broad: list[str] = []
        for raw in paths:
            path = str(raw).strip().lower().rstrip("\\")
            if not path:
                continue
            # A drive root, a bare users directory, or a wildcard-only entry
            # effectively disables scanning for everything beneath it.
            if len(path) <= 3 and path.endswith(":"):
                broad.append(str(raw))
            elif path in (r"c:\users", r"c:\programdata", r"c:\windows", r"c:\temp"):
                broad.append(str(raw))
            elif path.startswith("*") or path == "*.*":
                broad.append(str(raw))
        return broad

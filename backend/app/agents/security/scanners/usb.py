from __future__ import annotations

import logging
import os
from typing import AsyncIterator

from app.agents.security.scanners.base import BaseScanner, ScannerContext
from app.agents.windows_api import PS_USB_DEVICES
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

_USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
_REMOVABLE_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
_EXPLORER_POLICY_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"

# USBSTOR Start value: 3 = enabled on demand, 4 = disabled.
_USBSTOR_DISABLED = 4

_AUTORUN_FILENAMES = ("autorun.inf", "autorun.exe")


class USBScanner(BaseScanner):
    """
    Reports removable-media exposure: attached USB storage, autorun payloads
    on mounted volumes, and whether removable storage policy is enforced.
    """

    name = "usb"
    description = "USB and removable media security posture"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_attached_devices(ctx):
            yield finding
        async for finding in self._scan_policy(ctx):
            yield finding
        async for finding in self._scan_autorun(ctx):
            yield finding

    async def _scan_attached_devices(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        devices = await ctx.windows_api.run_powershell(PS_USB_DEVICES)
        if not devices:
            return

        for device in devices:
            if not isinstance(device, dict):
                continue
            model = device.get("Model") or "Unknown device"
            size = device.get("Size")
            size_gb = round(int(size) / (1024**3), 2) if isinstance(size, (int, float)) and size else None

            yield AgentFinding(
                finding_type="policy_violation",
                severity="medium",
                title=f"USB storage device attached: {model}",
                description=(
                    f"A USB mass storage device is currently connected to this endpoint.\n\n"
                    f"Model: {model}\n"
                    f"Serial: {device.get('SerialNumber') or 'not reported'}\n"
                    + (f"Capacity: {size_gb} GB\n" if size_gb else "")
                    + "\nRemovable storage is a vector for both data exfiltration and "
                    "malware introduction that bypasses network controls entirely. "
                    "Confirm this device is authorized for use on this endpoint."
                ),
                raw_data={
                    "device_id": device.get("DeviceID"),
                    "model": model,
                    "serial_number": device.get("SerialNumber"),
                    "size_bytes": size,
                    "interface_type": device.get("InterfaceType"),
                },
                mitre_tactic="Exfiltration",
                mitre_technique="T1052.001",
                asset_path=str(device.get("DeviceID") or model),
                confidence_score=1.0,
                tags=["usb", "removable_media", "data_exfiltration"],
            )

    async def _scan_policy(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        usbstor = await ctx.windows_api.read_registry_values("HKLM", _USBSTOR_KEY)
        removable_policy = await ctx.windows_api.read_registry_values("HKLM", _REMOVABLE_POLICY_KEY)
        explorer_policy = await ctx.windows_api.read_registry_values("HKLM", _EXPLORER_POLICY_KEY)

        usbstor_start = usbstor.get("Start")
        storage_blocked = usbstor_start == _USBSTOR_DISABLED
        policy_present = bool(removable_policy)

        if not storage_blocked and not policy_present:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="low",
                title="No removable storage restriction policy is configured",
                description=(
                    "USB mass storage is enabled and no removable storage device policy "
                    "is applied. Any user can attach a USB drive to read or write data "
                    "without restriction.\n\n"
                    "For endpoints handling regulated or sensitive data, consider "
                    "enforcing read-only or deny access through the RemovableStorageDevices "
                    "policy, which is auditable and centrally managed."
                ),
                raw_data={
                    "usbstor_start": usbstor_start,
                    "removable_policy_configured": policy_present,
                },
                asset_path=f"HKLM\\{_USBSTOR_KEY}",
                confidence_score=0.9,
                tags=["usb", "policy", "data_protection"],
            )

        # NoDriveTypeAutoRun bit 0x4 covers removable drives; 0xFF disables all.
        autorun_setting = explorer_policy.get("NoDriveTypeAutoRun")
        if isinstance(autorun_setting, int) and not (autorun_setting & 0x4):
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="medium",
                title="AutoRun is not disabled for removable drives",
                description=(
                    f"The NoDriveTypeAutoRun policy value is {autorun_setting}, which does "
                    f"not disable AutoRun for removable drives. AutoRun allows content on "
                    f"an inserted device to execute without user interaction and has been "
                    f"used by USB-propagating malware families for years.\n\n"
                    f"Set NoDriveTypeAutoRun to 255 (0xFF) to disable AutoRun on all drive types."
                ),
                raw_data={"no_drive_type_autorun": autorun_setting},
                mitre_tactic="Initial Access",
                mitre_technique="T1091",
                asset_path=f"HKLM\\{_EXPLORER_POLICY_KEY}\\NoDriveTypeAutoRun",
                confidence_score=0.95,
                tags=["usb", "autorun", "policy"],
            )

    async def _scan_autorun(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        """Look for autorun payloads on mounted removable volumes."""
        for finding in await self.run_blocking(self._scan_autorun_sync):
            yield finding

    @staticmethod
    def _scan_autorun_sync() -> list[AgentFinding]:
        import psutil

        findings: list[AgentFinding] = []
        for partition in psutil.disk_partitions(all=False):
            if "removable" not in (partition.opts or "").lower():
                continue
            for filename in _AUTORUN_FILENAMES:
                candidate = os.path.join(partition.mountpoint, filename)
                if not os.path.isfile(candidate):
                    continue
                findings.append(AgentFinding(
                    finding_type="malware",
                    severity="high",
                    title=f"AutoRun file present on removable volume {partition.mountpoint}",
                    description=(
                        f"'{candidate}' exists on an attached removable volume. AutoRun "
                        f"configuration files instruct Windows to execute a program when "
                        f"the media is inserted and are a hallmark of USB-propagating "
                        f"malware. Inspect the file's contents and the referenced binary "
                        f"before using this device on any other endpoint."
                    ),
                    raw_data={
                        "path": candidate,
                        "mountpoint": partition.mountpoint,
                        "device": partition.device,
                        "filesystem": partition.fstype,
                    },
                    mitre_tactic="Initial Access",
                    mitre_technique="T1091",
                    asset_path=candidate,
                    confidence_score=0.85,
                    tags=["usb", "autorun", "malware"],
                ))

        return findings

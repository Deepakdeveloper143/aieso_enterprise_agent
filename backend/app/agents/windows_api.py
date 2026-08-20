from __future__ import annotations

import asyncio
import json
import logging
import platform
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Optional

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import winreg
else:  # pragma: no cover - import guard for non-Windows dev machines
    winreg = None  # type: ignore[assignment]


class WindowsAPIUnavailableError(RuntimeError):
    """Raised when a Windows-only capability is used on a non-Windows host."""


# Suppresses the console window Windows would otherwise flash for each call.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0


def _run_process_sync(
    argv: list[str], timeout: int
) -> tuple[Optional[int], bytes, bytes]:
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Command timed out after %ds: %s", timeout, " ".join(argv[:3]))
        return None, b"", b"timed out"
    except (OSError, ValueError) as exc:
        logger.warning("Failed to spawn %s: %s", argv[0], exc)
        return None, b"", str(exc).encode()
    return completed.returncode, completed.stdout or b"", completed.stderr or b""


async def run_process(argv: list[str], timeout: int = 30) -> tuple[Optional[int], bytes, bytes]:
    """
    Run a command off the event loop and return (returncode, stdout, stderr).

    Deliberately NOT asyncio.create_subprocess_exec. On Windows that requires a
    ProactorEventLoop, and uvicorn runs a SelectorEventLoop — so every
    subprocess raised NotImplementedError under the server while working fine
    from a plain script. Every PowerShell-backed scanner failed silently as a
    result. Running the subprocess in a worker thread works on any event loop,
    which removes the dependency on how the process happens to be launched.

    A returncode of None means the command could not be run or timed out.
    """
    return await asyncio.to_thread(_run_process_sync, argv, timeout)


@dataclass(frozen=True)
class PSCommand:
    """
    A fixed, pre-declared PowerShell command.

    Commands are frozen module-level constants and are NEVER built from
    caller-supplied strings. This is the module's injection defense: the
    runner only accepts PSCommand instances, so there is no code path that
    can interpolate untrusted input into a PowerShell expression.
    """

    name: str
    script: str
    returns_json: bool = True


# ----------------------------------------------------------------------
# Read-only inventory commands
# ----------------------------------------------------------------------

PS_DEFENDER_STATUS = PSCommand(
    name="defender_status",
    script=(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntispywareEnabled,"
        "AntivirusEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,"
        "NISEnabled,OnAccessProtectionEnabled,RealTimeProtectionEnabled,"
        "IsTamperProtected,AntivirusSignatureAge,AntispywareSignatureAge,"
        "QuickScanAge,FullScanAge | ConvertTo-Json -Compress"
    ),
)

PS_DEFENDER_THREATS = PSCommand(
    name="defender_threats",
    script=(
        "Get-MpThreatDetection | Select-Object ThreatID,ThreatStatusID,"
        "InitialDetectionTime,Resources,ActionSuccess,ProcessName | "
        "ConvertTo-Json -Compress"
    ),
)

PS_DEFENDER_EXCLUSIONS = PSCommand(
    name="defender_exclusions",
    script=(
        "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,"
        "ExclusionExtension,DisableRealtimeMonitoring | ConvertTo-Json -Compress"
    ),
)

PS_FIREWALL_PROFILES = PSCommand(
    name="firewall_profiles",
    script=(
        "Get-NetFirewallProfile | Select-Object Name,Enabled,"
        "DefaultInboundAction,DefaultOutboundAction,LogBlocked,LogAllowed | "
        "ConvertTo-Json -Compress"
    ),
)

PS_FIREWALL_ALLOW_RULES = PSCommand(
    name="firewall_allow_rules",
    script=(
        "Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | "
        "Select-Object -First 500 Name,DisplayName,Profile,Program | "
        "ConvertTo-Json -Compress"
    ),
)

PS_SCHEDULED_TASKS = PSCommand(
    name="scheduled_tasks",
    script=(
        "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | "
        "Select-Object TaskName,TaskPath,@{N='Actions';E={"
        "($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '}},"
        "@{N='Author';E={$_.Author}} | ConvertTo-Json -Compress"
    ),
)

PS_SERVICES = PSCommand(
    name="services",
    script=(
        "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,"
        "StartMode,PathName,StartName | ConvertTo-Json -Compress"
    ),
)

PS_USB_DEVICES = PSCommand(
    name="usb_devices",
    script=(
        "Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } | "
        "Select-Object DeviceID,Model,SerialNumber,Size,InterfaceType | "
        "ConvertTo-Json -Compress"
    ),
)

PS_WMI_SUBSCRIPTIONS = PSCommand(
    name="wmi_subscriptions",
    script=(
        "Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer "
        "-ErrorAction SilentlyContinue | Select-Object Name,__CLASS | "
        "ConvertTo-Json -Compress"
    ),
)

PS_SHADOW_COPIES = PSCommand(
    name="shadow_copies",
    script=(
        "Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | "
        "Select-Object ID,InstallDate,VolumeName | ConvertTo-Json -Compress"
    ),
)

# ----------------------------------------------------------------------
# State-changing commands (remediation only — never called by scanners)
# ----------------------------------------------------------------------

PS_ENABLE_REALTIME_MONITORING = PSCommand(
    name="enable_realtime_monitoring",
    script="Set-MpPreference -DisableRealtimeMonitoring $false",
    returns_json=False,
)

PS_DISABLE_REALTIME_MONITORING = PSCommand(
    name="disable_realtime_monitoring",
    script="Set-MpPreference -DisableRealtimeMonitoring $true",
    returns_json=False,
)

PS_ENABLE_ALL_FIREWALL_PROFILES = PSCommand(
    name="enable_all_firewall_profiles",
    script="Set-NetFirewallProfile -All -Enabled True",
    returns_json=False,
)


# ----------------------------------------------------------------------
# Identity and access
#
# All read-only. Nothing here creates, disables, or modifies an account —
# identity changes are remediation, and remediation goes through approval.
# ----------------------------------------------------------------------

PS_LOCAL_USERS = PSCommand(
    name="local_users",
    script=(
        "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,"
        "PasswordExpires,PasswordLastSet,LastLogon,SID,Description | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)

PS_LOCAL_ADMINS = PSCommand(
    name="local_administrators",
    script=(
        # SilentlyContinue because a group member whose source domain is
        # unreachable raises rather than being omitted, and one unresolvable
        # member must not lose the whole membership list.
        "Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | "
        "Select-Object Name,ObjectClass,PrincipalSource | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)

PS_LOCAL_GROUPS = PSCommand(
    name="local_groups",
    script=(
        "Get-LocalGroup | Select-Object Name,Description,SID | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)

PS_PASSWORD_POLICY = PSCommand(
    name="password_policy",
    script="net accounts",
    returns_json=False,
)


# ----------------------------------------------------------------------
# Software inventory and patch level
#
# Read-only. Installing or removing software is remediation and goes through
# approval; nothing here changes what is on the host.
# ----------------------------------------------------------------------

PS_INSTALLED_SOFTWARE = PSCommand(
    name="installed_software",
    script=(
        # Both registry views. A 32-bit application on 64-bit Windows registers
        # under WOW6432Node, and reading only the native view misses roughly
        # half the installed estate on a typical workstation.
        "$paths = @("
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'"
        "); "
        "Get-ItemProperty $paths -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DisplayName } | "
        "Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | "
        "Sort-Object DisplayName -Unique | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)

PS_HOTFIXES = PSCommand(
    name="hotfixes",
    script=(
        "Get-HotFix -ErrorAction SilentlyContinue | "
        "Select-Object HotFixID,Description,InstalledOn | "
        "Sort-Object InstalledOn -Descending | "
        "Select-Object -First 50 | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)

PS_OS_VERSION = PSCommand(
    name="os_version",
    script=(
        "Get-CimInstance Win32_OperatingSystem | "
        "Select-Object Caption,Version,BuildNumber,OSArchitecture,InstallDate | "
        "ConvertTo-Json -Depth 3 -Compress"
    ),
)


class WindowsAPI:
    """
    Async abstraction over Windows inspection interfaces.

    Every subprocess call uses argument lists (never `shell=True`) and runs
    a pre-declared PSCommand, so no caller-controlled string ever reaches a
    shell. Calls are bounded by a timeout and an output size cap.

    On non-Windows hosts `available` is False and callers degrade to a
    no-op rather than raising, so the agent stays testable off-Windows.
    """

    MAX_OUTPUT_BYTES = 8 * 1024 * 1024
    DEFAULT_TIMEOUT = 30

    def __init__(self, timeout: int = DEFAULT_TIMEOUT) -> None:
        self._timeout = timeout

    @property
    def available(self) -> bool:
        return IS_WINDOWS

    async def run_powershell(self, command: PSCommand) -> Optional[Any]:
        """
        Run a pre-declared PowerShell command.

        Returns parsed JSON (dict or list) when the command declares
        returns_json, raw text otherwise, or None when the command fails
        or the host is not Windows.
        """
        if not IS_WINDOWS:
            logger.debug("Skipping PowerShell command %s on non-Windows host", command.name)
            return None

        argv = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-NoLogo",
            "-Command",
            command.script,
        ]

        returncode, stdout, stderr = await run_process(argv, timeout=self._timeout)

        if returncode is None:
            logger.warning("PowerShell command %s did not complete", command.name)
            return None

        if returncode != 0:
            logger.warning(
                "PowerShell command %s exited %s: %s",
                command.name,
                returncode,
                stderr.decode("utf-8", errors="replace")[:500],
            )
            return None

        if len(stdout) > self.MAX_OUTPUT_BYTES:
            logger.warning(
                "PowerShell command %s output exceeded %d bytes — truncating",
                command.name,
                self.MAX_OUTPUT_BYTES,
            )
            stdout = stdout[: self.MAX_OUTPUT_BYTES]

        text = stdout.decode("utf-8", errors="replace").strip()
        if not text:
            return [] if command.returns_json else ""

        if not command.returns_json:
            return text

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse JSON from %s: %s", command.name, exc)
            return None

        # ConvertTo-Json emits a bare object for single results; normalize to a list
        # so callers always iterate the same shape.
        if isinstance(parsed, dict):
            return [parsed]
        return parsed

    # ------------------------------------------------------------------
    # Registry
    # ------------------------------------------------------------------

    async def read_registry_values(self, hive: str, subkey: str) -> dict[str, Any]:
        """
        Enumerate the values of a registry key.

        `hive` is one of HKLM, HKCU, HKU, HKCR. Returns an empty dict when
        the key is absent or unreadable — a missing key is normal, not an error.
        """
        if not IS_WINDOWS:
            return {}
        return await asyncio.to_thread(self._read_registry_values_sync, hive, subkey)

    @staticmethod
    def _read_registry_values_sync(hive: str, subkey: str) -> dict[str, Any]:
        hives = {
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER,
            "HKU": winreg.HKEY_USERS,
            "HKCR": winreg.HKEY_CLASSES_ROOT,
        }
        root = hives.get(hive.upper())
        if root is None:
            raise ValueError(f"Unknown registry hive: {hive}")

        values: dict[str, Any] = {}
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                count = winreg.QueryInfoKey(key)[1]
                for i in range(count):
                    try:
                        name, data, _ = winreg.EnumValue(key, i)
                        values[name] = data
                    except OSError:
                        continue
        except FileNotFoundError:
            return {}
        except PermissionError:
            logger.debug("Access denied reading %s\\%s", hive, subkey)
            return {}
        except OSError as exc:
            logger.debug("Registry read failed for %s\\%s: %s", hive, subkey, exc)
            return {}
        return values

    async def registry_value_exists(self, hive: str, subkey: str, name: str) -> bool:
        values = await self.read_registry_values(hive, subkey)
        return name in values

    # ------------------------------------------------------------------
    # Host facts
    # ------------------------------------------------------------------

    def host_info(self) -> dict[str, str]:
        return {
            "hostname": platform.node(),
            "os_type": platform.system(),
            "os_version": platform.version(),
            "os_release": platform.release(),
            "machine": platform.machine(),
        }


_windows_api: Optional[WindowsAPI] = None


def get_windows_api() -> WindowsAPI:
    global _windows_api
    if _windows_api is None:
        _windows_api = WindowsAPI()
    return _windows_api

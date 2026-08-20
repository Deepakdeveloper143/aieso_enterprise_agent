from __future__ import annotations

import logging
import os
from typing import Any, AsyncIterator

from app.agents.security.scanners.base import (
    BaseScanner,
    LIVING_OFF_THE_LAND_BINARIES,
    ScannerContext,
    in_suspicious_directory,
)
from app.agents.windows_api import (
    PS_SCHEDULED_TASKS,
    PS_SERVICES,
    PS_WMI_SUBSCRIPTIONS,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Autostart extensibility points. Each entry is (hive, subkey, human label).
_RUN_KEYS: tuple[tuple[str, str, str], ...] = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Machine Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "Machine RunOnce"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "User Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "User RunOnce"),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "Machine Run (32-bit)",
    ),
)

# Keys that hijack the startup of other programs rather than adding a new one.
_HIJACK_KEYS: tuple[tuple[str, str, str, str], ...] = (
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Userinit",
        r"c:\windows\system32\userinit.exe,",
    ),
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
        "explorer.exe",
    ),
)

_IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"

_STARTUP_FOLDERS: tuple[str, ...] = (
    r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
    r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
)


class PersistenceScanner(BaseScanner):
    """
    Enumerates autostart extensibility points: registry Run keys, startup
    folders, scheduled tasks, services, Winlogon hijacks, and WMI event
    subscriptions.
    """

    name = "persistence"
    description = "Autostart, scheduled task, service, and WMI persistence detection"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_run_keys(ctx):
            yield finding
        async for finding in self._scan_startup_folders(ctx):
            yield finding
        async for finding in self._scan_winlogon(ctx):
            yield finding
        async for finding in self._scan_ifeo(ctx):
            yield finding
        async for finding in self._scan_scheduled_tasks(ctx):
            yield finding
        async for finding in self._scan_services(ctx):
            yield finding
        async for finding in self._scan_wmi_subscriptions(ctx):
            yield finding

    # ------------------------------------------------------------------

    async def _scan_run_keys(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for hive, subkey, label in _RUN_KEYS:
            values = await ctx.windows_api.read_registry_values(hive, subkey)
            for entry_name, command in values.items():
                command_str = str(command)
                risk = self._assess_autostart_command(command_str)
                if risk is None:
                    continue
                severity, reason, confidence = risk
                yield AgentFinding(
                    finding_type="persistence",
                    severity=severity,
                    title=f"Suspicious autostart entry '{entry_name}' in {label}",
                    description=(
                        f"The registry autostart entry '{entry_name}' under "
                        f"{hive}\\{subkey} runs:\n\n{command_str[:500]}\n\n{reason} "
                        f"Programs registered here execute automatically at logon, "
                        f"which is the most common mechanism for maintaining access "
                        f"across reboots."
                    ),
                    raw_data={
                        "hive": hive,
                        "subkey": subkey,
                        "value_name": entry_name,
                        "command": command_str[:2000],
                        "location_label": label,
                    },
                    mitre_tactic="Persistence",
                    mitre_technique="T1547.001",
                    asset_path=f"{hive}\\{subkey}\\{entry_name}",
                    confidence_score=confidence,
                    tags=["persistence", "registry", "autostart"],
                )

    async def _scan_startup_folders(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for folder_template in _STARTUP_FOLDERS:
            folder = os.path.expandvars(folder_template)
            if not os.path.isdir(folder):
                continue
            try:
                entries = os.listdir(folder)
            except (PermissionError, OSError) as exc:
                logger.debug("Cannot list startup folder %s: %s", folder, exc)
                continue

            for entry in entries:
                if entry.lower() == "desktop.ini":
                    continue
                full_path = os.path.join(folder, entry)
                extension = os.path.splitext(entry)[1].lower()
                if extension not in (".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".hta"):
                    continue
                yield AgentFinding(
                    finding_type="persistence",
                    severity="medium",
                    title=f"Executable in startup folder: {entry}",
                    description=(
                        f"'{full_path}' is placed in a Windows startup folder and will "
                        f"execute automatically when the user logs on. Confirm this is an "
                        f"approved application; startup folders are a low-privilege "
                        f"persistence mechanism requiring no registry access."
                    ),
                    raw_data={"path": full_path, "folder": folder, "extension": extension},
                    mitre_tactic="Persistence",
                    mitre_technique="T1547.001",
                    asset_path=full_path,
                    confidence_score=0.6,
                    tags=["persistence", "startup_folder"],
                )

    async def _scan_winlogon(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for hive, subkey, value_name, expected_prefix in _HIJACK_KEYS:
            values = await ctx.windows_api.read_registry_values(hive, subkey)
            if value_name not in values:
                continue
            actual = str(values[value_name]).strip().lower()
            if actual.startswith(expected_prefix.lower()) and actual.count(",") <= 1:
                continue
            yield AgentFinding(
                finding_type="persistence",
                severity="critical",
                title=f"Winlogon '{value_name}' value has been modified",
                description=(
                    f"The Winlogon '{value_name}' registry value is set to:\n\n"
                    f"{values[value_name]}\n\n"
                    f"The expected value begins with '{expected_prefix}'. A modified "
                    f"Winlogon entry causes an attacker-controlled binary to launch as "
                    f"part of the logon sequence, running with the privileges of every "
                    f"user who signs in."
                ),
                raw_data={
                    "hive": hive,
                    "subkey": subkey,
                    "value_name": value_name,
                    "actual_value": str(values[value_name])[:2000],
                    "expected_prefix": expected_prefix,
                },
                mitre_tactic="Persistence",
                mitre_technique="T1547.004",
                asset_path=f"{hive}\\{subkey}\\{value_name}",
                confidence_score=0.9,
                tags=["persistence", "winlogon", "registry"],
            )

    async def _scan_ifeo(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        """
        Image File Execution Options debuggers hijack a target program: setting
        a Debugger value under IFEO\\<program> launches the debugger instead.
        """
        # The top-level key holds subkeys, not values, so it is not read here —
        # doing so cost a registry round-trip whose result was discarded. Each
        # known-abused target is read directly below instead.
        for target in ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe"):
            subkey = f"{_IFEO_KEY}\\{target}"
            entry = await ctx.windows_api.read_registry_values("HKLM", subkey)
            debugger = entry.get("Debugger")
            if not debugger:
                continue
            yield AgentFinding(
                finding_type="persistence",
                severity="critical",
                title=f"Accessibility binary hijacked via IFEO debugger: {target}",
                description=(
                    f"An Image File Execution Options debugger is registered for "
                    f"'{target}':\n\n{debugger}\n\n"
                    f"This redirects execution of an accessibility feature reachable from "
                    f"the Windows lock screen, granting SYSTEM-level command execution "
                    f"without authenticating. This is a well-known backdoor technique."
                ),
                raw_data={"target": target, "debugger": str(debugger)[:2000], "subkey": subkey},
                mitre_tactic="Persistence",
                mitre_technique="T1546.008",
                asset_path=f"HKLM\\{subkey}",
                confidence_score=0.97,
                tags=["persistence", "ifeo", "accessibility_backdoor"],
            )

    async def _scan_scheduled_tasks(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        tasks = await ctx.windows_api.run_powershell(PS_SCHEDULED_TASKS)
        if not tasks:
            return
        for task in tasks:
            if not isinstance(task, dict):
                continue
            actions = str(task.get("Actions") or "")
            if not actions.strip():
                continue

            task_path = str(task.get("TaskPath") or "")
            # Tasks under \Microsoft\Windows\ ship with the OS and legitimately
            # invoke rundll32 and other LOLBins. Applying the generic heuristic
            # to them buries real detections under dozens of built-in tasks, so
            # they are held to the stricter test below.
            is_builtin = task_path.lower().startswith(r"\microsoft\windows")
            risk = self._assess_autostart_command(actions, strict=is_builtin)
            if risk is None:
                continue
            severity, reason, confidence = risk
            task_name = task.get("TaskName") or "unknown"
            yield AgentFinding(
                finding_type="persistence",
                severity=severity,
                title=f"Suspicious scheduled task: {task_name}",
                description=(
                    f"Scheduled task '{task.get('TaskPath', '')}{task_name}' executes:\n\n"
                    f"{actions[:500]}\n\n{reason} Scheduled tasks survive reboots and can "
                    f"run with elevated privileges, making them a durable persistence "
                    f"mechanism."
                ),
                raw_data={
                    "task_name": task_name,
                    "task_path": task.get("TaskPath"),
                    "actions": actions[:2000],
                    "author": task.get("Author"),
                },
                mitre_tactic="Persistence",
                mitre_technique="T1053.005",
                asset_path=f"{task.get('TaskPath', '')}{task_name}",
                confidence_score=confidence,
                tags=["persistence", "scheduled_task"],
            )

    async def _scan_services(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        services = await ctx.windows_api.run_powershell(PS_SERVICES)
        if not services:
            return
        for service in services:
            if not isinstance(service, dict):
                continue
            path = str(service.get("PathName") or "")
            if not path:
                continue

            name = service.get("Name") or "unknown"

            if in_suspicious_directory(path):
                yield AgentFinding(
                    finding_type="persistence",
                    severity="high",
                    title=f"Service '{name}' runs a binary from a user-writable directory",
                    description=(
                        f"The Windows service '{name}' ({service.get('DisplayName')}) "
                        f"executes:\n\n{path[:500]}\n\n"
                        f"Services normally run from Program Files or System32. A service "
                        f"binary in a user-writable location can be replaced by an "
                        f"unprivileged user and is a common persistence and privilege "
                        f"escalation vector."
                    ),
                    raw_data={
                        "service_name": name,
                        "display_name": service.get("DisplayName"),
                        "path": path[:2000],
                        "state": service.get("State"),
                        "start_mode": service.get("StartMode"),
                        "run_as": service.get("StartName"),
                    },
                    mitre_tactic="Persistence",
                    mitre_technique="T1543.003",
                    asset_path=path,
                    confidence_score=0.8,
                    tags=["persistence", "service"],
                )

            # Unquoted path containing spaces allows binary planting hijack.
            if self._has_unquoted_path_vulnerability(path):
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity="medium",
                    title=f"Service '{name}' has an unquoted executable path",
                    description=(
                        f"The service '{name}' has the unquoted path:\n\n{path[:500]}\n\n"
                        f"Because the path contains spaces and is not quoted, Windows will "
                        f"attempt to execute each space-delimited prefix in turn. An "
                        f"attacker who can write to an intermediate directory can plant a "
                        f"binary that runs with the service's privileges."
                    ),
                    raw_data={
                        "service_name": name,
                        "path": path[:2000],
                        "start_mode": service.get("StartMode"),
                    },
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1574.009",
                    asset_path=path,
                    confidence_score=0.75,
                    tags=["misconfiguration", "service", "unquoted_path"],
                )

    async def _scan_wmi_subscriptions(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        consumers = await ctx.windows_api.run_powershell(PS_WMI_SUBSCRIPTIONS)
        if not consumers:
            return
        for consumer in consumers:
            if not isinstance(consumer, dict):
                continue
            class_name = str(consumer.get("__CLASS") or "")
            # CommandLineEventConsumer and ActiveScriptEventConsumer execute code;
            # other consumer types (log, SMTP) are far less commonly abused.
            if class_name not in ("CommandLineEventConsumer", "ActiveScriptEventConsumer"):
                continue
            yield AgentFinding(
                finding_type="persistence",
                severity="high",
                title=f"WMI event consumer registered: {consumer.get('Name')}",
                description=(
                    f"A WMI event consumer of type '{class_name}' named "
                    f"'{consumer.get('Name')}' is registered. WMI event subscriptions "
                    f"execute code in response to system events and persist across "
                    f"reboots without any file on disk or registry autostart entry, "
                    f"making them a stealthy and frequently overlooked persistence "
                    f"mechanism."
                ),
                raw_data={"name": consumer.get("Name"), "class": class_name},
                mitre_tactic="Persistence",
                mitre_technique="T1546.003",
                asset_path=f"root/subscription:{class_name}.Name={consumer.get('Name')}",
                confidence_score=0.85,
                tags=["persistence", "wmi", "fileless"],
            )

    # ------------------------------------------------------------------

    @staticmethod
    def _assess_autostart_command(command: str, strict: bool = False) -> tuple[str, str, float] | None:
        """
        Classify an autostart command. Returns (severity, reason, confidence)
        or None when the command looks routine.

        `strict` suppresses the weaker location and LOLBin heuristics, keeping
        only signals that are suspicious regardless of context. It is used for
        entries that are known-good by provenance, such as OS built-in tasks.
        """
        lowered = command.lower()

        if any(marker in lowered for marker in ("-enc ", "-encodedcommand", "frombase64string")):
            return (
                "critical",
                "The command contains an encoded payload, which conceals its true content.",
                0.93,
            )

        if any(marker in lowered for marker in ("downloadstring", "downloadfile", "invoke-webrequest")):
            return (
                "critical",
                "The command downloads and executes remote content at startup.",
                0.9,
            )

        if strict:
            return None

        if in_suspicious_directory(lowered):
            return (
                "high",
                "The referenced binary lives in a user-writable directory.",
                0.78,
            )

        executable = os.path.basename(lowered.strip('"').split()[0]) if lowered.strip() else ""
        if executable in LIVING_OFF_THE_LAND_BINARIES:
            return (
                "high",
                f"The entry invokes '{executable}', a signed binary commonly abused to "
                f"proxy execution of attacker code.",
                0.75,
            )

        return None

    @staticmethod
    def _has_unquoted_path_vulnerability(path: str) -> bool:
        stripped = path.strip()
        if stripped.startswith('"'):
            return False
        # Only the executable portion matters; arguments after .exe are irrelevant.
        lowered = stripped.lower()
        exe_index = lowered.find(".exe")
        if exe_index == -1:
            return False
        executable = stripped[: exe_index + 4]
        if " " not in executable:
            return False
        # Paths under System32 are protected by ACLs, so planting is not feasible.
        return not lowered.startswith(r"c:\windows\system32")

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from app.agents.windows_api import PSCommand, WindowsAPI

logger = logging.getLogger(__name__)


def _split_registry_key(key: str) -> tuple[str, str]:
    """Split a "HIVE\\subkey" fixture entry back into its two parts."""
    hive, _, subkey = key.replace("/", "\\").partition("\\")
    return hive, subkey

# ----------------------------------------------------------------------
# A synthetic host.
#
# Evaluating a detection agent needs a machine whose state is known exactly.
# Running against the developer's laptop measures the laptop, not the agent:
# the answer key changes every time Windows updates, and a case that "passes"
# may only be passing because the condition it tests is absent.
#
# `WindowsAPI` is the seam every host query already goes through — PowerShell
# and the registry — so a substitute implementation gives the scanners a
# machine that is whatever the fixture says it is, with no changes to the
# scanners themselves.
# ----------------------------------------------------------------------


@dataclass
class HostFixture:
    """
    A described machine.

    Responses are keyed by the PowerShell command's `name`, and registry reads
    by "HIVE\\subkey". A query with no entry returns the *empty* answer for its
    shape rather than raising, which mirrors the real API's behaviour when a
    key is absent or a cmdlet is unavailable — and means a fixture only has to
    describe the part of the host its case is about.
    """

    name: str
    description: str = ""
    available: bool = True
    powershell: dict[str, Any] = field(default_factory=dict)
    registry: dict[str, dict[str, Any]] = field(default_factory=dict)
    host: dict[str, str] = field(
        default_factory=lambda: {
            "hostname": "EVAL-HOST",
            "platform": "Windows",
            "release": "11",
            "version": "10.0.22631",
        }
    )
    # Commands that should raise, for cases that assert an agent survives a
    # host query failing rather than reporting a phantom finding.
    failing_commands: frozenset[str] = frozenset()

    def registry_key(self, hive: str, subkey: str) -> str:
        """
        Normalize a hive and subkey into a lookup key.

        Case-folded because the Windows registry is case-insensitive, and a
        fixture that is not would fail a case for a reason that has nothing to
        do with the agent: a scanner reading `SOFTWARE\\Microsoft\\...` would
        silently miss a fixture written as `Software\\Microsoft\\...` and the
        result would look like a detection regression.
        """
        return f"{hive}\\{subkey}".lower().replace("/", "\\")


class FixtureWindowsAPI(WindowsAPI):
    """
    A `WindowsAPI` backed by a fixture instead of the operating system.

    Subclasses the real class rather than duck-typing it so that a method
    added to `WindowsAPI` later is inherited here too. If that new method
    reaches the real host during an evaluation the result is a case that
    passes or fails based on the machine it ran on — which is precisely the
    failure mode this exists to prevent — so the subprocess and registry entry
    points are all overridden below.
    """

    def __init__(self, fixture: HostFixture) -> None:
        super().__init__()
        self._fixture = fixture
        self.calls: list[str] = []
        # Re-keyed once at construction so lookups match however the fixture
        # author happened to capitalize the path.
        self._registry = {
            fixture.registry_key(*_split_registry_key(key)): values
            for key, values in fixture.registry.items()
        }

    @property
    def available(self) -> bool:
        return self._fixture.available

    async def run_powershell(self, command: PSCommand) -> Optional[Any]:
        self.calls.append(f"ps:{command.name}")

        if command.name in self._fixture.failing_commands:
            logger.debug("Fixture %s: command %s configured to fail", self._fixture.name, command.name)
            return None

        if command.name not in self._fixture.powershell:
            # None is what the real implementation returns when a cmdlet is
            # missing or the command fails, and scanners are written to treat
            # it as "no information" rather than "nothing found".
            return None

        return self._fixture.powershell[command.name]

    async def read_registry_values(self, hive: str, subkey: str) -> dict[str, Any]:
        key = self._fixture.registry_key(hive, subkey)
        self.calls.append(f"reg:{key}")
        return dict(self._registry.get(key, {}))

    async def registry_value_exists(self, hive: str, subkey: str, name: str) -> bool:
        values = await self.read_registry_values(hive, subkey)
        return name in values

    def host_info(self) -> dict[str, str]:
        return dict(self._fixture.host)


# ----------------------------------------------------------------------
# Reusable host states
# ----------------------------------------------------------------------

def healthy_defender_status() -> dict[str, Any]:
    """Every protection on, signatures current — the shape of a well-run host."""
    return {
        "RealTimeProtectionEnabled": True,
        "AntivirusEnabled": True,
        "BehaviorMonitorEnabled": True,
        "OnAccessProtectionEnabled": True,
        "AntispywareEnabled": True,
        "IoavProtectionEnabled": True,
        "NISEnabled": True,
        "TamperProtectionSource": "Intune",
        "AntivirusSignatureAge": 0,
        "AntispywareSignatureAge": 0,
        "AMServiceEnabled": True,
        "IsTamperProtected": True,
    }


def healthy_firewall_profiles() -> list[dict[str, Any]]:
    return [
        {"Name": "Domain", "Enabled": True, "DefaultInboundAction": "Block"},
        {"Name": "Private", "Enabled": True, "DefaultInboundAction": "Block"},
        {"Name": "Public", "Enabled": True, "DefaultInboundAction": "Block"},
    ]


def clean_host() -> HostFixture:
    """
    A machine with nothing wrong with it.

    The most important fixture in the suite. Recall is easy to inflate by
    lowering thresholds until everything trips; a clean host is what stops
    that, because an agent tuned to detect anything will light up here and the
    false-positive count will say so.
    """
    return HostFixture(
        name="clean_windows_host",
        description="A correctly configured Windows 11 endpoint with no seeded findings.",
        powershell={
            "defender_status": healthy_defender_status(),
            "defender_threats": [],
            "defender_exclusions": {
                "ExclusionPath": [],
                "ExclusionExtension": [],
                "ExclusionProcess": [],
            },
            "firewall_profiles": healthy_firewall_profiles(),
            "firewall_allow_rules": [],
            "scheduled_tasks": [],
            "services": [],
            "usb_devices": [],
            "wmi_subscriptions": [],
            "shadow_copies": [{"ID": "{1}"}],
        },
        registry={},
    )


def defender_disabled_host() -> HostFixture:
    """Real-time protection and the antivirus engine both off."""
    status = healthy_defender_status()
    status["RealTimeProtectionEnabled"] = False
    status["AntivirusEnabled"] = False

    fixture = clean_host()
    fixture.name = "defender_disabled"
    fixture.description = (
        "Microsoft Defender real-time protection and the antivirus engine are disabled."
    )
    fixture.powershell["defender_status"] = status
    return fixture


def stale_signatures_host() -> HostFixture:
    """Protections on, but definitions weeks old."""
    status = healthy_defender_status()
    status["AntivirusSignatureAge"] = 21
    status["AntispywareSignatureAge"] = 21

    fixture = clean_host()
    fixture.name = "stale_signatures"
    fixture.description = "Defender is enabled but its signatures are three weeks old."
    fixture.powershell["defender_status"] = status
    return fixture


def firewall_disabled_host() -> HostFixture:
    """The public profile off — the one that matters on untrusted networks."""
    profiles = healthy_firewall_profiles()
    profiles[2] = {"Name": "Public", "Enabled": False, "DefaultInboundAction": "Allow"}

    fixture = clean_host()
    fixture.name = "firewall_public_disabled"
    fixture.description = "The public firewall profile is disabled and defaults to allow."
    fixture.powershell["firewall_profiles"] = profiles
    return fixture


def run_key_persistence_host() -> HostFixture:
    """A payload staged in Temp and launched from a Run key."""
    fixture = clean_host()
    fixture.name = "run_key_persistence"
    fixture.description = (
        "A dropped executable in the user temp directory is launched from a "
        "HKCU Run key at every logon."
    )
    fixture.registry = {
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": {
            "SecurityUpdater": r"C:\Users\bob\AppData\Local\Temp\svch0st.exe",
        }
    }
    return fixture


def unavailable_host() -> HostFixture:
    """
    A host where the Windows API cannot be reached at all.

    Present so the suite asserts the agent degrades rather than fabricates: no
    findings is the correct answer when nothing could be inspected, and an
    agent that reports "firewall disabled" because it could not read the
    firewall is worse than one that reports nothing.
    """
    fixture = HostFixture(
        name="windows_api_unavailable",
        description="The host is not Windows, or the Windows API is unreachable.",
        available=False,
    )
    return fixture

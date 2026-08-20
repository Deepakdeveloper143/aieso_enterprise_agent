from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# MITRE ATT&CK technique catalogue.
#
# A curated subset rather than the full matrix: these are the techniques the
# shipped scanners can actually produce, and every entry here is one a detection
# in this codebase maps onto. A complete import would be mostly dead weight and
# would create the impression of coverage the agents do not have.
#
# Held as data rather than fetched, so the mapping works air-gapped and does not
# change under a running deployment. Techniques do get revised — `revoked_by`
# exists so an ID an old finding recorded still resolves to something.
# ----------------------------------------------------------------------

_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass(frozen=True)
class Technique:
    """One ATT&CK technique, with what it means for urgency."""

    technique_id: str
    name: str
    tactic: str
    description: str
    # Techniques that establish durable or privileged access are more urgent
    # than those that merely gather information, independent of the severity a
    # scanner assigned. Used to explain a risk uplift, never to set it alone.
    grants_persistence: bool = False
    grants_privilege: bool = False
    impairs_defenses: bool = False
    is_destructive: bool = False
    revoked_by: Optional[str] = None

    @property
    def is_sub_technique(self) -> bool:
        return "." in self.technique_id

    @property
    def parent_id(self) -> str:
        return self.technique_id.split(".")[0]


_TACTIC_ORDER: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


def _t(
    technique_id: str,
    name: str,
    tactic: str,
    description: str,
    **flags: bool,
) -> Technique:
    return Technique(technique_id, name, tactic, description, **flags)


CATALOGUE: dict[str, Technique] = {
    technique.technique_id: technique
    for technique in (
        # --- Execution -------------------------------------------------
        _t("T1059", "Command and Scripting Interpreter", "Execution",
           "Execution of commands through a shell or scripting engine."),
        _t("T1059.001", "PowerShell", "Execution",
           "PowerShell used to execute commands, frequently encoded to hide intent."),
        _t("T1059.003", "Windows Command Shell", "Execution",
           "cmd.exe used to run commands or chain further tooling."),
        _t("T1204", "User Execution", "Execution",
           "Code that runs because a user opened or ran something."),
        # --- Persistence -----------------------------------------------
        _t("T1547", "Boot or Logon Autostart Execution", "Persistence",
           "Code registered to run automatically at boot or logon.",
           grants_persistence=True),
        _t("T1547.001", "Registry Run Keys / Startup Folder", "Persistence",
           "An autostart entry in a Run key or the Startup folder.",
           grants_persistence=True),
        _t("T1547.004", "Winlogon Helper DLL", "Persistence",
           "Winlogon configured to load attacker code during logon.",
           grants_persistence=True, grants_privilege=True),
        _t("T1543", "Create or Modify System Process", "Persistence",
           "A service created or altered to run attacker code.",
           grants_persistence=True, grants_privilege=True),
        _t("T1543.003", "Windows Service", "Persistence",
           "A Windows service installed or repurposed for persistence.",
           grants_persistence=True, grants_privilege=True),
        _t("T1053", "Scheduled Task/Job", "Persistence",
           "A scheduled task registered to re-run code.",
           grants_persistence=True),
        _t("T1053.005", "Scheduled Task", "Persistence",
           "A Windows scheduled task used to maintain access.",
           grants_persistence=True),
        _t("T1546", "Event Triggered Execution", "Persistence",
           "Code bound to a system event so it runs when that event occurs.",
           grants_persistence=True),
        _t("T1546.003", "WMI Event Subscription", "Persistence",
           "A WMI event consumer that executes on a trigger — fileless and easily missed.",
           grants_persistence=True, grants_privilege=True),
        _t("T1546.008", "Accessibility Features", "Persistence",
           "An accessibility binary hijacked to yield a shell before logon.",
           grants_persistence=True, grants_privilege=True),
        _t("T1037", "Boot or Logon Initialization Scripts", "Persistence",
           "Logon scripts used to re-establish access.", grants_persistence=True),
        # --- Privilege Escalation ---------------------------------------
        _t("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation",
           "A vulnerability exploited to gain higher privileges.", grants_privilege=True),
        _t("T1078", "Valid Accounts", "Privilege Escalation",
           "Legitimate credentials used to operate with granted privileges.",
           grants_privilege=True, grants_persistence=True),
        # --- Defense Evasion ---------------------------------------------
        _t("T1562", "Impair Defenses", "Defense Evasion",
           "Security controls disabled or weakened.", impairs_defenses=True),
        _t("T1562.001", "Disable or Modify Tools", "Defense Evasion",
           "Endpoint protection disabled, or exclusions added to blind it.",
           impairs_defenses=True),
        _t("T1562.004", "Disable or Modify System Firewall", "Defense Evasion",
           "Host firewall disabled or opened up.", impairs_defenses=True),
        _t("T1036", "Masquerading", "Defense Evasion",
           "A file or process disguised to look legitimate."),
        _t("T1036.005", "Match Legitimate Name or Location", "Defense Evasion",
           "A binary named after a trusted system process, running elsewhere."),
        _t("T1027", "Obfuscated Files or Information", "Defense Evasion",
           "Payloads encoded or packed to defeat inspection."),
        _t("T1112", "Modify Registry", "Defense Evasion",
           "Registry changes used to weaken controls or hide activity."),
        _t("T1218", "System Binary Proxy Execution", "Defense Evasion",
           "A signed Microsoft binary used to run attacker code (LOLBin)."),
        _t("T1553", "Subvert Trust Controls", "Defense Evasion",
           "Trust mechanisms — certificates, signing — undermined."),
        # --- Credential Access -------------------------------------------
        _t("T1003", "OS Credential Dumping", "Credential Access",
           "Credential material extracted from the operating system.",
           grants_privilege=True),
        _t("T1552", "Unsecured Credentials", "Credential Access",
           "Credentials found stored in the clear."),
        _t("T1552.001", "Credentials In Files", "Credential Access",
           "Secrets committed to files or source control."),
        # --- Discovery -----------------------------------------------------
        _t("T1046", "Network Service Discovery", "Discovery",
           "Services enumerated across the network."),
        _t("T1057", "Process Discovery", "Discovery",
           "Running processes enumerated to orient on the host."),
        _t("T1518", "Software Discovery", "Discovery",
           "Installed software enumerated, often to find security tooling."),
        # --- Lateral Movement -----------------------------------------------
        _t("T1021", "Remote Services", "Lateral Movement",
           "Remote access services used to move between hosts."),
        _t("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement",
           "Administrative shares used to move laterally."),
        # --- Command and Control ---------------------------------------------
        _t("T1071", "Application Layer Protocol", "Command and Control",
           "C2 traffic blended into ordinary application protocols."),
        _t("T1071.004", "DNS", "Command and Control",
           "DNS used as a covert channel for command and control."),
        _t("T1090", "Proxy", "Command and Control",
           "Traffic relayed through a proxy to obscure its destination."),
        _t("T1571", "Non-Standard Port", "Command and Control",
           "A known protocol served on an unexpected port."),
        _t("T1573", "Encrypted Channel", "Command and Control",
           "C2 traffic encrypted to defeat inspection."),
        _t("T1105", "Ingress Tool Transfer", "Command and Control",
           "Additional tooling downloaded onto the host."),
        # --- Exfiltration ------------------------------------------------------
        _t("T1041", "Exfiltration Over C2 Channel", "Exfiltration",
           "Data removed over the existing command channel."),
        _t("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration",
           "Data removed over a protocol other than the C2 channel."),
        _t("T1052", "Exfiltration Over Physical Medium", "Exfiltration",
           "Data copied to removable media."),
        # --- Impact --------------------------------------------------------------
        _t("T1486", "Data Encrypted for Impact", "Impact",
           "Files encrypted to deny access — the ransomware payload itself.",
           is_destructive=True),
        _t("T1490", "Inhibit System Recovery", "Impact",
           "Shadow copies or backups destroyed to prevent recovery.",
           is_destructive=True),
        _t("T1489", "Service Stop", "Impact",
           "Services stopped to enable encryption or cause disruption.",
           is_destructive=True),
        _t("T1485", "Data Destruction", "Impact",
           "Data deliberately destroyed.", is_destructive=True),
    )
}


def is_valid_technique_id(value: Optional[str]) -> bool:
    return bool(value) and bool(_TECHNIQUE_ID.match(value.strip()))


def lookup(technique_id: Optional[str]) -> Optional[Technique]:
    """
    Resolve a technique, falling back to its parent.

    A scanner may report a sub-technique that is not catalogued while its
    parent is. Returning the parent is better than returning nothing: the
    tactic and the broad meaning are still correct, and an uncatalogued
    sub-technique is a gap in this file rather than in the detection.
    """
    if not technique_id:
        return None
    normalized = technique_id.strip().upper()

    found = CATALOGUE.get(normalized)
    if found is not None:
        if found.revoked_by:
            return CATALOGUE.get(found.revoked_by, found)
        return found

    if "." in normalized:
        return CATALOGUE.get(normalized.split(".")[0])
    return None


def tactic_for(technique_id: Optional[str]) -> Optional[str]:
    technique = lookup(technique_id)
    return technique.tactic if technique else None


def kill_chain_position(tactic: Optional[str]) -> Optional[int]:
    """
    How far along the attack lifecycle a tactic sits.

    Used to order a set of findings into a plausible narrative. It is an
    ordering aid, not a claim about causation — two findings at different
    positions may be unrelated, and the correlator says so.
    """
    if not tactic:
        return None
    try:
        return _TACTIC_ORDER.index(tactic)
    except ValueError:
        return None


def describe(technique_id: Optional[str]) -> dict[str, object]:
    """A JSON-friendly description, empty when the technique is unknown."""
    technique = lookup(technique_id)
    if technique is None:
        return {}
    return {
        "technique_id": technique.technique_id,
        "name": technique.name,
        "tactic": technique.tactic,
        "description": technique.description,
        "kill_chain_position": kill_chain_position(technique.tactic),
        "grants_persistence": technique.grants_persistence,
        "grants_privilege": technique.grants_privilege,
        "impairs_defenses": technique.impairs_defenses,
        "is_destructive": technique.is_destructive,
        # ATT&CK Navigator and most SOC tooling link by ID, and the URL form is
        # stable, so it is derived rather than stored per entry.
        "reference": (
            f"https://attack.mitre.org/techniques/"
            f"{technique.technique_id.replace('.', '/')}/"
        ),
    }


def tactics() -> tuple[str, ...]:
    return _TACTIC_ORDER


def catalogue_size() -> int:
    return len(CATALOGUE)

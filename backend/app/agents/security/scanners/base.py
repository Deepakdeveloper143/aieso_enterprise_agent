from __future__ import annotations

import logging
import os

# BaseScanner and ScannerContext are shared with the other agents. They are
# re-exported here so existing security-scanner imports keep working.
from app.agents.scanner_base import BaseScanner, ScannerContext

logger = logging.getLogger(__name__)

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "SUSPICIOUS_DIRECTORIES",
    "LIVING_OFF_THE_LAND_BINARIES",
    "PROTECTED_SYSTEM_BINARIES",
    "TRUSTED_PATH_PREFIXES",
    "OFFICE_PARENTS",
    "SHELL_PROCESSES",
    "expand_env",
    "in_suspicious_directory",
    "in_trusted_path",
    "is_masquerading",
    "has_double_extension",
]


# ----------------------------------------------------------------------
# Endpoint-specific heuristics
# ----------------------------------------------------------------------

def expand_env(path: str) -> str:
    return os.path.expandvars(path)


# Directories that are writable by unprivileged users and therefore common
# staging grounds for dropped payloads.
SUSPICIOUS_DIRECTORIES: tuple[str, ...] = (
    r"\appdata\local\temp",
    r"\appdata\roaming",
    r"\windows\temp",
    r"\users\public",
    r"\programdata",
    r"\downloads",
    r"\$recycle.bin",
)

# Signed Microsoft binaries frequently abused to proxy execution (LOLBins).
LIVING_OFF_THE_LAND_BINARIES: frozenset[str] = frozenset({
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "wmic.exe",
    "cscript.exe",
    "wscript.exe",
    "installutil.exe",
    "msbuild.exe",
    "regasm.exe",
    "regsvcs.exe",
    "odbcconf.exe",
    "cmstp.exe",
    "msiexec.exe",
    "forfiles.exe",
    "pcalua.exe",
    "hh.exe",
})

# System binaries that only ever run from a specific directory. Anything with
# these names running elsewhere is masquerading.
#
# The allowed directory is per-binary, not global: explorer.exe legitimately
# lives in C:\Windows rather than System32, so a single shared allowlist would
# report every healthy desktop session as a critical compromise.
PROTECTED_SYSTEM_BINARIES: dict[str, tuple[str, ...]] = {
    "svchost.exe": (r"\windows\system32", r"\windows\syswow64"),
    "lsass.exe": (r"\windows\system32",),
    "csrss.exe": (r"\windows\system32",),
    "services.exe": (r"\windows\system32",),
    "winlogon.exe": (r"\windows\system32",),
    "smss.exe": (r"\windows\system32",),
    "wininit.exe": (r"\windows\system32",),
    "spoolsv.exe": (r"\windows\system32",),
    "taskhostw.exe": (r"\windows\system32",),
    "dwm.exe": (r"\windows\system32",),
    "conhost.exe": (r"\windows\system32",),
    "explorer.exe": (r"\windows\explorer.exe", r"\windows\syswow64"),
    "runtimebroker.exe": (r"\windows\system32",),
    "sihost.exe": (r"\windows\system32",),
}

# Vendor directories that sit inside otherwise user-writable trees but are
# ACL-protected and host legitimate signed software. Without these, endpoint
# protection products — which deliberately run from ProgramData — are reported
# as threats by the very agent meant to complement them.
TRUSTED_PATH_PREFIXES: tuple[str, ...] = (
    r"\programdata\microsoft\windows defender",
    r"\programdata\microsoft\windows security health",
    r"\programdata\microsoft\edgeupdate",
    r"\programdata\package cache",
    "\\program files\\",
    "\\program files (x86)\\",
)


def in_trusted_path(path: str | None) -> bool:
    if not path:
        return False
    return any(marker in path.lower() for marker in TRUSTED_PATH_PREFIXES)


def is_masquerading(name: str, exe: str | None) -> bool:
    """True when a protected system binary is running outside its allowed location."""
    allowed = PROTECTED_SYSTEM_BINARIES.get(name.lower())
    if allowed is None or not exe:
        return False
    lowered = exe.lower()
    return not any(marker in lowered for marker in allowed)

# Office applications spawning shells is a hallmark of macro-based intrusion.
OFFICE_PARENTS: frozenset[str] = frozenset({
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "onenote.exe",
    "visio.exe",
})

SHELL_PROCESSES: frozenset[str] = frozenset({
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
})


def in_suspicious_directory(path: str | None) -> bool:
    """True for user-writable staging directories, excluding trusted vendor paths."""
    if not path:
        return False
    if in_trusted_path(path):
        return False
    lowered = path.lower()
    return any(marker in lowered for marker in SUSPICIOUS_DIRECTORIES)


def has_double_extension(path: str | None) -> bool:
    """Detect names like invoice.pdf.exe used to disguise executables."""
    if not path:
        return False
    name = os.path.basename(path).lower()
    parts = name.split(".")
    if len(parts) < 3:
        return False
    decoy_extensions = {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "txt", "jpg", "jpeg", "png", "gif", "zip", "rar", "csv",
    }
    executable_extensions = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "vbs", "hta"}
    return parts[-2] in decoy_extensions and parts[-1] in executable_extensions

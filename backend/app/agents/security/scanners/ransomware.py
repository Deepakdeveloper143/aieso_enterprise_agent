from __future__ import annotations

import logging
import os
import re
import time
from collections import defaultdict
from typing import Any, AsyncIterator

import psutil

from app.agents.security.scanners.base import BaseScanner, ScannerContext
from app.agents.windows_api import PS_SHADOW_COPIES
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Commands that destroy recovery points. These appear in nearly every
# ransomware playbook immediately before encryption begins.
_RECOVERY_DESTRUCTION_PATTERNS: tuple[tuple[re.Pattern, str], ...] = (
    (
        re.compile(r"vssadmin.{0,40}delete\s+shadows", re.IGNORECASE),
        "deleting Volume Shadow Copies, which removes the ability to restore "
        "previous file versions",
    ),
    (
        re.compile(r"wmic.{0,30}shadowcopy.{0,20}delete", re.IGNORECASE),
        "deleting shadow copies through WMI",
    ),
    (
        re.compile(r"bcdedit.{0,60}(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", re.IGNORECASE),
        "disabling Windows recovery mode so the system cannot self-repair",
    ),
    (
        re.compile(r"wbadmin.{0,30}delete\s+(catalog|systemstatebackup|backup)", re.IGNORECASE),
        "deleting Windows Backup catalogs",
    ),
    (
        re.compile(r"cipher\s+/w", re.IGNORECASE),
        "wiping free space to prevent forensic recovery of deleted files",
    ),
    (
        re.compile(r"schtasks.{0,40}/delete.{0,30}(systemrestore|restorepoint)", re.IGNORECASE),
        "removing scheduled system restore point creation",
    ),
    (
        re.compile(r"Disable-ComputerRestore", re.IGNORECASE),
        "disabling System Restore",
    ),
)

# Ransom note filenames observed across major families. Matched case-insensitively.
_RANSOM_NOTE_PATTERNS: tuple[re.Pattern, ...] = (
    re.compile(r"^.{0,20}(readme|read_me|read-me).{0,20}\.(txt|html|hta)$", re.IGNORECASE),
    re.compile(r"^.{0,20}(decrypt|how.{0,3}to.{0,3}decrypt|recover.{0,3}files).{0,20}\.(txt|html|hta)$", re.IGNORECASE),
    re.compile(r"^.{0,20}(restore.{0,3}files|your.{0,3}files).{0,20}\.(txt|html|hta)$", re.IGNORECASE),
    re.compile(r"^!+.{0,30}(recovery|decrypt|readme).{0,30}!*\.(txt|html|hta)$", re.IGNORECASE),
)

# Extensions appended by known ransomware families during encryption.
_ENCRYPTED_EXTENSIONS: frozenset[str] = frozenset({
    ".locked", ".encrypted", ".crypt", ".crypted", ".cryp1", ".enc",
    ".locky", ".zepto", ".odin", ".cerber", ".wannacry", ".wncry", ".wcry",
    ".ryk", ".ryuk", ".conti", ".lockbit", ".abcd", ".djvu", ".hese",
    ".makop", ".phobos", ".mallox", ".basta", ".royal", ".akira",
})

# Directories most likely to contain user documents targeted for encryption.
_MONITORED_TEMPLATES: tuple[str, ...] = (
    r"%USERPROFILE%\Documents",
    r"%USERPROFILE%\Desktop",
    r"%USERPROFILE%\Pictures",
    r"%PUBLIC%\Documents",
)

# A burst of modifications inside this window across this many files is the
# signature of an encryption run in progress.
_BURST_WINDOW_SECONDS = 300
_BURST_FILE_THRESHOLD = 40
_MAX_FILES_SAMPLED = 4000
_MAX_DEPTH = 4


class RansomwareScanner(BaseScanner):
    """
    Detects ransomware activity through behavioral indicators rather than
    signatures: recovery-destruction commands, ransom notes, encrypted file
    extensions, mass-modification bursts, and missing shadow copies.
    """

    name = "ransomware"
    description = "Behavioral ransomware detection"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        # Both steps below are blocking (process enumeration and a filesystem
        # walk), so they run in worker threads to keep the event loop free.
        for finding in await self.run_blocking(self._scan_recovery_destruction):
            yield finding
        for finding in await self.run_blocking(self._scan_filesystem):
            yield finding
        async for finding in self._scan_shadow_copies(ctx):
            yield finding

    # ------------------------------------------------------------------

    def _scan_recovery_destruction(self) -> list[AgentFinding]:
        """Look for running processes destroying backups or recovery points."""
        findings: list[AgentFinding] = []

        for proc in psutil.process_iter(["pid", "name", "cmdline", "username"]):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            cmdline = " ".join(info.get("cmdline") or [])
            if not cmdline:
                continue

            for pattern, behavior in _RECOVERY_DESTRUCTION_PATTERNS:
                if not pattern.search(cmdline):
                    continue
                findings.append(
                    AgentFinding(
                        finding_type="ransomware",
                        severity="critical",
                        title="Recovery destruction command detected — probable ransomware",
                        description=(
                            f"Process '{info.get('name')}' (PID {info.get('pid')}) is "
                            f"{behavior}.\n\n"
                            f"Command line: {cmdline[:500]}\n\n"
                            f"Destroying recovery points is a near-universal precursor to "
                            f"ransomware encryption: it is done first so that victims cannot "
                            f"restore from local backups. Treat this as an active incident "
                            f"and isolate the endpoint immediately."
                        ),
                        raw_data={
                            "pid": info.get("pid"),
                            "process_name": info.get("name"),
                            "command_line": cmdline[:2000],
                            "username": info.get("username"),
                            "matched_behavior": behavior,
                        },
                        mitre_tactic="Impact",
                        mitre_technique="T1490",
                        asset_path=info.get("name"),
                        confidence_score=0.96,
                        tags=["ransomware", "recovery_destruction", "active_incident"],
                    )
                )
                break  # One finding per process is enough.

        return findings

    def _scan_filesystem(self) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        now = time.time()

        ransom_notes: list[str] = []
        encrypted_files: list[str] = []
        recent_modifications: dict[str, list[str]] = defaultdict(list)
        sampled = 0

        for template in _MONITORED_TEMPLATES:
            root = os.path.expandvars(template)
            if "%" in root or not os.path.isdir(root):
                continue

            root_depth = root.rstrip(os.sep).count(os.sep)
            for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=None):
                if dirpath.count(os.sep) - root_depth >= _MAX_DEPTH:
                    dirnames.clear()
                    continue

                for filename in filenames:
                    sampled += 1
                    if sampled > _MAX_FILES_SAMPLED:
                        break

                    full_path = os.path.join(dirpath, filename)

                    if any(pattern.match(filename) for pattern in _RANSOM_NOTE_PATTERNS):
                        ransom_notes.append(full_path)

                    extension = os.path.splitext(filename)[1].lower()
                    if extension in _ENCRYPTED_EXTENSIONS:
                        encrypted_files.append(full_path)

                    try:
                        mtime = os.path.getmtime(full_path)
                    except OSError:
                        continue
                    if now - mtime <= _BURST_WINDOW_SECONDS:
                        recent_modifications[dirpath].append(full_path)

                if sampled > _MAX_FILES_SAMPLED:
                    break

        if encrypted_files:
            findings.append(
                AgentFinding(
                    finding_type="ransomware",
                    severity="critical",
                    title=f"Files with ransomware extensions found ({len(encrypted_files)} files)",
                    description=(
                        f"{len(encrypted_files)} files carry extensions used by known "
                        f"ransomware families to mark encrypted content.\n\nExamples:\n"
                        + "\n".join(f"  • {p}" for p in encrypted_files[:15])
                        + (f"\n  … and {len(encrypted_files) - 15} more" if len(encrypted_files) > 15 else "")
                        + "\n\nThis indicates encryption has already occurred on this endpoint. "
                        "Isolate the device before the encryption process reaches network "
                        "shares or completes on remaining local files."
                    ),
                    raw_data={
                        "encrypted_file_count": len(encrypted_files),
                        "sample_paths": encrypted_files[:100],
                    },
                    mitre_tactic="Impact",
                    mitre_technique="T1486",
                    asset_path=encrypted_files[0],
                    confidence_score=0.94,
                    tags=["ransomware", "encryption", "active_incident"],
                )
            )

        if ransom_notes:
            findings.append(
                AgentFinding(
                    finding_type="ransomware",
                    severity="critical",
                    title=f"Ransom note files detected ({len(ransom_notes)} files)",
                    description=(
                        f"Files matching known ransom note naming conventions were found:\n\n"
                        + "\n".join(f"  • {p}" for p in ransom_notes[:15])
                        + (f"\n  … and {len(ransom_notes) - 15} more" if len(ransom_notes) > 15 else "")
                        + "\n\nRansom notes are dropped after encryption completes to deliver "
                        "payment instructions. Preserve these files as evidence — the note "
                        "content usually identifies the specific family, which determines "
                        "whether a free decryptor exists."
                    ),
                    raw_data={"note_count": len(ransom_notes), "paths": ransom_notes[:100]},
                    mitre_tactic="Impact",
                    mitre_technique="T1486",
                    asset_path=ransom_notes[0],
                    confidence_score=0.9,
                    tags=["ransomware", "ransom_note", "active_incident"],
                )
            )

        for directory, files in recent_modifications.items():
            if len(files) < _BURST_FILE_THRESHOLD:
                continue
            findings.append(
                AgentFinding(
                    finding_type="ransomware",
                    severity="high",
                    title=f"Mass file modification burst in {directory}",
                    description=(
                        f"{len(files)} files in '{directory}' were modified within the last "
                        f"{_BURST_WINDOW_SECONDS // 60} minutes.\n\n"
                        f"A rapid burst of modifications across many files in a document "
                        f"directory is consistent with an encryption process running. This "
                        f"can also result from a legitimate bulk operation such as a sync "
                        f"client or backup restore, so correlate with process activity "
                        f"before concluding an incident is underway."
                    ),
                    raw_data={
                        "directory": directory,
                        "modified_file_count": len(files),
                        "window_seconds": _BURST_WINDOW_SECONDS,
                        "sample_paths": files[:50],
                    },
                    mitre_tactic="Impact",
                    mitre_technique="T1486",
                    asset_path=directory,
                    confidence_score=0.6,
                    tags=["ransomware", "mass_modification", "behavioral"],
                )
            )

        return findings

    async def _scan_shadow_copies(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        if not ctx.windows_api.available:
            return
        shadow_copies = await ctx.windows_api.run_powershell(PS_SHADOW_COPIES)
        # None means the query failed; an empty list means it succeeded with no results.
        if shadow_copies is None:
            return
        if len(shadow_copies) > 0:
            return

        yield AgentFinding(
            finding_type="misconfiguration",
            severity="medium",
            title="No Volume Shadow Copies are present on this endpoint",
            description=(
                "The system has no Volume Shadow Copies available. Without them, "
                "previous file versions cannot be restored locally after accidental "
                "deletion, corruption, or a ransomware encryption event.\n\n"
                "Shadow copies may be absent because the feature was never enabled, or "
                "because they were deliberately deleted. If this endpoint previously had "
                "restore points, correlate with process history for shadow copy deletion "
                "commands."
            ),
            raw_data={"shadow_copy_count": 0},
            mitre_tactic="Impact",
            mitre_technique="T1490",
            asset_path="Volume Shadow Copy Service",
            confidence_score=0.7,
            tags=["ransomware", "backup", "recovery_readiness"],
        )

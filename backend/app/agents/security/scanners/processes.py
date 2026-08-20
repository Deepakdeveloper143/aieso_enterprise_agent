from __future__ import annotations

import base64
import logging
import os
import re
from typing import Any, AsyncIterator, Optional

import psutil

from app.agents.security.scanners.base import (
    BaseScanner,
    LIVING_OFF_THE_LAND_BINARIES,
    OFFICE_PARENTS,
    ScannerContext,
    SHELL_PROCESSES,
    has_double_extension,
    in_suspicious_directory,
    is_masquerading,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# PowerShell flags that hide execution or pass encoded payloads. Matched against
# the command line with the abbreviation forms PowerShell itself accepts.
#
# PowerShell resolves any unambiguous prefix of -EncodedCommand, and attackers
# use the short forms precisely because naive detections only look for "-enc".
# -ExecutionPolicy shares the "-e" prefix, so its values are excluded explicitly
# rather than by relying on a length threshold. The 12-character floor still
# admits short payloads: "whoami" encodes to 16 base64 characters.
_EXECUTION_POLICY_VALUES = "bypass|unrestricted|remotesigned|allsigned|restricted|default|undefined"
_ENCODED_COMMAND_PATTERN = (
    r"-e(?:ncodedcommand|ncoded|ncod|nco|nc|n)?\s+"
    rf"(?!(?:{_EXECUTION_POLICY_VALUES})\b)"
    r"([A-Za-z0-9+/=]{12,})"
)
_ENCODED_COMMAND_RE = re.compile(_ENCODED_COMMAND_PATTERN, re.IGNORECASE)

# Only these hosts interpret -EncodedCommand.
_POWERSHELL_HOSTS: frozenset[str] = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe"})


def _is_ascii_text(char: str) -> bool:
    return char.isascii() and (char.isprintable() or char.isspace())
_HIDDEN_WINDOW_RE = re.compile(r"-w(indowstyle)?\s+hidden", re.IGNORECASE)
_BYPASS_POLICY_RE = re.compile(r"-e(x|xec|xecutionpolicy)\s+(bypass|unrestricted)", re.IGNORECASE)
_DOWNLOAD_CRADLE_RE = re.compile(
    r"(downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|"
    r"net\.webclient|start-bitstransfer|certutil.{0,40}-urlcache)",
    re.IGNORECASE,
)
_IEX_RE = re.compile(r"(invoke-expression|\biex\b)", re.IGNORECASE)
_AMSI_BYPASS_RE = re.compile(r"(amsiutils|amsiinitfailed|amsiscanbuffer)", re.IGNORECASE)


class ProcessScanner(BaseScanner):
    """
    Inspects running processes for execution-stage attack indicators:
    masquerading, suspicious parentage, encoded command lines, and
    payloads staged in user-writable directories.
    """

    name = "processes"
    description = "Running process inspection and behavioral analysis"
    requires_windows = False  # psutil works cross-platform; heuristics are Windows-tuned

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        # Process enumeration reads /proc-equivalent state for every process and
        # blocks; keep it off the event loop.
        for finding in await self.run_blocking(self._scan_sync):
            yield finding

    def _scan_sync(self) -> list[AgentFinding]:
        attributes = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
        findings: list[AgentFinding] = []

        for proc in psutil.process_iter(attributes):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            name = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            cmdline_parts = info.get("cmdline") or []
            cmdline = " ".join(cmdline_parts)

            if not name:
                continue

            findings.extend(
                self._evaluate(
                    pid=info.get("pid"),
                    name=name,
                    exe=exe,
                    cmdline=cmdline,
                    username=info.get("username"),
                    parent_name=self._parent_name(info.get("ppid")),
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Heuristics — pure functions over process facts, so they unit test
    # without needing live processes.
    # ------------------------------------------------------------------

    def _evaluate(
        self,
        pid: Optional[int],
        name: str,
        exe: str,
        cmdline: str,
        username: Optional[str],
        parent_name: Optional[str],
    ) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        base: dict[str, Any] = {
            "pid": pid,
            "process_name": name,
            "executable": exe,
            "command_line": cmdline[:2000],
            "username": username,
            "parent_process": parent_name,
        }

        # --- Masquerading: protected system binary outside its allowed location ---
        if is_masquerading(name, exe):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="critical",
                    title=f"System binary '{name}' running from non-system path",
                    description=(
                        f"The process '{name}' (PID {pid}) is executing from '{exe}', "
                        f"outside the expected Windows system directories. Legitimate "
                        f"instances of this binary only run from System32 or SysWOW64. "
                        f"This pattern indicates a malicious process impersonating a "
                        f"trusted Windows component to evade detection."
                    ),
                    raw_data=base,
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1036.005",
                    asset_path=exe,
                    confidence_score=0.95,
                    tags=["masquerading", "process", "edr"],
                )
            )

        # --- Payload staged in a user-writable directory ---
        if in_suspicious_directory(exe) and name not in ("chrome.exe", "msedge.exe", "firefox.exe"):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    # Location alone is weak evidence — developer tooling, updaters,
                    # and portable apps all legitimately run from these paths. It is
                    # reported for correlation, not as a standalone alert.
                    severity="medium",
                    title=f"Process '{name}' executing from user-writable directory",
                    description=(
                        f"The process '{name}' (PID {pid}) is running from '{exe}'. "
                        f"This location is writable without administrative rights and is "
                        f"commonly used to stage dropped payloads.\n\n"
                        f"On its own this is not evidence of compromise — installers, "
                        f"updaters, and development tools routinely run from these paths. "
                        f"Treat it as corroborating context alongside other signals, and "
                        f"verify the binary's digital signature if it is unfamiliar."
                    ),
                    raw_data=base,
                    mitre_tactic="Execution",
                    mitre_technique="T1204.002",
                    asset_path=exe,
                    confidence_score=0.4,
                    tags=["suspicious_location", "process", "edr", "low_confidence"],
                )
            )

        # --- Disguised executable (invoice.pdf.exe) ---
        if has_double_extension(exe):
            findings.append(
                AgentFinding(
                    finding_type="malware",
                    severity="high",
                    title=f"Process with disguised double extension: {os.path.basename(exe)}",
                    description=(
                        f"The executable '{exe}' uses a double extension to appear as a "
                        f"document while actually being an executable. This is a common "
                        f"social-engineering technique in phishing payloads."
                    ),
                    raw_data=base,
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1036.007",
                    asset_path=exe,
                    confidence_score=0.9,
                    tags=["masquerading", "double_extension", "edr"],
                )
            )

        # --- Office application spawning a shell ---
        if parent_name in OFFICE_PARENTS and name in SHELL_PROCESSES:
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="critical",
                    title=f"Office application spawned shell process: {parent_name} → {name}",
                    description=(
                        f"'{parent_name}' spawned '{name}' (PID {pid}). Office applications "
                        f"do not normally launch command interpreters; this parent-child "
                        f"relationship strongly indicates macro-based or exploit-driven "
                        f"code execution from a malicious document."
                    ),
                    raw_data=base,
                    mitre_tactic="Execution",
                    mitre_technique="T1059",
                    asset_path=exe,
                    confidence_score=0.92,
                    tags=["macro", "parent_child_anomaly", "edr"],
                )
            )

        # --- Encoded / obfuscated PowerShell ---
        if cmdline:
            findings.extend(self._evaluate_command_line(pid, name, exe, cmdline, base))

        # --- LOLBin invoked with a network-facing argument ---
        if name in LIVING_OFF_THE_LAND_BINARIES and _DOWNLOAD_CRADLE_RE.search(cmdline):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="high",
                    title=f"Living-off-the-land binary '{name}' used to retrieve remote content",
                    description=(
                        f"'{name}' (PID {pid}) was invoked with arguments that download "
                        f"remote content. Attackers abuse signed Microsoft binaries this way "
                        f"to fetch payloads while bypassing application allowlists.\n\n"
                        f"Command line: {cmdline[:500]}"
                    ),
                    raw_data=base,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1105",
                    asset_path=exe,
                    confidence_score=0.85,
                    tags=["lolbin", "download_cradle", "edr"],
                )
            )

        return findings

    def _evaluate_command_line(
        self, pid: Optional[int], name: str, exe: str, cmdline: str, base: dict[str, Any]
    ) -> list[AgentFinding]:
        findings: list[AgentFinding] = []

        if _AMSI_BYPASS_RE.search(cmdline):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="critical",
                    title="AMSI bypass attempt detected in command line",
                    description=(
                        f"The command line for '{name}' (PID {pid}) references AMSI internals. "
                        f"This is a deliberate attempt to disable the Antimalware Scan Interface "
                        f"so that subsequent script content is not inspected by Defender.\n\n"
                        f"Command line: {cmdline[:500]}"
                    ),
                    raw_data=base,
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1562.001",
                    asset_path=exe,
                    confidence_score=0.95,
                    tags=["amsi_bypass", "powershell", "edr"],
                )
            )

        # The -EncodedCommand heuristic applies only to PowerShell hosts. Other
        # programs use -e for unrelated purposes (wsl.exe -e <command>, for one),
        # and matching those produced false positives on ordinary tooling.
        decoded = (
            self._try_decode_powershell(cmdline)
            if name in _POWERSHELL_HOSTS
            else None
        )
        if decoded is not None:
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="high",
                    title=f"Encoded command line passed to '{name}'",
                    description=(
                        f"'{name}' (PID {pid}) was launched with a base64-encoded command. "
                        f"Encoding is used to hide script content from logging and "
                        f"signature-based inspection."
                        f"\n\nDecoded content: {decoded[:800]}"
                    ),
                    raw_data={**base, "decoded_command": decoded[:2000]},
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1027",
                    asset_path=exe,
                    confidence_score=0.88,
                    tags=["encoded_command", "obfuscation", "edr"],
                )
            )

        hidden = _HIDDEN_WINDOW_RE.search(cmdline)
        bypass = _BYPASS_POLICY_RE.search(cmdline)
        if hidden and bypass:
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="high",
                    title=f"'{name}' launched with hidden window and execution policy bypass",
                    description=(
                        f"'{name}' (PID {pid}) combines a hidden window with an execution "
                        f"policy bypass. Together these flags indicate deliberately concealed "
                        f"script execution rather than routine administration.\n\n"
                        f"Command line: {cmdline[:500]}"
                    ),
                    raw_data=base,
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1564.003",
                    asset_path=exe,
                    confidence_score=0.82,
                    tags=["hidden_execution", "powershell", "edr"],
                )
            )

        if _DOWNLOAD_CRADLE_RE.search(cmdline) and _IEX_RE.search(cmdline):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_process",
                    severity="critical",
                    title="In-memory download cradle detected",
                    description=(
                        f"'{name}' (PID {pid}) downloads remote content and passes it directly "
                        f"to Invoke-Expression, executing code in memory without writing to "
                        f"disk. This is a fileless execution technique used to defeat "
                        f"file-based scanning.\n\nCommand line: {cmdline[:500]}"
                    ),
                    raw_data=base,
                    mitre_tactic="Execution",
                    mitre_technique="T1059.001",
                    asset_path=exe,
                    confidence_score=0.93,
                    tags=["fileless", "download_cradle", "powershell", "edr"],
                )
            )

        return findings

    @staticmethod
    def _try_decode_powershell(cmdline: str) -> Optional[str]:
        """Decode a base64 -EncodedCommand payload (PowerShell uses UTF-16LE)."""
        match = _ENCODED_COMMAND_RE.search(cmdline)
        if not match:
            return None
        blob = match.group(1)
        # Base64 requires length to be a multiple of 4; pad rather than fail.
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (ValueError, TypeError):
            return None

        for encoding in ("utf-16-le", "utf-8"):
            try:
                text = raw.decode(encoding).strip()
            except UnicodeDecodeError:
                continue
            # Decoding arbitrary bytes as UTF-16LE almost always "succeeds",
            # yielding exotic-but-printable Unicode. Real PowerShell payloads are
            # essentially ASCII, so requiring that keeps unrelated binary
            # arguments from being reported as hidden commands.
            if text and sum(_is_ascii_text(c) for c in text) / len(text) >= 0.9:
                return text
        return None

    @staticmethod
    def _parent_name(ppid: Optional[int]) -> Optional[str]:
        if ppid is None:
            return None
        try:
            return psutil.Process(ppid).name().lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            return None

from __future__ import annotations

import logging
import os
from typing import Any, AsyncIterator, Optional

import psutil

from app.agents.network.scanners.base import (
    BaseScanner,
    REMOTE_ACCESS_PROCESSES,
    SHELL_PROCESSES,
    SUSPICIOUS_REMOTE_PORTS,
    ScannerContext,
    classify_address,
    format_endpoint,
    is_routable,
)
from app.agents.security.scanners.base import in_suspicious_directory, in_trusted_path
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)


class ConnectionScanner(BaseScanner):
    """
    Inspects established network connections and the processes behind them.

    Detects reverse shells, command-and-control ports, unmanaged remote access
    tooling, and binaries in user-writable directories that hold external
    connections.
    """

    name = "connections"
    description = "Established connection and process-to-network mapping analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        # Reading the kernel socket table blocks; keep it off the event loop.
        for finding in await self.run_blocking(self._scan_sync):
            yield finding

    def _scan_sync(self) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        process_cache: dict[int, dict[str, Any]] = {}

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            logger.warning(
                "Access denied enumerating network connections; run elevated for full visibility"
            )
            return findings
        except Exception as exc:
            logger.error("Failed to enumerate network connections: %s", exc)
            return findings

        for conn in connections:
            if conn.status != psutil.CONN_ESTABLISHED or conn.raddr is None:
                continue

            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            if classify_address(remote_ip) in ("loopback", "unknown"):
                continue

            proc = self._process_info(conn.pid, process_cache)
            findings.extend(
                self._evaluate(
                    pid=conn.pid,
                    process_name=proc.get("name", ""),
                    exe=proc.get("exe", ""),
                    username=proc.get("username"),
                    local_address=f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Heuristics — pure functions over connection facts, so they unit test
    # without opening a socket.
    # ------------------------------------------------------------------

    def _evaluate(
        self,
        pid: Optional[int],
        process_name: str,
        exe: str,
        username: Optional[str],
        local_address: str,
        remote_ip: str,
        remote_port: int,
    ) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        name = (process_name or "").lower()
        scope = classify_address(remote_ip)
        external = scope == "public"

        base: dict[str, Any] = {
            "pid": pid,
            "process_name": name,
            "executable": exe,
            "username": username,
            "local_address": local_address,
            "remote_address": format_endpoint(remote_ip, remote_port),
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "remote_scope": scope,
        }

        # --- Reverse shell: an interpreter holding an outbound connection ---
        if name in SHELL_PROCESSES:
            findings.append(
                AgentFinding(
                    finding_type="reverse_shell",
                    severity="critical" if external else "high",
                    title=f"Command interpreter '{name}' holds an active network connection",
                    description=(
                        f"The process '{name}' (PID {pid}) has an established connection to "
                        f"{format_endpoint(remote_ip, remote_port)} ({scope}).\n\n"
                        f"Command interpreters do not normally maintain network sockets. "
                        f"This is the characteristic shape of a reverse shell, where the "
                        f"interpreter's input and output are bound to a remote operator's "
                        f"socket. Capture the process tree and command line before "
                        f"terminating it, then determine how the interpreter was launched."
                    ),
                    raw_data=base,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1059",
                    asset_path=exe or name,
                    confidence_score=0.9 if external else 0.7,
                    tags=["reverse_shell", "c2", "network"],
                )
            )

        # --- Destination port associated with tooling rather than clients ---
        if remote_port in SUSPICIOUS_REMOTE_PORTS and external:
            findings.append(
                AgentFinding(
                    finding_type="c2_communication",
                    severity="high",
                    title=f"Outbound connection to {remote_port}, {SUSPICIOUS_REMOTE_PORTS[remote_port]}",
                    description=(
                        f"'{name}' (PID {pid}) is connected to {format_endpoint(remote_ip, remote_port)}. "
                        f"Port {remote_port} is {SUSPICIOUS_REMOTE_PORTS[remote_port]}.\n\n"
                        f"Ordinary client software rarely uses this port. Confirm whether "
                        f"the destination is an approved service before treating the traffic "
                        f"as benign."
                    ),
                    raw_data=base,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1571",
                    asset_path=exe or name,
                    confidence_score=0.72,
                    tags=["c2", "suspicious_port", "network"],
                )
            )

        # --- Binary in a user-writable directory talking to the internet ---
        if external and exe and in_suspicious_directory(exe) and not in_trusted_path(exe):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_connection",
                    severity="high",
                    title=f"Binary in a user-writable directory has an external connection",
                    description=(
                        f"'{exe}' (PID {pid}) holds an established connection to "
                        f"{format_endpoint(remote_ip, remote_port)}.\n\n"
                        f"The executable lives in a directory writable without administrative "
                        f"rights, which is where dropped payloads are typically staged. A "
                        f"binary from such a location communicating with an external host "
                        f"warrants verifying its signature and origin."
                    ),
                    raw_data=base,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1105",
                    asset_path=exe,
                    confidence_score=0.68,
                    tags=["suspicious_location", "c2", "network"],
                )
            )

        # --- Remote access tooling ---
        if name in REMOTE_ACCESS_PROCESSES and external:
            findings.append(
                AgentFinding(
                    finding_type="policy_violation",
                    severity="medium",
                    title=f"Remote access tool '{name}' is connected to an external host",
                    description=(
                        f"'{name}' (PID {pid}) is connected to "
                        f"{format_endpoint(remote_ip, remote_port)}.\n\n"
                        f"This is legitimate remote administration software, not malware. It "
                        f"is reported because unmanaged installations are among the most "
                        f"common routes for hands-on-keyboard access during an intrusion, and "
                        f"because the traffic looks identical whether the operator is your "
                        f"help desk or someone else. Confirm this tool is approved for this "
                        f"endpoint and that the session was expected."
                    ),
                    raw_data=base,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1219",
                    asset_path=exe or name,
                    confidence_score=0.85,
                    tags=["remote_access", "policy", "network"],
                )
            )

        return findings

    @staticmethod
    def _process_info(pid: Optional[int], cache: dict[int, dict[str, Any]]) -> dict[str, Any]:
        """Resolve the owning process, caching because many sockets share one PID."""
        if pid is None:
            return {}
        if pid in cache:
            return cache[pid]
        try:
            proc = psutil.Process(pid)
            info = {
                "name": proc.name(),
                "exe": proc.exe() or "",
                "username": proc.username(),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            info = {}
        cache[pid] = info
        return info

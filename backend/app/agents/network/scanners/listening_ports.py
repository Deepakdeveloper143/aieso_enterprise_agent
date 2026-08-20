from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Optional

import psutil

from app.agents.network.scanners.base import (
    HIGH_RISK_LISTENING_PORTS,
    BaseScanner,
    ScannerContext,
    classify_address,
    format_endpoint,
)
from app.agents.security.scanners.base import in_suspicious_directory, in_trusted_path
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Bound to every interface, so reachable from any network the host joins.
# Detected, never bound — see the note in scanners/base.py.
_WILDCARD = {"0.0.0.0", "::"}  # nosec B104


class ListeningPortScanner(BaseScanner):
    """
    Reports the host's inbound attack surface: which ports are listening, how
    widely they are exposed, and what is behind them.
    """

    name = "listening_ports"
    description = "Listening port and inbound exposure analysis"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for finding in await self.run_blocking(self._scan_sync):
            yield finding

    def _scan_sync(self) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        cache: dict[int, dict[str, Any]] = {}
        seen: set[tuple[str, int]] = set()

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            logger.warning("Access denied enumerating listening ports; run elevated")
            return findings
        except Exception as exc:
            logger.error("Failed to enumerate listening ports: %s", exc)
            return findings

        for conn in connections:
            if conn.status != psutil.CONN_LISTEN or conn.laddr is None:
                continue

            address, port = conn.laddr.ip, conn.laddr.port
            # IPv4 and IPv6 bindings of one service would otherwise double-report.
            key = ("wildcard" if address in _WILDCARD else address, port)
            if key in seen:
                continue
            seen.add(key)

            proc = self._process_info(conn.pid, cache)
            findings.extend(
                self._evaluate(
                    pid=conn.pid,
                    process_name=(proc.get("name") or "").lower(),
                    exe=proc.get("exe", ""),
                    address=address,
                    port=port,
                )
            )

        return findings

    def _evaluate(
        self,
        pid: Optional[int],
        process_name: str,
        exe: str,
        address: str,
        port: int,
    ) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        scope = classify_address(address)
        # A loopback-only listener is not reachable from the network at all.
        externally_reachable = address in _WILDCARD or scope in ("private", "public")

        base: dict[str, Any] = {
            "pid": pid,
            "process_name": process_name,
            "executable": exe,
            "listen_address": address,
            "port": port,
            "binding_scope": "all_interfaces" if address in _WILDCARD else scope,
            "externally_reachable": externally_reachable,
        }

        if port in HIGH_RISK_LISTENING_PORTS and externally_reachable:
            service, why = HIGH_RISK_LISTENING_PORTS[port]
            # Bound to every interface is materially worse than a single
            # internal address, because it follows the host onto any network.
            wildcard = address in _WILDCARD
            findings.append(
                AgentFinding(
                    finding_type="exposed_service",
                    severity="high" if wildcard else "medium",
                    title=f"{service} is listening on port {port}",
                    description=(
                        f"{service} is accepting inbound connections on "
                        f"{format_endpoint(address, port)}"
                        + (f", served by '{process_name}' (PID {pid})" if process_name else "")
                        + f".\n\nThis service provides {why}. "
                        + (
                            "It is bound to all interfaces, so it is reachable from every "
                            "network this host joins, including untrusted ones."
                            if wildcard
                            else "It is bound to a specific address, which limits exposure "
                            "to that network segment."
                        )
                        + "\n\nConfirm the service is required on this endpoint, and that "
                        "firewall policy restricts it to the source ranges that need it."
                    ),
                    raw_data=base,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1133",
                    asset_path=format_endpoint(address, port),
                    confidence_score=1.0,
                    tags=["exposed_service", "attack_surface", "network"],
                )
            )

        # A listener whose binary sits in a user-writable directory is a
        # far stronger signal than the port number alone.
        if externally_reachable and exe and in_suspicious_directory(exe) and not in_trusted_path(exe):
            findings.append(
                AgentFinding(
                    finding_type="suspicious_listener",
                    severity="critical",
                    title=f"Unexpected listener on port {port} from a user-writable path",
                    description=(
                        f"'{exe}' (PID {pid}) is listening on {format_endpoint(address, port)}.\n\n"
                        f"The binary resides in a directory writable without administrative "
                        f"rights. A listening socket served by such a binary is characteristic "
                        f"of an implant awaiting inbound operator connections, and should be "
                        f"treated as an active intrusion until shown otherwise."
                    ),
                    raw_data=base,
                    mitre_tactic="Persistence",
                    mitre_technique="T1205",
                    asset_path=exe,
                    confidence_score=0.85,
                    tags=["backdoor", "suspicious_location", "network"],
                )
            )

        return findings

    @staticmethod
    def _process_info(pid: Optional[int], cache: dict[int, dict[str, Any]]) -> dict[str, Any]:
        if pid is None:
            return {}
        if pid in cache:
            return cache[pid]
        try:
            proc = psutil.Process(pid)
            info = {"name": proc.name(), "exe": proc.exe() or ""}
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            info = {}
        cache[pid] = info
        return info

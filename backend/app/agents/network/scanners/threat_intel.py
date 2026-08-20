from __future__ import annotations

import ipaddress
import logging
from typing import Any, AsyncIterator, Optional

import psutil

from app.agents.network.scanners.base import (
    BaseScanner,
    ScannerContext,
    format_endpoint,
    is_routable,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)


class NetworkThreatIntelScanner(BaseScanner):
    """
    Matches active connections against supplied indicators of compromise.

    Indicators arrive per scan through task options rather than being embedded
    here, so the Threat Intelligence agent can supply current feeds without
    this scanner shipping a list that is stale the day it is written.

        options = {
            "ioc_ips":   {"203.0.113.10": "Cobalt Strike C2"} | ["203.0.113.10"],
            "ioc_cidrs": {"203.0.113.0/24": "known bulletproof host"},
        }

    A match here is a factual identity check, not a heuristic, so findings are
    reported at full confidence.
    """

    name = "threat_intel"
    description = "Connection matching against threat intelligence indicators"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        ip_iocs = self._normalize(ctx.options.get("ioc_ips"))
        cidr_iocs = self._normalize(ctx.options.get("ioc_cidrs"))

        if not ip_iocs and not cidr_iocs:
            logger.debug("No network indicators supplied; threat intel scanner idle")
            return

        networks = self._parse_networks(cidr_iocs)
        for finding in await self.run_blocking(self._scan_sync, ip_iocs, networks):
            yield finding

    @staticmethod
    def _normalize(raw: Any) -> dict[str, str]:
        """Accept either a list of indicators or a mapping of indicator → label."""
        if not raw:
            return {}
        if isinstance(raw, dict):
            return {str(k).strip(): str(v) for k, v in raw.items()}
        if isinstance(raw, (list, tuple, set)):
            return {str(item).strip(): "known malicious infrastructure" for item in raw}
        return {}

    @staticmethod
    def _parse_networks(cidrs: dict[str, str]) -> list[tuple[Any, str]]:
        networks: list[tuple[Any, str]] = []
        for cidr, label in cidrs.items():
            try:
                networks.append((ipaddress.ip_network(cidr, strict=False), label))
            except ValueError:
                logger.warning("Ignoring malformed CIDR indicator: %s", cidr)
        return networks

    def _scan_sync(
        self, ip_iocs: dict[str, str], networks: list[tuple[Any, str]]
    ) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        cache: dict[int, str] = {}
        reported: set[tuple] = set()

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            logger.warning("Access denied enumerating connections for indicator matching")
            return findings
        except Exception as exc:
            logger.error("Failed to enumerate connections: %s", exc)
            return findings

        for conn in connections:
            if conn.raddr is None:
                continue
            remote_ip = conn.raddr.ip
            if not is_routable(remote_ip):
                continue

            label = ip_iocs.get(remote_ip)
            matched_on = remote_ip

            if label is None:
                match = self._match_network(remote_ip, networks)
                if match is None:
                    continue
                matched_on, label = match

            key = (conn.pid, remote_ip, conn.raddr.port)
            if key in reported:
                continue
            reported.add(key)

            process_name = self._process_name(conn.pid, cache)
            findings.append(
                AgentFinding(
                    finding_type="malicious_connection",
                    severity="critical",
                    title=f"Connection to known malicious infrastructure: {remote_ip}",
                    description=(
                        f"{'Process ' + process_name if process_name else 'A process'} "
                        f"(PID {conn.pid}) has a {conn.status} connection to "
                        f"{format_endpoint(remote_ip, conn.raddr.port)}.\n\n"
                        f"Indicator: {matched_on}\n"
                        f"Attribution: {label}\n\n"
                        f"This is a definitive match against supplied threat intelligence, "
                        f"not a heuristic. Treat the endpoint as compromised: preserve the "
                        f"process and its connection state for analysis, then contain the "
                        f"host before the operator notices the connection being severed."
                    ),
                    raw_data={
                        "pid": conn.pid,
                        "process_name": process_name,
                        "remote_ip": remote_ip,
                        "remote_port": conn.raddr.port,
                        "connection_status": conn.status,
                        "matched_indicator": matched_on,
                        "attribution": label,
                    },
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071",
                    asset_path=format_endpoint(remote_ip, conn.raddr.port),
                    confidence_score=1.0,
                    tags=["ioc_match", "confirmed", "c2", "network"],
                )
            )

        return findings

    @staticmethod
    def _match_network(
        remote_ip: str, networks: list[tuple[Any, str]]
    ) -> Optional[tuple[str, str]]:
        if not networks:
            return None
        try:
            address = ipaddress.ip_address(remote_ip)
        except ValueError:
            return None
        for network, label in networks:
            # Comparing an IPv4 address against an IPv6 network raises rather
            # than returning False.
            if address.version != network.version:
                continue
            if address in network:
                return str(network), label
        return None

    @staticmethod
    def _process_name(pid: Optional[int], cache: dict[int, str]) -> str:
        if pid is None:
            return ""
        if pid in cache:
            return cache[pid]
        try:
            name = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            name = ""
        cache[pid] = name
        return name

from app.agents.network.scanners.base import BaseScanner, ScannerContext
from app.agents.network.scanners.beaconing import BeaconScanner
from app.agents.network.scanners.connections import ConnectionScanner
from app.agents.network.scanners.dns import DNSScanner
from app.agents.network.scanners.interfaces import InterfaceScanner
from app.agents.network.scanners.listening_ports import ListeningPortScanner
from app.agents.network.scanners.threat_intel import NetworkThreatIntelScanner

# Ordered cheapest first, so a scan that times out still returns the
# point-in-time findings before the sampling-based beacon detector runs.
ALL_SCANNERS: list[type[BaseScanner]] = [
    ConnectionScanner,
    ListeningPortScanner,
    NetworkThreatIntelScanner,
    DNSScanner,
    InterfaceScanner,
    BeaconScanner,
]

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "ALL_SCANNERS",
    "ConnectionScanner",
    "ListeningPortScanner",
    "NetworkThreatIntelScanner",
    "DNSScanner",
    "InterfaceScanner",
    "BeaconScanner",
]

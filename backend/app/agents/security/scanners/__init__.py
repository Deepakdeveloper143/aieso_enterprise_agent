from app.agents.security.scanners.base import BaseScanner, ScannerContext
from app.agents.security.scanners.browser import BrowserScanner
from app.agents.security.scanners.defender import DefenderScanner
from app.agents.security.scanners.firewall import FirewallScanner
from app.agents.security.scanners.malware import MalwareScanner
from app.agents.security.scanners.persistence import PersistenceScanner
from app.agents.security.scanners.processes import ProcessScanner
from app.agents.security.scanners.ransomware import RansomwareScanner
from app.agents.security.scanners.usb import USBScanner

ALL_SCANNERS: list[type[BaseScanner]] = [
    ProcessScanner,
    PersistenceScanner,
    DefenderScanner,
    FirewallScanner,
    MalwareScanner,
    RansomwareScanner,
    USBScanner,
    BrowserScanner,
]

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "ALL_SCANNERS",
    "ProcessScanner",
    "PersistenceScanner",
    "DefenderScanner",
    "FirewallScanner",
    "MalwareScanner",
    "RansomwareScanner",
    "USBScanner",
    "BrowserScanner",
]

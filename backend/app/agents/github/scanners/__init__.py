from app.agents.github.scanners.base import BaseScanner, ScannerContext
from app.agents.github.scanners.containers import ContainerScanner
from app.agents.github.scanners.dependencies import DependencyScanner
from app.agents.github.scanners.repo_hygiene import RepoHygieneScanner
from app.agents.github.scanners.secrets import SecretScanner
from app.agents.github.scanners.workflows import WorkflowScanner

# Cheapest and highest-signal first, so a scan that hits its budget still
# returns the findings that matter most.
ALL_SCANNERS: list[type[BaseScanner]] = [
    RepoHygieneScanner,
    WorkflowScanner,
    DependencyScanner,
    ContainerScanner,
    SecretScanner,
]

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "ALL_SCANNERS",
    "RepoHygieneScanner",
    "WorkflowScanner",
    "DependencyScanner",
    "ContainerScanner",
    "SecretScanner",
]

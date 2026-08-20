from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)


@dataclass
class ScannerContext:
    """Per-scan context handed to every scanner, in any agent."""

    windows_api: WindowsAPI
    scan_type: str = "quick"  # quick | full | targeted
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def is_full_scan(self) -> bool:
        return self.scan_type == "full"


class BaseScanner(ABC):
    """
    A single detection capability within an agent.

    Scanners are strictly read-only: they inspect host state and yield
    findings. A scanner that modifies the system violates the agent contract —
    remediation belongs to a RemediationExecutor, which only runs after
    workflow approval.

    Blocking work (filesystem walks, process enumeration, socket tables,
    subprocess calls) MUST be offloaded with `run_blocking`. Synchronous I/O
    executed directly inside `scan` blocks the event loop, which both stalls
    the API server and prevents the agent's own timeout from ever firing.
    """

    name: str = "base"
    description: str = ""
    requires_windows: bool = True

    @abstractmethod
    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        """Yield findings discovered on the host."""
        ...

    def is_supported(self, ctx: ScannerContext) -> bool:
        return ctx.windows_api.available or not self.requires_windows

    @staticmethod
    async def run_blocking(func, *args):
        """Run a synchronous, I/O-bound collection step off the event loop."""
        return await asyncio.to_thread(func, *args)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name!r}>"

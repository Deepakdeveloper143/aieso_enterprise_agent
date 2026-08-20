from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, AsyncIterator, Optional

from app.agents.security.scanners import ALL_SCANNERS, BaseScanner, ScannerContext
from app.agents.windows_api import WindowsAPI, get_windows_api
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A single scanner must not be able to consume the whole task budget.
_PER_SCANNER_TIMEOUT_SECONDS = 120


class SecurityAgent(BaseAgent):
    """
    Endpoint Detection and Response agent.

    Runs the registered scanners against the local host and yields findings.
    Consistent with the BaseAgent contract this agent is strictly read-only:
    it detects and reports. Containment and remediation are performed by
    RemediationExecutor only after the workflow reaches an approved EXECUTE
    stage.

    Scanner selection:
      payload["scanners"]  — restrict to named scanners (default: all)
      payload["scan_type"] — "quick" (default) or "full"
      payload["options"]   — passed through to scanners (e.g. ioc_hashes)
    """

    agent_type = "security"
    version = "1.0.0"
    capabilities = [
        "process_monitoring",
        "persistence_detection",
        "malware_detection",
        "ransomware_detection",
        "defender_status",
        "firewall_analysis",
        "usb_monitoring",
        "browser_extension_audit",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        self._windows_api = windows_api or get_windows_api()
        self._scanners: list[BaseScanner] = [scanner_cls() for scanner_cls in ALL_SCANNERS]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        scan_type = str(task.payload.get("scan_type") or "quick")
        options = task.payload.get("options") or {}
        requested = task.payload.get("scanners")

        ctx = ScannerContext(
            windows_api=self._windows_api,
            scan_type=scan_type,
            options=options if isinstance(options, dict) else {},
        )

        selected = self._select_scanners(requested)
        logger.info(
            "SecurityAgent starting %s scan with %d scanner(s): %s",
            scan_type,
            len(selected),
            ", ".join(s.name for s in selected),
        )

        for scanner in selected:
            if not scanner.is_supported(ctx):
                logger.debug(
                    "Skipping scanner '%s': requires Windows, host is not Windows", scanner.name
                )
                continue

            async for finding in self._run_scanner(scanner, ctx):
                yield finding

    async def _run_scanner(
        self, scanner: BaseScanner, ctx: ScannerContext
    ) -> AsyncIterator[AgentFinding]:
        """
        Run one scanner under its own timeout.

        A scanner that fails or hangs must not abort the whole scan — the
        remaining scanners still produce useful coverage, so failures are
        logged and swallowed here rather than propagated.
        """
        started = time.monotonic()
        count = 0

        try:
            async with asyncio.timeout(_PER_SCANNER_TIMEOUT_SECONDS):
                async for finding in scanner.scan(ctx):
                    count += 1
                    yield finding
        except TimeoutError:
            logger.warning(
                "Scanner '%s' exceeded %ds and was cancelled after %d finding(s)",
                scanner.name,
                _PER_SCANNER_TIMEOUT_SECONDS,
                count,
            )
            await self._emit_event(
                "agent.scanner.timeout",
                {"agent_type": self.agent_type, "scanner": scanner.name, "findings": count},
            )
        except Exception as exc:
            logger.error("Scanner '%s' failed: %s", scanner.name, exc, exc_info=True)
            await self._emit_event(
                "agent.scanner.failed",
                {"agent_type": self.agent_type, "scanner": scanner.name, "error": str(exc)},
            )
        else:
            logger.info(
                "Scanner '%s' completed: %d finding(s) in %.0fms",
                scanner.name,
                count,
                (time.monotonic() - started) * 1000,
            )

    def _select_scanners(self, requested: Any) -> list[BaseScanner]:
        if not requested or not isinstance(requested, (list, tuple)):
            return self._scanners

        wanted = {str(name).lower() for name in requested}
        selected = [s for s in self._scanners if s.name in wanted]

        unknown = wanted - {s.name for s in self._scanners}
        if unknown:
            logger.warning("Ignoring unknown scanner name(s): %s", ", ".join(sorted(unknown)))

        return selected or self._scanners

    async def health_check(self) -> dict[str, Any]:
        host = self._windows_api.host_info()
        windows_available = self._windows_api.available

        supported = [
            s.name for s in self._scanners
            if windows_available or not s.requires_windows
        ]
        unsupported = [s.name for s in self._scanners if s.name not in supported]

        return {
            # The agent is functional off-Windows, just with reduced coverage,
            # so degraded platform support is not reported as unhealthy.
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "windows_api_available": windows_available,
            "host": host,
            "scanners_total": len(self._scanners),
            "scanners_supported": supported,
            "scanners_unsupported": unsupported,
            "degraded": bool(unsupported),
            "metrics": self._metrics.to_dict(),
        }

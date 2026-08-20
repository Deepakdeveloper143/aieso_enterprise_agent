from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any, AsyncIterator, Optional

from app.agents.github.scanners import ALL_SCANNERS, BaseScanner, ScannerContext
from app.agents.windows_api import WindowsAPI, get_windows_api
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# Secret scanning walks the whole tree, so it needs a longer budget than the
# manifest-based scanners.
_PER_SCANNER_TIMEOUT_SECONDS = 300


class GitHubAgent(BaseAgent):
    """
    DevSecOps agent: source repository and software supply chain analysis.

    Scans checked-out repositories for committed credentials, insecure CI
    workflows, unpinned dependencies and base images, container hardening
    gaps, and tracked files that should never be committed.

    Scope note: this analyzes repositories on disk. Organization-level controls
    that live only in GitHub's API — branch protection rules, required reviews,
    org security settings — are not covered here, because reading them needs a
    token with administrative scope. Everything this agent reports is
    determinable from a clone.

    Discovered credentials are recorded redacted. A tool that copies live
    secrets into its own findings database, audit log, and LLM prompts has
    widened the exposure it was meant to report.

    Task payload:
        repo_paths — repositories to scan (default: the working directory)
        scan_type  — "quick" (default) or "full"
        scanners   — restrict to named scanners
        options    — advisories for dependency matching
    """

    agent_type = "github"
    version = "1.0.0"
    capabilities = [
        "secret_scanning",
        "workflow_security_analysis",
        "dependency_analysis",
        "container_hardening",
        "repository_hygiene",
        "supply_chain_analysis",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        # Not used for repository analysis, but ScannerContext is shared across
        # every agent and carries it.
        self._windows_api = windows_api or get_windows_api()
        self._scanners: list[BaseScanner] = [scanner_cls() for scanner_cls in ALL_SCANNERS]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        options = dict(task.payload.get("options") or {})
        # repo_paths is accepted at the top level for convenience, since it is
        # the one option every invocation sets.
        if task.payload.get("repo_paths"):
            options["repo_paths"] = task.payload["repo_paths"]
        if task.payload.get("repo_path"):
            options["repo_path"] = task.payload["repo_path"]

        ctx = ScannerContext(
            windows_api=self._windows_api,
            scan_type=str(task.payload.get("scan_type") or "quick"),
            options=options,
        )

        selected = self._select_scanners(task.payload.get("scanners"))
        logger.info(
            "GitHubAgent starting %s scan with %d scanner(s): %s",
            ctx.scan_type,
            len(selected),
            ", ".join(s.name for s in selected),
        )

        for scanner in selected:
            async for finding in self._run_scanner(scanner, ctx):
                yield finding

    async def _run_scanner(
        self, scanner: BaseScanner, ctx: ScannerContext
    ) -> AsyncIterator[AgentFinding]:
        started = time.monotonic()
        count = 0
        try:
            async with asyncio.timeout(_PER_SCANNER_TIMEOUT_SECONDS):
                async for finding in scanner.scan(ctx):
                    count += 1
                    yield finding
        except TimeoutError:
            logger.warning(
                "Scanner '%s' exceeded %ds after %d finding(s)",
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
        from app.agents.github.scanners.workflows import YAML_AVAILABLE

        return {
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "scanners_total": len(self._scanners),
            "scanners_supported": [s.name for s in self._scanners],
            "scanners_unsupported": [] if YAML_AVAILABLE else ["workflows"],
            "degraded": not YAML_AVAILABLE,
            "yaml_available": YAML_AVAILABLE,
            # Stated explicitly so the absence of branch-protection findings is
            # not mistaken for branch protection being in place.
            "github_api_checks": False,
            "secrets_redacted": True,
            "working_directory": os.getcwd(),
            "metrics": self._metrics.to_dict(),
        }

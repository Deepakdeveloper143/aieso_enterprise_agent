from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, AsyncIterator, Optional

from app.agents.quantum import pqc
from app.agents.quantum.readiness import build_readiness_report
from app.agents.quantum.scanners import ALL_SCANNERS, BaseScanner, CryptoAsset, ScannerContext
from app.agents.windows_api import WindowsAPI, get_windows_api
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

_PER_SCANNER_TIMEOUT_SECONDS = 180


class QuantumAgent(BaseAgent):
    """
    Quantum security agent: cryptographic discovery, quantum risk assessment,
    and post-quantum migration planning.

    Discovers cryptographic assets (certificates, SSH keys, TLS configuration),
    classifies each by its exposure to Shor's and Grover's algorithms, and
    produces a prioritized migration plan alongside a readiness score.

    The post-quantum primitives it offers for actual use — ML-KEM-768 key
    establishment and ML-DSA-65 signatures — come from vetted PQClean
    implementations via `quantcrypt`. No lattice arithmetic is implemented in
    this codebase: a hand-written ML-KEM would carry no review and no
    constant-time guarantees, which is worse than depending on a reviewed one.

    Consistent with the BaseAgent contract this agent is read-only. It never
    rotates a key or rewrites a configuration; those are approval-gated
    remediation actions.

    Task payload:
        scan_type — "quick" (default) or "full"; full widens the filesystem search
        scanners  — restrict to named scanners
    """

    agent_type = "quantum"
    version = "1.0.0"
    capabilities = [
        "crypto_discovery",
        "certificate_inventory",
        "ssh_key_inventory",
        "tls_configuration_analysis",
        "quantum_risk_assessment",
        "harvest_now_decrypt_later_analysis",
        "cbom_generation",
        "migration_planning",
        "ml_kem_key_establishment",
        "ml_dsa_signatures",
        "hybrid_encryption",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        self._windows_api = windows_api or get_windows_api()
        self._scanners: list[BaseScanner] = [scanner_cls() for scanner_cls in ALL_SCANNERS]
        # Assets from the most recent scan, so a readiness report can be built
        # without repeating the discovery work.
        self._last_assets: list[CryptoAsset] = []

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
            "QuantumAgent starting %s scan with %d scanner(s): %s",
            scan_type,
            len(selected),
            ", ".join(s.name for s in selected),
        )

        for scanner in selected:
            if not scanner.is_supported(ctx):
                logger.debug("Skipping scanner '%s': requires Windows", scanner.name)
                continue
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

    # ------------------------------------------------------------------
    # Inventory and readiness
    # ------------------------------------------------------------------

    async def collect_assets(self, scan_type: str = "quick") -> list[CryptoAsset]:
        """
        Discover cryptographic assets without converting them to findings.

        Used to build the inventory, the CBOM, and the readiness report, all of
        which need every asset — including the already-safe ones that produce
        no finding.
        """
        ctx = ScannerContext(windows_api=self._windows_api, scan_type=scan_type)
        assets: list[CryptoAsset] = []

        for scanner in self._scanners:
            collector = getattr(scanner, "_scan_sync", None)
            if not scanner.is_supported(ctx):
                continue
            try:
                if scanner.name == "certificates":
                    found = await scanner.run_blocking(scanner._scan_disk, ctx.is_full_scan)
                    if ctx.windows_api.available:
                        found.extend(await scanner._scan_windows_store(ctx))
                    assets.extend(found)
                elif collector is not None:
                    assets.extend(await scanner.run_blocking(collector))
            except Exception as exc:
                logger.error("Asset collection failed for '%s': %s", scanner.name, exc)

        self._last_assets = assets
        return assets

    async def build_readiness(self, scan_type: str = "quick") -> dict[str, Any]:
        """Discover assets and score the estate's post-quantum readiness."""
        assets = await self.collect_assets(scan_type)
        return build_readiness_report(assets).to_dict()

    async def build_cbom(self, scan_type: str = "quick") -> dict[str, Any]:
        """
        Produce a Cryptographic Bill of Materials.

        Follows the CycloneDX cryptographic-asset shape closely enough to be
        useful without claiming full schema conformance.
        """
        assets = await self.collect_assets(scan_type)
        report = build_readiness_report(assets)

        return {
            "bom_format": "AI-ESO-CBOM",
            "spec_version": "1.0",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": self._windows_api.host_info(),
            "component_count": len(assets),
            "components": [
                {
                    **asset.to_inventory_dict(),
                    "expires_at": (
                        asset.expires_at.isoformat() if asset.expires_at else None
                    ),
                }
                for asset in assets
            ],
            "readiness": report.to_dict(),
        }

    async def health_check(self) -> dict[str, Any]:
        windows_available = self._windows_api.available
        supported = [
            s.name for s in self._scanners if windows_available or not s.requires_windows
        ]
        unsupported = [s.name for s in self._scanners if s.name not in supported]
        capabilities = pqc.capability_report()

        return {
            # Discovery and assessment work without the PQC library; only key
            # generation and hybrid encryption need it.
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "windows_api_available": windows_available,
            "host": self._windows_api.host_info(),
            "scanners_total": len(self._scanners),
            "scanners_supported": supported,
            "scanners_unsupported": unsupported,
            "degraded": bool(unsupported) or not capabilities["pqc_available"],
            "post_quantum": capabilities,
            "metrics": self._metrics.to_dict(),
        }

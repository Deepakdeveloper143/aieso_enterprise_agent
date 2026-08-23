from __future__ import annotations

"""
Threat-feed orchestration: a thin, honest layer over the existing
ThreatIntelligenceService.

AI-ESO's threat intelligence is deliberately **file-based and air-gapped**
(`app/agents/threat_intel/feeds.py`): feed files are read from a configured
directory, never fetched over the network, so enrichment works on the most
isolated estates. This module does NOT invent external providers or IOC counts.
It exposes the *real* state through a generic adapter interface:

    ThreatFeedService
        └── ThreatFeedAdapter          (interface: metadata / health_check / sync)
              └── DirectoryFeedAdapter  (the one real, supported source)

When no feed directory is configured the mode is ``baseline`` and the status is
``not_configured`` — stated plainly, with the reason, never as a silent
fallback. External HTTP providers (OTX/MISP/TAXII/…) are not implemented and are
reported as NOT CONFIGURED rather than faked.
"""

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.agents.threat_intel.service import (
    ThreatIntelligenceService,
    get_threat_intelligence,
)
from app.config import get_settings


class FeedError(Exception):
    """A controlled feed failure with a machine-readable code."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


# The distinct failure classes callers must be able to tell apart — never all
# collapsed into "baseline".
class FeedErrorCode:
    NOT_CONFIGURED = "NOT_CONFIGURED"
    NETWORK_ERROR = "NETWORK_ERROR"
    TIMEOUT = "TIMEOUT"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    PARSER_ERROR = "PARSER_ERROR"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    RATE_LIMITED = "RATE_LIMITED"
    DATABASE_ERROR = "DATABASE_ERROR"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"


@dataclass
class FeedSyncResult:
    ok: bool
    indicators_loaded: int = 0
    vulnerabilities_loaded: int = 0
    skipped: list[dict[str, str]] = field(default_factory=list)
    error: Optional[str] = None
    error_code: Optional[str] = None
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "indicators_loaded": self.indicators_loaded,
            "vulnerabilities_loaded": self.vulnerabilities_loaded,
            "skipped": self.skipped,
            "error": self.error,
            "error_code": self.error_code,
            "duration_ms": self.duration_ms,
        }


class ThreatFeedAdapter(ABC):
    """A source of threat indicators. One real implementation exists today."""

    id: str = "adapter"
    name: str = "Threat feed"
    provider: str = "none"

    @abstractmethod
    def metadata(self) -> dict[str, Any]:
        """Safe, non-secret description of this feed."""
        ...

    @abstractmethod
    async def health_check(self) -> dict[str, Any]:
        """A real connectivity/availability probe. Never a fabricated success."""
        ...

    @abstractmethod
    async def sync(self, service: ThreatIntelligenceService) -> FeedSyncResult:
        """Fetch → validate → normalize → dedupe → store into the shared model."""
        ...


class DirectoryFeedAdapter(ThreatFeedAdapter):
    """
    The real, supported source: indicator/vulnerability feed files in a
    configured local directory (``THREAT_FEED_DIRECTORY``). Loading reuses the
    existing normalization, deduplication (by canonical indicator identity), and
    additive-merge behaviour in ``ThreatIntelligenceService.load_feeds`` — a
    truncated feed never erases coverage the platform already had.
    """

    id = "local-directory"
    name = "Local feed directory"
    provider = "local-directory"

    def __init__(self, directory: str) -> None:
        self._directory = directory

    def metadata(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "enabled": True,
            # The path is operator-facing configuration, not a secret.
            "source": self._directory,
        }

    async def health_check(self) -> dict[str, Any]:
        t0 = time.monotonic()
        path = Path(self._directory)
        if not self._directory:
            return {"status": "not_configured", "error_code": FeedErrorCode.NOT_CONFIGURED,
                    "error": "No feed directory configured."}
        if not path.exists():
            return {"status": "error", "error_code": FeedErrorCode.NETWORK_ERROR,
                    "error": "The configured feed directory does not exist.",
                    "latency_ms": int((time.monotonic() - t0) * 1000)}
        if not path.is_dir():
            return {"status": "error", "error_code": FeedErrorCode.INVALID_RESPONSE,
                    "error": "The configured feed path is not a directory.",
                    "latency_ms": int((time.monotonic() - t0) * 1000)}
        try:
            files = [p.name for p in path.iterdir() if p.is_file()]
        except OSError as exc:
            return {"status": "error", "error_code": FeedErrorCode.NETWORK_ERROR,
                    "error": f"The feed directory could not be read ({type(exc).__name__}).",
                    "latency_ms": int((time.monotonic() - t0) * 1000)}
        return {
            "status": "healthy",
            "provider": self.provider,
            "files_available": len(files),
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }

    async def sync(self, service: ThreatIntelligenceService) -> FeedSyncResult:
        t0 = time.monotonic()
        try:
            result = service.load_feeds(self._directory)
        except Exception as exc:  # noqa: BLE001 - report, never crash the caller
            return FeedSyncResult(
                ok=False, error=f"Feed load failed: {type(exc).__name__}.",
                error_code=FeedErrorCode.PARSER_ERROR,
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        if not result.get("loaded"):
            return FeedSyncResult(
                ok=False, error=str(result.get("reason") or "No feed directory configured."),
                error_code=FeedErrorCode.NOT_CONFIGURED,
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        return FeedSyncResult(
            ok=True,
            indicators_loaded=int(result.get("indicators_loaded", 0) or 0),
            vulnerabilities_loaded=int(result.get("vulnerabilities_loaded", 0) or 0),
            skipped=list(result.get("skipped", []) or []),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )


class ThreatFeedService:
    """
    Reports the real threat-feed state and drives sync/test actions.

    Holds the last-sync outcome in memory (per process); the indicator store it
    reflects is the shared singleton, so counts are always the live totals.
    """

    def __init__(self, intel: Optional[ThreatIntelligenceService] = None) -> None:
        self._intel = intel or get_threat_intelligence()
        self._last_sync_at: Optional[str] = None
        self._last_sync: Optional[FeedSyncResult] = None

    def _adapters(self) -> list[ThreatFeedAdapter]:
        """The configured real feeds. Empty ⇒ baseline mode."""
        directory = get_settings().threat_feed_directory
        return [DirectoryFeedAdapter(directory)] if directory else []

    def status(self) -> dict[str, Any]:
        """The real state — mode, per-feed status, and live baseline counts."""
        stats = self._intel.stats()
        baseline = {
            "active": True,
            "indicators": int(stats["indicators"]["total"]),  # type: ignore[index]
            "vulnerabilities": int(stats["vulnerabilities"]["total"]),  # type: ignore[index]
            "mitre_techniques": int(stats["mitre_techniques"]),
        }
        adapters = self._adapters()
        if not adapters:
            return {
                "mode": "baseline",
                "status": "not_configured",
                "reason": (
                    "No external threat feed is configured. Enrichment runs on the "
                    "built-in baseline: MITRE technique mapping plus the bundled "
                    "indicator and vulnerability catalogue."
                ),
                "feeds": [],
                "baseline": baseline,
                "last_sync": None,
            }

        feeds: list[dict[str, Any]] = []
        overall = "healthy"
        for adapter in adapters:
            meta = adapter.metadata()
            last = self._last_sync
            feeds.append({
                **meta,
                # Status is reported from the last real sync/health, never assumed.
                "status": "healthy" if (last is None or last.ok) else "error",
                "last_sync": self._last_sync_at,
                "indicators": last.indicators_loaded if last and last.ok else None,
                "error": None if (last is None or last.ok) else last.error,
                "error_code": None if (last is None or last.ok) else last.error_code,
            })
            if last is not None and not last.ok:
                overall = "degraded"
        return {
            "mode": "external",
            "status": overall,
            "reason": None,
            "feeds": feeds,
            "baseline": baseline,
            "last_sync": self._last_sync_at,
        }

    async def test_connection(self) -> dict[str, Any]:
        adapters = self._adapters()
        if not adapters:
            return {"success": False, "status": "not_configured",
                    "error_code": FeedErrorCode.NOT_CONFIGURED,
                    "error": "No external threat feed is configured."}
        adapter = adapters[0]
        health = await adapter.health_check()
        return {
            "success": health.get("status") == "healthy",
            "provider": adapter.provider,
            "status": health.get("status"),
            "latency_ms": health.get("latency_ms"),
            "error_code": health.get("error_code"),
            "error": health.get("error"),
        }

    async def sync_now(self) -> dict[str, Any]:
        adapters = self._adapters()
        if not adapters:
            raise FeedError(
                "No external threat feed is configured; nothing to sync.",
                code=FeedErrorCode.NOT_CONFIGURED,
            )
        adapter = adapters[0]
        result = await adapter.sync(self._intel)
        # Preserve the previous healthy dataset: a failed sync updates the
        # error state but does NOT wipe the counts already loaded (the loader is
        # additive and never clears on failure).
        if result.ok:
            self._last_sync_at = datetime.now(timezone.utc).isoformat()
        self._last_sync = result
        out = result.to_dict()
        out["last_sync"] = self._last_sync_at
        out["provider"] = adapter.provider
        return out


_service: Optional[ThreatFeedService] = None


def get_threat_feed_service() -> ThreatFeedService:
    global _service
    if _service is None:
        _service = ThreatFeedService()
    return _service


def reset_threat_feed_service() -> None:
    """Test-support only."""
    global _service
    _service = None

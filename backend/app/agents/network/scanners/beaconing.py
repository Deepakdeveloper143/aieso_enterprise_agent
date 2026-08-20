from __future__ import annotations

import asyncio
import logging
import statistics
import time
from collections import defaultdict
from typing import Any, AsyncIterator, Optional

import psutil

from app.agents.network.scanners.base import (
    BaseScanner,
    ScannerContext,
    format_endpoint,
    is_routable,
)
from app.agents.security.scanners.base import in_suspicious_directory, in_trusted_path
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Sampling budget. Beacon detection is inherently temporal — a single snapshot
# of the socket table cannot distinguish a periodic callback from a one-off
# connection — so the scanner observes over a window instead.
_QUICK_SAMPLES, _QUICK_INTERVAL = 10, 3.0
_FULL_SAMPLES, _FULL_INTERVAL = 24, 5.0

# A destination must be seen at least this many times before periodicity means
# anything. Two observations always look perfectly regular.
_MIN_OBSERVATIONS = 4

# Coefficient of variation of the gaps between observations. Human-driven
# traffic is irregular; automated callbacks are not. Real implants add jitter,
# so this is deliberately not near-zero.
_REGULARITY_THRESHOLD = 0.35

# A destination present in every consecutive sample is a long-lived connection
# (a stream, a tunnel, an idle keep-alive), not a periodic beacon.
_CONTINUOUS_RATIO = 0.9


class BeaconScanner(BaseScanner):
    """
    Detects command-and-control beaconing by sampling the connection table
    over a window and looking for destinations contacted at regular intervals.

    This observes connection metadata only. It cannot inspect payloads, so it
    identifies the *rhythm* of automated callbacks rather than their content.
    """

    name = "beaconing"
    description = "Periodic command-and-control callback detection"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        samples, interval = self._sampling_plan(ctx)
        if samples < _MIN_OBSERVATIONS:
            logger.debug("Beacon sampling disabled (samples=%d)", samples)
            return

        observations: dict[tuple, list[float]] = defaultdict(list)
        metadata: dict[tuple, dict[str, Any]] = {}
        started = time.monotonic()

        for index in range(samples):
            if index:
                # Sleeping on the event loop, not in a worker thread, so the
                # rest of the application keeps running during the window.
                await asyncio.sleep(interval)
            snapshot = await self.run_blocking(self._snapshot)
            now = time.monotonic() - started
            for key, info in snapshot.items():
                observations[key].append(now)
                metadata.setdefault(key, info)

        logger.info(
            "Beacon sampling complete: %d samples over %.0fs, %d distinct destinations",
            samples,
            time.monotonic() - started,
            len(observations),
        )

        for key, timestamps in observations.items():
            finding = self._evaluate(key, timestamps, metadata.get(key, {}), samples, interval)
            if finding is not None:
                yield finding

    @staticmethod
    def _sampling_plan(ctx: ScannerContext) -> tuple[int, float]:
        options = ctx.options or {}
        if "beacon_samples" in options or "beacon_interval_seconds" in options:
            samples = int(options.get("beacon_samples", _QUICK_SAMPLES))
            interval = float(options.get("beacon_interval_seconds", _QUICK_INTERVAL))
            return max(0, samples), max(0.05, interval)
        if ctx.is_full_scan:
            return _FULL_SAMPLES, _FULL_INTERVAL
        return _QUICK_SAMPLES, _QUICK_INTERVAL

    @staticmethod
    def _snapshot() -> dict[tuple, dict[str, Any]]:
        """One observation of established connections to routable addresses."""
        result: dict[tuple, dict[str, Any]] = {}
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            return result
        except Exception:
            return result

        for conn in connections:
            if conn.status != psutil.CONN_ESTABLISHED or conn.raddr is None:
                continue
            if not is_routable(conn.raddr.ip):
                continue
            key = (conn.pid, conn.raddr.ip, conn.raddr.port)
            if key not in result:
                result[key] = {
                    "pid": conn.pid,
                    "remote_ip": conn.raddr.ip,
                    "remote_port": conn.raddr.port,
                }
        return result

    def _evaluate(
        self,
        key: tuple,
        timestamps: list[float],
        info: dict[str, Any],
        samples: int,
        interval: float,
    ) -> Optional[AgentFinding]:
        if len(timestamps) < _MIN_OBSERVATIONS:
            return None

        # Seen in nearly every sample: one persistent connection, not a beacon.
        if len(timestamps) / samples >= _CONTINUOUS_RATIO:
            return None

        gaps = [b - a for a, b in zip(timestamps, timestamps[1:])]
        if not gaps:
            return None

        mean_gap = statistics.fmean(gaps)
        if mean_gap <= 0:
            return None
        stdev = statistics.pstdev(gaps)
        regularity = stdev / mean_gap

        if regularity > _REGULARITY_THRESHOLD:
            return None

        pid = info.get("pid")
        process_name, exe = self._process_identity(pid)
        remote_ip = info.get("remote_ip")
        remote_port = info.get("remote_port")
        endpoint = format_endpoint(remote_ip, remote_port)

        # Signed vendor software polls on a schedule by design — sync clients,
        # update checks, and telemetry all produce a textbook beacon signature.
        # Reporting those at high severity buries the one case that matters, so
        # the process behind the pattern sets the severity.
        trusted = self._is_trusted_process(exe)
        severity = "low" if trusted else "high"
        confidence = 0.25 if trusted else 0.6

        return AgentFinding(
            finding_type="c2_beaconing",
            severity=severity,
            title=(
                f"Periodic callback pattern to {endpoint}"
                + (f" from {process_name}" if trusted and process_name else "")
            ),
            description=(
                f"{'Process ' + process_name if process_name else 'A process'} "
                f"(PID {pid}) contacted {endpoint} "
                f"{len(timestamps)} times during a {samples * interval:.0f} second "
                f"observation window, at an average interval of {mean_gap:.1f} seconds "
                f"with a jitter coefficient of {regularity:.2f}.\n\n"
                f"Regular, low-jitter callbacks are the defining behavior of "
                f"command-and-control beaconing: an implant checking in for "
                f"instructions on a fixed schedule.\n\n"
                + (
                    f"The responsible binary is '{exe}', which sits in a protected "
                    f"vendor location. Sync clients, update checkers, and telemetry "
                    f"agents poll on exactly this kind of schedule, so this is most "
                    f"likely routine. It is recorded at low severity for correlation "
                    f"rather than as an alert; treat it as notable only if the "
                    f"destination is unexpected for this application."
                    if trusted
                    else "The responsible binary is not in a trusted vendor location"
                    + (f" ('{exe}')" if exe else " and could not be identified")
                    + ". Confirm what this process is and where it is calling before "
                    "dismissing the pattern."
                )
                + "\n\nThis detection uses connection timing only and does not inspect "
                "traffic contents."
            ),
            raw_data={
                **info,
                "process_name": process_name,
                "executable": exe,
                "trusted_publisher_path": trusted,
                "observations": len(timestamps),
                "sample_count": samples,
                "window_seconds": round(samples * interval, 1),
                "mean_interval_seconds": round(mean_gap, 2),
                "interval_stdev_seconds": round(stdev, 2),
                "regularity_coefficient": round(regularity, 3),
            },
            mitre_tactic="Command and Control",
            mitre_technique="T1071",
            asset_path=endpoint,
            # Timing alone is suggestive, not conclusive; polling software
            # produces the same shape.
            confidence_score=confidence,
            tags=["beaconing", "c2", "behavioral", "network"]
            + (["expected_polling", "low_confidence"] if trusted else []),
        )

    @staticmethod
    def _is_trusted_process(exe: str) -> bool:
        """
        Whether the binary sits in a location ordinary users cannot write to.

        Not a signature check — a path check. It separates vendor software
        installed by an administrator from a binary dropped into a user
        directory, which is the distinction that matters for this heuristic.
        """
        if not exe:
            return False
        if in_suspicious_directory(exe):
            return False
        lowered = exe.lower()
        return in_trusted_path(exe) or any(
            marker in lowered for marker in (r"\windows\system32", r"\windows\syswow64")
        )

    @staticmethod
    def _process_identity(pid: Optional[int]) -> tuple[str, str]:
        if pid is None:
            return "", ""
        try:
            proc = psutil.Process(pid)
            return proc.name(), (proc.exe() or "")
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError, OSError):
            return "", ""

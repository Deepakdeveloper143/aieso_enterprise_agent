from __future__ import annotations

import asyncio
import logging

from app.config import get_settings
from app.cost.meter import get_cost_meter
from app.cost.tracker import CostTracker
from app.database import get_session_factory, is_connection_failure
from app.management.fleet import FleetService
from app.management.task_queue import EndpointTaskQueue
from app.memory.store import SessionMemoryStore

logger = logging.getLogger(__name__)

# Frequent enough that the meter's queue stays shallow under normal load, rare
# enough that an idle deployment is not opening a database session every few
# seconds for nothing.
_COST_FLUSH_INTERVAL_SECONDS = 30

# Expiry has no natural trigger — nothing asks for a memory that has lapsed —
# so it runs on a slow timer. Hourly is far more often than a day-scale TTL
# needs, which keeps each pass small.
_MEMORY_PURGE_INTERVAL_SECONDS = 3_600

# Going offline produces no event: a machine that is switched off, or whose
# agent has crashed, cannot say so. Only the absence of a heartbeat reports it,
# and absence has to be looked for. Runs at the heartbeat interval so a device
# is marked offline promptly rather than lingering as "online" on the console.
_FLEET_SWEEP_INTERVAL_SECONDS = 60

# Heartbeats arrive at one row per device per minute — a thousand endpoints
# produce roughly 43 million rows a month — so pruning is not housekeeping, it
# is what keeps the table queryable.
_FLEET_PRUNE_INTERVAL_SECONDS = 6 * 3_600


class BackgroundMaintenance:
    """
    Periodic upkeep that no request is responsible for.

    Two jobs:

    *Cost flushing.* The LLM client records spend into a process-local meter
    because it has no database session and should not acquire one — coupling
    every completion to database availability would mean an unreachable
    database stops the assistant answering rather than merely stops it billing.
    Something has to move those records into the ledger, and this is it.

    *Memory expiry.* Session memory entries carry a TTL. Nothing reads an
    expired entry, so without a sweep they accumulate indefinitely.

    Neither job is allowed to take the process down. A failure is logged and
    the loop continues: the cost meter re-queues what it could not write, and
    a missed expiry pass costs nothing but a slightly larger table.
    """

    def __init__(
        self,
        cost_interval_seconds: int = _COST_FLUSH_INTERVAL_SECONDS,
        memory_interval_seconds: int = _MEMORY_PURGE_INTERVAL_SECONDS,
        fleet_sweep_interval_seconds: int = _FLEET_SWEEP_INTERVAL_SECONDS,
        fleet_prune_interval_seconds: int = _FLEET_PRUNE_INTERVAL_SECONDS,
    ) -> None:
        self._cost_interval = cost_interval_seconds
        self._memory_interval = memory_interval_seconds
        self._fleet_sweep_interval = fleet_sweep_interval_seconds
        self._fleet_prune_interval = fleet_prune_interval_seconds
        self._tasks: list[asyncio.Task] = []
        self._running = False
        self._settings = get_settings()

    async def start(self) -> None:
        if self._running:
            return
        self._running = True

        if self._settings.cost_tracking_enabled:
            self._tasks.append(asyncio.create_task(self._cost_flush_loop()))
        if self._settings.memory_enabled:
            self._tasks.append(asyncio.create_task(self._memory_purge_loop()))
        if self._settings.management_enabled:
            self._tasks.append(asyncio.create_task(self._fleet_sweep_loop()))
            self._tasks.append(asyncio.create_task(self._fleet_prune_loop()))

        logger.info("Background maintenance started (%d task(s)).", len(self._tasks))

    async def stop(self) -> None:
        self._running = False
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass
        self._tasks.clear()

        # One final drain so spend recorded in the seconds before shutdown is
        # not lost. Best-effort: if the database is already gone there is
        # nothing useful left to do about it.
        if self._settings.cost_tracking_enabled:
            try:
                await self._flush_costs()
            except Exception as exc:
                logger.warning("Final cost flush at shutdown failed: %s", exc)

        logger.info("Background maintenance stopped.")

    # ------------------------------------------------------------------

    async def _cost_flush_loop(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(self._cost_interval)
                await self._flush_costs()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_connection_failure(exc):
                    # Expected during a database restart. The meter keeps the
                    # records, so this is a delay rather than a loss, and
                    # logging it at error level every 30 seconds would bury
                    # everything else.
                    logger.warning("Cost flush deferred — database unreachable.")
                else:
                    logger.error("Cost flush failed: %s", exc, exc_info=True)

    async def _flush_costs(self) -> None:
        meter = get_cost_meter()
        if meter.pending_count == 0:
            return

        async with get_session_factory()() as session:
            try:
                written = await CostTracker(session, meter).flush_pending()
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        if written:
            logger.debug("Persisted %d LLM usage record(s).", written)

    async def _memory_purge_loop(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(self._memory_interval)
                async with get_session_factory()() as session:
                    try:
                        removed = await SessionMemoryStore(session).purge_expired()
                        await session.commit()
                    except Exception:
                        await session.rollback()
                        raise
                if removed:
                    logger.info("Purged %d expired session memory entries.", removed)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_connection_failure(exc):
                    logger.warning("Memory purge deferred — database unreachable.")
                else:
                    logger.error("Memory purge failed: %s", exc, exc_info=True)

    async def _fleet_sweep_loop(self) -> None:
        """
        Retire stale tasks and mark silent devices offline.

        Both are absence-driven and therefore cannot be event-triggered. A task
        nobody collected must not ambush a laptop returning from three weeks of
        leave, and a device that stopped reporting cannot report that it did.
        """
        while self._running:
            try:
                await asyncio.sleep(self._fleet_sweep_interval)
                async with get_session_factory()() as session:
                    try:
                        offline = await FleetService(session).mark_stale_devices_offline()
                        expired = await EndpointTaskQueue(session).expire_stale()
                        await session.commit()
                    except Exception:
                        await session.rollback()
                        raise
                if offline or expired:
                    logger.info(
                        "Fleet sweep: %d device(s) marked offline, %d task(s) retired.",
                        offline,
                        expired,
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_connection_failure(exc):
                    logger.warning("Fleet sweep deferred — database unreachable.")
                else:
                    logger.error("Fleet sweep failed: %s", exc, exc_info=True)

    async def _fleet_prune_loop(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(self._fleet_prune_interval)
                async with get_session_factory()() as session:
                    try:
                        removed = await FleetService(session).prune()
                        await session.commit()
                    except Exception:
                        await session.rollback()
                        raise
                if any(removed.values()):
                    logger.info("Fleet retention pass removed %s.", removed)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if is_connection_failure(exc):
                    logger.warning("Fleet pruning deferred — database unreachable.")
                else:
                    logger.error("Fleet pruning failed: %s", exc, exc_info=True)

    @property
    def is_running(self) -> bool:
        return self._running

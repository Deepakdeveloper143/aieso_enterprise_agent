from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Optional

from app.database import get_session_factory
from app.observability.context import bind_context
from app.orchestration.engine import InvestigationEngine

logger = logging.getLogger(__name__)

# Background runs, keyed by investigation. Held so shutdown can wait for them
# and so a duplicate run request is refused rather than starting a second
# scheduler against the same rows.
_TASKS: dict[uuid.UUID, asyncio.Task] = {}

# A hard ceiling on concurrent investigations in this process. Each one already
# bounds its own agent concurrency; this bounds how many of those exist at once,
# so a burst of alerts cannot open an unbounded number of database sessions.
MAX_CONCURRENT_INVESTIGATIONS = 8


class InvestigationBusy(RuntimeError):
    """Raised when the process is already running its maximum."""


def is_running(investigation_id: uuid.UUID) -> bool:
    task = _TASKS.get(investigation_id)
    return task is not None and not task.done()


def active_count() -> int:
    return sum(1 for task in _TASKS.values() if not task.done())


def launch(
    investigation_id: uuid.UUID,
    organization_id: uuid.UUID,
    correlation: Optional[str] = None,
) -> None:
    """
    Run an investigation in the background.

    It gets **its own database session**, not the request's. An investigation
    runs for minutes; holding the request's session open that long would block
    the response and hand a session to a task that outlives the connection it
    came from — the classic way async request handlers start using a closed
    session halfway through.
    """
    if is_running(investigation_id):
        logger.info("Investigation %s is already running.", investigation_id)
        return

    if active_count() >= MAX_CONCURRENT_INVESTIGATIONS:
        raise InvestigationBusy(
            f"This server is already running {MAX_CONCURRENT_INVESTIGATIONS} "
            f"investigations. Try again shortly."
        )

    task = asyncio.create_task(
        _run(investigation_id, organization_id, correlation),
        name=f"investigation-{investigation_id}",
    )
    _TASKS[investigation_id] = task
    task.add_done_callback(lambda _: _TASKS.pop(investigation_id, None))


async def _run(
    investigation_id: uuid.UUID,
    organization_id: uuid.UUID,
    correlation: Optional[str],
) -> None:
    # Re-bound inside the task. Context variables do not cross an
    # `asyncio.create_task` boundary in a way the request's teardown respects,
    # so without this every log line from the run loses the identifier that
    # ties it back to the request that started it.
    if correlation:
        bind_context(correlation_id=correlation, component="investigation")

    async with get_session_factory()() as session:
        engine = InvestigationEngine(session)
        try:
            investigation = await engine.get(organization_id, investigation_id)
            await engine.run(investigation)
        except asyncio.CancelledError:
            # Process shutdown. The engine's own cancellation path has already
            # persisted what it could; re-raised so the loop can finish tearing
            # down rather than believing this task is still alive.
            logger.warning(
                "Investigation %s cancelled by shutdown.", investigation_id
            )
            await session.rollback()
            raise
        except Exception as exc:
            logger.error(
                "Investigation %s ended in an unhandled error: %s",
                investigation_id,
                exc,
                exc_info=True,
            )
            await session.rollback()
            # Recorded on the row in a fresh session: the one above may be in a
            # failed transaction, and losing the reason is worse than the
            # original failure — a row stuck in INVESTIGATING with no
            # explanation is indistinguishable from one still working.
            await _record_failure(investigation_id, organization_id, str(exc))


async def _record_failure(
    investigation_id: uuid.UUID, organization_id: uuid.UUID, error: str
) -> None:
    try:
        async with get_session_factory()() as session:
            engine = InvestigationEngine(session)
            investigation = await engine.get(organization_id, investigation_id)
            await engine._fail(investigation, error)
    except Exception as exc:
        logger.error(
            "Could not record the failure of investigation %s: %s",
            investigation_id,
            exc,
        )


async def shutdown(timeout: float = 20.0) -> int:
    """
    Stop background investigations at shutdown.

    Cancelled rather than awaited to completion: an agent scan can take ten
    minutes, and a deployment that waits for one is a deployment that appears
    hung. The rows are left mid-stage and `recover_orphaned` marks them failed
    on the next startup, which is honest about what happened.
    """
    running = [task for task in _TASKS.values() if not task.done()]
    if not running:
        return 0

    logger.warning("Cancelling %d in-flight investigation(s) for shutdown.", len(running))
    for task in running:
        task.cancel()

    await asyncio.wait(running, timeout=timeout)
    _TASKS.clear()
    return len(running)

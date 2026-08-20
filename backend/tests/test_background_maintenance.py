"""
Background maintenance resilience.

The request-path behaviour on an unreachable database is covered in
test_database_availability.py. This covers the other half: a maintenance loop
must **defer** on a connection failure without dying, and **recover** — run its
work — on the next tick once the database is back. A loop that crashed on the
first outage would silently stop sweeping the fleet or purging memory for the
life of the process, with nothing to restart it.
"""
from __future__ import annotations

import asyncio
import logging

import pytest

from app.background import BackgroundMaintenance
from app.memory.store import SessionMemoryStore


def _session_factory_yielding(session):
    """
    Stand in for `get_session_factory`: called once to get a maker, whose call
    returns an async context manager yielding the test session — the same shape
    the loop expects, without opening a second real connection.
    """

    class _Ctx:
        async def __aenter__(self):
            return session

        async def __aexit__(self, *_exc):
            # Do not close the fixture's session; the test owns it.
            return False

    def _maker():
        return _Ctx()

    return lambda: _maker


@pytest.mark.asyncio
async def test_memory_purge_defers_then_recovers(db_session, monkeypatch, caplog):
    maintenance = BackgroundMaintenance(memory_interval_seconds=0)
    maintenance._running = True

    calls = {"n": 0}

    async def fake_purge(self):
        calls["n"] += 1
        if calls["n"] == 1:
            # The database went away mid-pass — the exact class the loop must
            # treat as retryable rather than fatal.
            raise ConnectionRefusedError("database gone")
        # Recovered: do the work, then let the loop end so the test finishes.
        maintenance._running = False
        return 3

    monkeypatch.setattr(SessionMemoryStore, "purge_expired", fake_purge)
    monkeypatch.setattr("app.background.get_session_factory", _session_factory_yielding(db_session))

    with caplog.at_level(logging.WARNING):
        # The timeout is the real assertion against a hang: a loop that swallowed
        # the failure into an infinite tight spin, or that died and left the task
        # pending, would trip it.
        await asyncio.wait_for(maintenance._memory_purge_loop(), timeout=5)

    # Failed once, then ran again — the loop survived the outage and recovered.
    assert calls["n"] == 2
    assert "Memory purge deferred" in caplog.text


@pytest.mark.asyncio
async def test_a_real_bug_in_a_loop_is_surfaced_not_deferred(db_session, monkeypatch, caplog):
    """
    A non-connection error is a bug, not an outage: it is logged at error level
    (not the quiet 'deferred' warning) and still must not kill the loop.
    """
    maintenance = BackgroundMaintenance(memory_interval_seconds=0)
    maintenance._running = True

    calls = {"n": 0}

    async def fake_purge(self):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ValueError("a genuine bug, not a dropped connection")
        maintenance._running = False
        return 0

    monkeypatch.setattr(SessionMemoryStore, "purge_expired", fake_purge)
    monkeypatch.setattr("app.background.get_session_factory", _session_factory_yielding(db_session))

    with caplog.at_level(logging.WARNING):
        await asyncio.wait_for(maintenance._memory_purge_loop(), timeout=5)

    assert calls["n"] == 2  # the loop survived the bug and kept running
    assert "Memory purge failed" in caplog.text
    assert "deferred" not in caplog.text.lower()


@pytest.mark.asyncio
async def test_cancellation_stops_the_loop_cleanly(db_session, monkeypatch):
    """CancelledError must propagate — it is shutdown, not an error to swallow."""
    maintenance = BackgroundMaintenance(memory_interval_seconds=0)
    maintenance._running = True

    async def slow_purge(self):
        await asyncio.sleep(10)
        return 0

    monkeypatch.setattr(SessionMemoryStore, "purge_expired", slow_purge)
    monkeypatch.setattr("app.background.get_session_factory", _session_factory_yielding(db_session))

    task = asyncio.create_task(maintenance._memory_purge_loop())
    await asyncio.sleep(0.05)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task

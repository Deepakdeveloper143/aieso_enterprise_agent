from __future__ import annotations

import asyncio
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.cost.meter import get_cost_meter
from app.database import Base
from app.edge.rate_limit import get_rate_limiter
from app.monitoring.hub import get_monitoring_hub

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture(autouse=True)
async def _reset_process_singletons():
    """
    Clear process-wide state between tests.

    The edge rate limiter and the cost meter are deliberately singletons: they
    have to be shared by every request in a process to mean anything. Under
    test that becomes a leak, because every request arrives from the same
    client address over the ASGI transport, so one bucket is shared by the
    whole suite — a test that signs in five times exhausts the authentication
    tier for every test that follows it, and the failures land wherever the
    ordering happens to put them.

    The limiter is reset rather than disabled, so tests keep exercising the
    real middleware stack instead of a configuration nothing ships with.

    Reset through `get_rate_limiter()` rather than by replacing the module
    singleton: the middleware caches the instance it resolved on its first
    request, so swapping the global would leave it holding the old one.

    The monitoring hub is the same kind of state for the same reason — one
    process, one fan-out — and a test that leaves a subscriber attached would
    otherwise have every later test's events delivered into a queue nobody
    reads, until the slow-subscriber threshold trips somewhere unrelated.
    """
    yield
    await get_rate_limiter().reset()
    get_cost_meter().reset()
    await get_monitoring_hub().close()


@pytest_asyncio.fixture
async def test_engine():
    import app.models  # noqa: F401 — registers all mappers before create_all

    engine = create_async_engine(TEST_DATABASE_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(test_engine) -> AsyncGenerator[AsyncSession, None]:
    session_factory = async_sessionmaker(
        test_engine, class_=AsyncSession, expire_on_commit=False
    )
    async with session_factory() as session:
        yield session
        await session.rollback()

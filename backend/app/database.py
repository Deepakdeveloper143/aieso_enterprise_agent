from __future__ import annotations

import logging
import socket
from typing import AsyncGenerator, Iterator, Optional

from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings
from app.exceptions import SchemaOutOfDateError

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_engine() -> AsyncEngine:
    """Lazily create the engine so importing this module never opens a connection."""
    global _engine
    if _engine is None:
        settings = get_settings()
        options: dict = {"echo": settings.debug}

        # SQLite uses StaticPool, which rejects the connection-pool arguments a
        # networked database needs. Passing them unconditionally made the app
        # unable to start against SQLite at all, which local development and
        # small on-premise deployments rely on.
        if not settings.database_url.startswith("sqlite"):
            options.update(
                pool_size=settings.database_pool_size,
                max_overflow=settings.database_max_overflow,
                pool_timeout=settings.database_pool_timeout_seconds,
                pool_pre_ping=True,
                pool_recycle=3600,
                connect_args={"timeout": settings.database_connect_timeout_seconds},
            )

        _engine = create_async_engine(settings.database_url, **options)
    return _engine


# ----------------------------------------------------------------------
# Connectivity failures
#
# "The database could not be reached" and "the database rejected this
# statement" are different events: the first is infrastructure and the client
# should retry, the second is a bug and retrying will not help. Telling them
# apart is what lets the API answer 503 instead of burying an unreachable host
# under a 500 and a page of driver traceback.
# ----------------------------------------------------------------------

# Matched by name so this module does not import asyncpg, which is absent from
# SQLite-only installations.
_DRIVER_CONNECTION_ERRORS = frozenset({
    "ConnectionDoesNotExistError",   # dropped mid-statement
    "ConnectionFailureError",
    "ConnectionRejectionError",
    "CannotConnectNowError",         # server starting up or shutting down
    "TooManyConnectionsError",
    "InternalServerError",           # how Supavisor reports "no free clients"
    "PostgresConnectionError",
})


def _exception_chain(exc: BaseException) -> Iterator[BaseException]:
    """Walk __cause__/__context__, guarding against a cycle."""
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def is_connection_failure(exc: BaseException) -> bool:
    """
    True when `exc` means the database was unreachable.

    The real cause is usually several layers down — a socket error wrapped by
    the driver, wrapped again by SQLAlchemy — so the whole chain is inspected
    rather than just the outermost type.
    """
    for error in _exception_chain(exc):
        # gaierror is DNS; ConnectionError covers reset/refused/aborted.
        if isinstance(error, (socket.gaierror, socket.herror, ConnectionError, TimeoutError)):
            return True
        if isinstance(error, DBAPIError) and error.connection_invalidated:
            return True
        if type(error).__name__ in _DRIVER_CONNECTION_ERRORS:
            return True
    return False


def describe_connection_failure(exc: BaseException) -> str:
    """A single log-friendly line naming the host and the underlying cause."""
    root = list(_exception_chain(exc))[-1]
    host = "the database"
    try:
        from sqlalchemy.engine import make_url

        host = make_url(get_settings().database_url).host or host
    except Exception:  # pragma: no cover - diagnostics must never raise
        pass
    return f"{host} unreachable: {type(root).__name__}: {root}"


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autocommit=False,
            autoflush=False,
        )
    return _session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with get_session_factory()() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            # A rollback on a connection that has already died raises in turn,
            # and that secondary error would replace the one that actually
            # explains the failure. The original is what the caller needs.
            try:
                await session.rollback()
            except Exception as rollback_exc:
                logger.debug("Rollback after an earlier failure also failed: %s", rollback_exc)
            raise
        finally:
            try:
                await session.close()
            except Exception as close_exc:
                logger.debug("Closing a failed session raised: %s", close_exc)


async def get_current_revision() -> Optional[str]:
    """The migration revision the database is currently at, or None if unmigrated."""
    from alembic.runtime.migration import MigrationContext

    def _read(sync_conn) -> Optional[str]:
        return MigrationContext.configure(sync_conn).get_current_revision()

    async with get_engine().connect() as conn:
        return await conn.run_sync(_read)


def get_head_revision() -> Optional[str]:
    """The newest revision defined in the migrations directory."""
    from pathlib import Path

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    backend_dir = Path(__file__).resolve().parent.parent
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "migrations"))
    return ScriptDirectory.from_config(config).get_current_head()


async def verify_schema_is_current(strict: bool = True) -> bool:
    """
    Compare the database's revision against the newest migration.

    Running against a stale schema fails at the first query that touches a
    missing column — often mid-request, long after startup. Checking once at
    boot turns that into a clear message before any traffic is served.
    """
    head = get_head_revision()
    if head is None:
        return True

    try:
        current = await get_current_revision()
    except Exception as exc:  # pragma: no cover - depends on the backend being reachable
        logger.warning("Could not determine the database schema revision: %s", exc)
        return False

    if current == head:
        logger.info("Database schema is current (revision %s).", head)
        return True

    error = SchemaOutOfDateError(current, head)
    if strict:
        raise error
    logger.warning(error.message)
    return False


async def init_db() -> None:
    """
    Create all tables directly from the models, bypassing migrations.

    Used by the test suite, which builds a throwaway in-memory database and
    needs it fast. Application startup must not call this: a schema built by
    create_all can drift from the one migrations produce, and the difference
    only surfaces in production where migrations are the only path.
    """
    import app.models  # noqa: F401 — registers all mappers before create_all

    async with get_engine().begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database tables initialized from models (migrations bypassed).")


async def dispose_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None
        logger.info("Database engine disposed.")

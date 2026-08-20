from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.config import get_settings
from app.database import Base

# Importing the package registers every mapper. Without it autogenerate sees an
# empty metadata and cheerfully produces a migration that drops the schema.
import app.models  # noqa: F401

config = context.config

# `fileConfig` does not add logging configuration — it *replaces* it. It clears
# the root logger's handlers and, because `disable_existing_loggers` defaults to
# True, switches off every logger that already exists but is not named in
# alembic.ini. That is the right behaviour when Alembic owns the process, and
# destructive when it does not: running a migration in-process from the
# application, a management command, or a test silently takes down the host's
# logging and leaves it down.
#
# So it is applied only when nothing has asked to keep its own configuration.
# A programmatic caller opts out with:
#
#     config.attributes["configure_logger"] = False
#
# and `disable_existing_loggers=False` limits the damage even when it does run,
# since a logger created before Alembic started is not evidence that it should
# be silenced.
if config.config_file_name is not None and config.attributes.get(
    "configure_logger", True
):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def get_url() -> str:
    """
    Resolve the database URL from application settings.

    Read from app.config rather than alembic.ini so migrations and the running
    application cannot be pointed at different databases, and so credentials
    stay in the environment instead of a checked-in file.
    """
    return get_settings().database_url


def _is_sqlite(url: str) -> bool:
    return url.startswith("sqlite")


def _configure(connection: Connection | None = None, url: str | None = None) -> None:
    resolved_url = url or get_url()
    context.configure(
        connection=connection,
        url=resolved_url if connection is None else None,
        target_metadata=target_metadata,
        literal_binds=connection is None,
        dialect_opts={"paramstyle": "named"} if connection is None else {},
        # Detect column type changes, not just added and dropped columns.
        compare_type=True,
        compare_server_default=True,
        # SQLite cannot ALTER most column properties. Batch mode rebuilds the
        # table instead, which keeps the same migration script working on both
        # SQLite and PostgreSQL.
        render_as_batch=_is_sqlite(resolved_url),
        include_object=include_object,
        render_item=render_item,
    )


def render_item(type_, obj, autogen_context) -> str | bool:
    """
    Render portable column types by name instead of by their PostgreSQL impl.

    `JSONBType` is `JSONB().with_variant(JSON(), "sqlite")`. Autogenerate
    renders the base type and drops the variant, producing `postgresql.JSONB()`
    — which is both an undefined name in the migration and uncompilable on
    SQLite. Emitting the shared alias keeps one migration working on both
    backends.
    """
    if type_ == "type" and isinstance(obj, JSONB):
        autogen_context.imports.add("import app.models.types")
        return "app.models.types.JSONBType"
    # Everything else uses Alembic's default rendering.
    return False


def include_object(obj, name, type_, reflected, compare_to) -> bool:
    """Keep Alembic's own bookkeeping table out of autogenerate."""
    if type_ == "table" and name == "alembic_version":
        return False
    return True


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting — for reviewing or handing to a DBA."""
    _configure()
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    _configure(connection=connection)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_url()

    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """
    Run migrations against a live database.

    When Alembic is driven from inside an existing event loop (as the schema
    drift test does), reuse that loop's connection instead of calling
    asyncio.run, which would fail on a loop that is already running.
    """
    connectable = config.attributes.get("connection", None)
    if connectable is not None:
        do_run_migrations(connectable)
        return

    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect

from app.config import get_settings
from app.database import Base

import app.models  # noqa: F401 — registers every mapper

BACKEND_DIR = Path(__file__).resolve().parent.parent


def _alembic_config() -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    # Alembic's `fileConfig` replaces the process's logging configuration
    # rather than adding to it: root handlers are cleared and every existing
    # logger is switched off. Running a migration here would therefore take
    # down pytest's log capture for the rest of the session — which it did,
    # making an unrelated caplog assertion in tests/test_threat_intelligence.py
    # fail depending on file order. `migrations/env.py` honours this flag.
    config.attributes["configure_logger"] = False
    return config


@pytest.fixture
def migrated_db(tmp_path) -> Iterator[str]:
    """
    A file-backed SQLite database with migrations applied.

    A file rather than :memory: because Alembic opens its own connection, and
    an in-memory database would not be shared with it.
    """
    db_path = tmp_path / "migrations.db"
    async_url = f"sqlite+aiosqlite:///{db_path}"
    sync_url = f"sqlite:///{db_path}"

    previous = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = async_url
    get_settings.cache_clear()

    try:
        command.upgrade(_alembic_config(), "head")
        yield sync_url
    finally:
        if previous is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous
        get_settings.cache_clear()


# ----------------------------------------------------------------------
# Migration history integrity
# ----------------------------------------------------------------------

def test_migration_history_has_a_single_head():
    """
    Two heads mean two developers branched the history, and `upgrade head`
    becomes ambiguous. Cheap to detect, painful to discover during a deploy.
    """
    heads = ScriptDirectory.from_config(_alembic_config()).get_heads()
    assert len(heads) == 1, f"expected one migration head, found {heads}"


def test_every_revision_is_reachable_from_head():
    script = ScriptDirectory.from_config(_alembic_config())
    head = script.get_current_head()

    reachable = {rev.revision for rev in script.iterate_revisions(head, "base")}
    all_revisions = {rev.revision for rev in script.walk_revisions()}

    assert reachable == all_revisions, (
        f"orphaned revisions not reachable from head: {all_revisions - reachable}"
    )


def test_every_migration_defines_a_downgrade():
    """A migration that cannot be reversed is a deploy with no rollback."""
    script = ScriptDirectory.from_config(_alembic_config())
    for revision in script.walk_revisions():
        module = revision.module
        assert hasattr(module, "downgrade"), f"{revision.revision} has no downgrade()"


# ----------------------------------------------------------------------
# Schema drift — the check that keeps migrations honest
# ----------------------------------------------------------------------

def test_migrations_match_the_models(migrated_db):
    """
    The migrated schema must equal what the models describe.

    This is the guard against the failure mode migrations exist to prevent:
    someone edits a model, the tests pass because the suite builds its schema
    with create_all, and production breaks because no migration was written.
    """
    engine = create_engine(migrated_db)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(
                connection,
                opts={
                    "compare_type": True,
                    "target_metadata": Base.metadata,
                    "include_object": lambda obj, name, type_, reflected, compare_to: not (
                        type_ == "table" and name == "alembic_version"
                    ),
                },
            )
            diff = compare_metadata(context, Base.metadata)
    finally:
        engine.dispose()

    assert diff == [], (
        "The models and migrations have diverged. Run:\n"
        "  alembic revision --autogenerate -m \"describe the change\"\n"
        f"Detected differences: {diff}"
    )


def test_migrated_schema_contains_every_model_table(migrated_db):
    engine = create_engine(migrated_db)
    try:
        actual = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    expected = set(Base.metadata.tables.keys())
    assert expected <= actual, f"missing tables after migration: {expected - actual}"
    assert "alembic_version" in actual


@pytest.mark.parametrize(
    "table,columns",
    [
        # Columns added after the initial auth and user-management work. If a
        # migration were ever regenerated from a stale model these would vanish.
        ("users", {"failed_login_count", "locked_until", "must_change_password",
                   "password_changed_at", "last_login_at"}),
        ("findings", {"fingerprint", "occurrence_count", "risk_score",
                      "first_seen_at", "last_seen_at"}),
        ("refresh_tokens", {"jti", "token_hash", "revoked", "replaced_by_jti"}),
        ("login_attempts", {"email", "succeeded", "failure_reason", "ip_address"}),
    ],
)
def test_security_critical_columns_are_migrated(migrated_db, table, columns):
    engine = create_engine(migrated_db)
    try:
        actual = {c["name"] for c in inspect(engine).get_columns(table)}
    finally:
        engine.dispose()

    assert columns <= actual, f"{table} is missing {columns - actual}"


# ----------------------------------------------------------------------
# Reversibility
# ----------------------------------------------------------------------

def test_downgrade_to_base_removes_the_schema(migrated_db):
    command.downgrade(_alembic_config(), "base")

    engine = create_engine(migrated_db)
    try:
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
    finally:
        engine.dispose()

    assert remaining == set(), f"downgrade left tables behind: {remaining}"


def test_upgrade_downgrade_upgrade_is_stable(migrated_db):
    """A migration that only works on a clean database is not a migration."""
    config = _alembic_config()
    command.downgrade(config, "base")
    command.upgrade(config, "head")

    engine = create_engine(migrated_db)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(
                connection,
                opts={
                    "compare_type": True,
                    "target_metadata": Base.metadata,
                    "include_object": lambda obj, name, type_, reflected, compare_to: not (
                        type_ == "table" and name == "alembic_version"
                    ),
                },
            )
            diff = compare_metadata(context, Base.metadata)
            revision = context.get_current_revision()
    finally:
        engine.dispose()

    assert diff == [], f"schema differs after a downgrade/upgrade cycle: {diff}"
    assert revision == ScriptDirectory.from_config(config).get_current_head()


def test_running_a_migration_leaves_the_hosts_logging_alone(migrated_db, caplog):
    """
    Alembic's `fileConfig` replaces logging rather than extending it.

    Left unguarded it clears the root logger's handlers and — because
    `disable_existing_loggers` defaults to True — switches off every logger
    created before it ran. That is right when Alembic owns the process and
    wrong whenever it does not: an application that migrates on startup, a
    management command, or a test session loses its logging silently and does
    not get it back.

    This is not hypothetical. It cost a caplog assertion in
    tests/test_threat_intelligence.py, which failed or passed depending on
    which files ran before it.
    """
    import logging

    probe = logging.getLogger("tests.migration_logging_probe")

    with caplog.at_level(logging.WARNING):
        command.downgrade(_alembic_config(), "base")
        command.upgrade(_alembic_config(), "head")
        probe.warning("still audible after a migration")

    assert "still audible after a migration" in caplog.text
    assert probe.disabled is False

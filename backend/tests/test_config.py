from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.config import Settings, get_settings

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


# ----------------------------------------------------------------------
# .env discovery
#
# Regression: env_file was the relative string ".env", resolved against the
# working directory. Running `uvicorn app.main:app` from backend/ therefore
# loaded no configuration at all — every setting silently fell back to its
# default, including the placeholder secret key, which then failed the startup
# guard with a message that pointed at the wrong problem.
# ----------------------------------------------------------------------

def test_env_file_paths_are_absolute():
    configured = Settings.model_config.get("env_file")
    assert configured, "no env_file configured"
    paths = configured if isinstance(configured, (tuple, list)) else [configured]
    for path in paths:
        assert Path(path).is_absolute(), f"{path} is resolved against the working directory"


def test_env_file_locations_are_the_project_root_and_backend():
    paths = [Path(p) for p in Settings.model_config["env_file"]]
    assert PROJECT_ROOT / ".env" in paths
    assert BACKEND_DIR / ".env" in paths


def test_settings_load_identically_from_any_working_directory(tmp_path, monkeypatch):
    """Configuration must not depend on where the process was launched."""
    from_backend = Settings()
    monkeypatch.chdir(tmp_path)
    from_elsewhere = Settings()

    assert from_backend.secret_key == from_elsewhere.secret_key
    assert from_backend.database_url == from_elsewhere.database_url
    assert from_backend.allowed_origins == from_elsewhere.allowed_origins


# ----------------------------------------------------------------------
# CORS origins
#
# Regression: allowed_origins was typed list[str]. pydantic-settings
# JSON-decodes complex field types straight from the env file, and that runs
# before any validator — so a comma-separated ALLOWED_ORIGINS raised
# SettingsError at import time, and the before-validator written to split it
# was unreachable.
# ----------------------------------------------------------------------

def test_comma_separated_origins_are_parsed(monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", "http://a.test,http://b.test , http://c.test")
    settings = Settings()
    assert settings.allowed_origins == ["http://a.test", "http://b.test", "http://c.test"]


def test_json_list_origins_are_also_accepted(monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", '["http://a.test", "http://b.test"]')
    assert Settings().allowed_origins == ["http://a.test", "http://b.test"]


def test_single_origin(monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", "http://only.test")
    assert Settings().allowed_origins == ["http://only.test"]


def test_empty_origins_yield_an_empty_list(monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", "")
    assert Settings().allowed_origins == []


def test_origins_default_when_unset(monkeypatch):
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    # Ignore the developer's real .env (which may set ALLOWED_ORIGINS) so this
    # asserts the true in-code default, not whatever the local environment has.
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    assert Settings().allowed_origins == [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:5175",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5175",
    ]


# ----------------------------------------------------------------------
# Database driver
#
# Regression: a 'postgresql://' URL — the form every hosting dashboard hands
# out — resolves to psycopg2, which is the wrong driver for an async engine
# and not a dependency. The failure read "No module named 'psycopg2'", which
# says nothing about the URL being the problem.
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "given,expected_driver",
    [
        ("postgresql://u:p@host:5432/db", "postgresql+asyncpg"),
        ("postgres://u:p@host:5432/db", "postgresql+asyncpg"),
        ("postgresql+asyncpg://u:p@host:5432/db", "postgresql+asyncpg"),
        ("sqlite+aiosqlite:///./local.db", "sqlite+aiosqlite"),
    ],
)
def test_database_url_uses_an_async_driver(monkeypatch, given, expected_driver):
    monkeypatch.setenv("DATABASE_URL", given)
    assert Settings().database_url.split("://")[0] == expected_driver


def test_normalization_preserves_credentials_and_path(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:p%40ss@db.example.com:5432/postgres")
    url = Settings().database_url
    assert url == "postgresql+asyncpg://user:p%40ss@db.example.com:5432/postgres"


# ----------------------------------------------------------------------
# The configured deployment must actually be startable
# ----------------------------------------------------------------------

def test_configured_secret_key_passes_the_startup_guard():
    """
    The guard rejects placeholder keys, so a repository left with the template
    value cannot start. This asserts that whatever key is configured in the
    current environment is actually usable.

    An environment with no deployment configuration — CI, which has no .env — has
    only the template placeholder present, so there is no real key to validate;
    the check is skipped rather than reported as a failure. The rejection of
    placeholder keys itself is covered hermetically by
    test_security_primitives.test_placeholder_secret_keys_are_refused.
    """
    from app.core.security import INSECURE_SECRET_KEYS, validate_secret_key

    settings = get_settings()
    if not settings.secret_key or settings.secret_key in INSECURE_SECRET_KEYS:
        pytest.skip("no deployment SECRET_KEY configured in this environment")
    validate_secret_key(settings.secret_key, debug=settings.debug)

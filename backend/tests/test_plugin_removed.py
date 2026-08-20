"""
The Plugin Agent has been removed from AI-ESO.

These tests are the guard against it coming back by accident — a stray import, a
re-registration, or a route left behind a hidden UI. The removal must be
complete: not registered, not routable, not modelled.
"""
from __future__ import annotations

import pytest

from app.main import app


def test_no_plugin_routes_are_registered():
    plugin_paths = [
        r.path
        for r in app.routes
        if "/plugins" in getattr(r, "path", "") or "/plugin/" in getattr(r, "path", "")
    ]
    assert plugin_paths == [], f"stale plugin routes: {plugin_paths}"


def test_the_openapi_has_no_plugin_paths():
    paths = app.openapi().get("paths", {})
    assert not [p for p in paths if "plugin" in p.lower()]


def test_main_does_not_register_a_plugin_agent():
    # A stale registration would be a line in main's startup that imports a now
    # -deleted module, so the source is the honest place to check it.
    import inspect

    import app.main as main_module

    source = inspect.getsource(main_module)
    assert "PluginAgent" not in source
    assert "app.agents.plugin" not in source


def test_plugin_modules_are_gone():
    import importlib

    for module in (
        "app.agents.plugin",
        "app.agents.plugin.agent",
        "app.models.plugin",
        "app.models.plugin_registry",
        "app.api.v1.endpoints.plugins",
    ):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(module)


def test_plugin_config_settings_are_gone():
    from app.config import get_settings

    settings = get_settings()
    assert not hasattr(settings, "plugin_installation_enabled")
    assert not hasattr(settings, "plugin_max_package_bytes")

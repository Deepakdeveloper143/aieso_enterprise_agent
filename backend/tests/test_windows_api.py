from __future__ import annotations

import asyncio
import sys

import pytest

from app.agents.windows_api import (
    IS_WINDOWS,
    PS_DEFENDER_STATUS,
    WindowsAPI,
    run_process,
)

windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="requires Windows")


# ----------------------------------------------------------------------
# Event loop independence
#
# Regression: subprocesses were launched with asyncio.create_subprocess_exec,
# which raises NotImplementedError on Windows' SelectorEventLoop. Uvicorn runs
# a SelectorEventLoop, so every PowerShell-backed scanner failed under the
# server while working fine from a script — the security agent lost persistence,
# defender, firewall, ransomware and usb; network lost dns and interfaces;
# quantum lost the certificate store and TLS config. Nothing surfaced to the
# operator beyond a smaller finding count.
# ----------------------------------------------------------------------

def _selector_loop() -> asyncio.AbstractEventLoop:
    """The loop uvicorn uses on Windows."""
    if sys.platform == "win32":
        return asyncio.SelectorEventLoop()
    return asyncio.new_event_loop()


def test_run_process_works_on_a_selector_event_loop():
    """This is the exact loop the failure occurred on."""
    loop = _selector_loop()
    try:
        argv = ["cmd", "/c", "echo", "ok"] if IS_WINDOWS else ["echo", "ok"]
        returncode, stdout, _ = loop.run_until_complete(run_process(argv, timeout=20))
    finally:
        loop.close()

    assert returncode == 0, "subprocess must run regardless of event loop type"
    assert b"ok" in stdout


@windows_only
def test_powershell_works_on_a_selector_event_loop():
    """The end-to-end path a scanner takes, on the loop that used to break it."""
    loop = _selector_loop()
    try:
        result = loop.run_until_complete(WindowsAPI().run_powershell(PS_DEFENDER_STATUS))
    finally:
        loop.close()

    # None means the command failed outright. Defender may legitimately report
    # nothing, but it must not fail to launch.
    assert result is not None, "PowerShell must execute under a SelectorEventLoop"


@pytest.mark.asyncio
async def test_run_process_reports_a_nonzero_exit():
    argv = ["cmd", "/c", "exit", "3"] if IS_WINDOWS else ["sh", "-c", "exit 3"]
    returncode, _, _ = await run_process(argv, timeout=20)
    assert returncode == 3


@pytest.mark.asyncio
async def test_run_process_returns_none_for_a_missing_binary():
    """A missing executable must be reported, not raised."""
    returncode, _, stderr = await run_process(["definitely-not-a-real-binary-xyz"], timeout=10)
    assert returncode is None
    assert stderr


@pytest.mark.asyncio
async def test_run_process_times_out_without_hanging():
    argv = (
        ["cmd", "/c", "ping", "-n", "20", "127.0.0.1"]
        if IS_WINDOWS
        else ["sleep", "20"]
    )
    returncode, _, stderr = await run_process(argv, timeout=2)
    assert returncode is None
    assert b"timed out" in stderr


@pytest.mark.asyncio
async def test_run_process_does_not_block_the_event_loop():
    """Subprocess work runs in a worker thread, so the loop keeps serving."""
    ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    beat = asyncio.create_task(heartbeat())
    argv = ["cmd", "/c", "ping", "-n", "3", "127.0.0.1"] if IS_WINDOWS else ["sleep", "2"]
    await run_process(argv, timeout=20)
    stop.set()
    await beat

    assert ticks > 5, f"event loop appears blocked during a subprocess ({ticks} ticks)"


@pytest.mark.asyncio
async def test_powershell_is_skipped_off_windows(monkeypatch):
    import app.agents.windows_api as module

    monkeypatch.setattr(module, "IS_WINDOWS", False)
    assert await WindowsAPI().run_powershell(PS_DEFENDER_STATUS) is None

"""
The IAM agent — local identity posture.

Driven through a fixture Windows API rather than the real host, so the
assertions are about the *reasoning* (which account states are risks, and how
they are described) rather than about whatever accounts happen to exist on the
machine running the suite.
"""
from __future__ import annotations

import json
from typing import Any, Optional

import pytest

from app.agents.iam import IAMAgent
from app.agents.iam.scanners import (
    LocalAccountScanner,
    PasswordPolicyScanner,
    PrivilegedGroupScanner,
    _as_list,
    _parse_ps_date,
)
from app.agents.scanner_base import ScannerContext
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentTask


class FixtureWindowsAPI(WindowsAPI):
    """
    A real `WindowsAPI` with its PowerShell layer replaced.

    Subclassed rather than mocked so everything else — the timeout, the output
    cap, the JSON handling — stays the code under test. A mock would pass while
    the real parsing was broken.
    """

    def __init__(self, responses: dict[str, Any]) -> None:
        super().__init__()
        self._responses = responses

    @property
    def available(self) -> bool:
        return True

    async def run_powershell(self, command) -> Optional[Any]:
        return self._responses.get(command.name)


def _ctx(responses: dict[str, Any]) -> ScannerContext:
    return ScannerContext(windows_api=FixtureWindowsAPI(responses))


async def _collect(scanner, responses: dict[str, Any]) -> list:
    return [finding async for finding in scanner.scan(_ctx(responses))]


# ======================================================================
# PowerShell output handling
# ======================================================================

def test_a_single_row_is_not_lost():
    """
    `ConvertTo-Json` emits a bare object, not a one-element array, when a query
    returns exactly one row. On a workstation with one account that is the
    common case — a caller assuming a list would silently see nothing.
    """
    assert _as_list({"Name": "alice"}) == [{"Name": "alice"}]
    assert _as_list([{"Name": "alice"}, {"Name": "bob"}]) == [
        {"Name": "alice"},
        {"Name": "bob"},
    ]
    assert _as_list(None) == []
    assert _as_list("unexpected") == []


def test_powershell_epoch_dates_parse():
    """Windows PowerShell 5.1 serializes DateTime as /Date(ms)/, and 5.1 is
    what ships with Windows."""
    parsed = _parse_ps_date("/Date(1700000000000)/")
    assert parsed is not None and parsed.year == 2023

    iso = _parse_ps_date("2026-01-15T10:30:00Z")
    assert iso is not None and iso.year == 2026

    assert _parse_ps_date(None) is None
    assert _parse_ps_date("not a date") is None


# ======================================================================
# Accounts
# ======================================================================

def _user(name: str, **overrides: Any) -> dict[str, Any]:
    base = {
        "Name": name,
        "Enabled": True,
        "PasswordRequired": True,
        "PasswordExpires": "2026-12-01T00:00:00Z",
        "LastLogon": "2026-08-10T09:00:00Z",
        "SID": f"S-1-5-21-1-2-3-{1000 + abs(hash(name)) % 500}",
    }
    base.update(overrides)
    return base


@pytest.mark.asyncio
async def test_a_passwordless_account_is_critical():
    findings = await _collect(
        LocalAccountScanner(),
        {"local_users": [_user("kiosk", PasswordRequired=False)]},
    )
    match = next(f for f in findings if "no password" in f.title)
    assert match.severity == "critical"
    assert "kiosk" in match.description
    # No other control on the endpoint compensates, so the description must
    # not hedge.
    assert "No other control" in match.description


@pytest.mark.asyncio
async def test_a_disabled_account_carries_no_standing_risk():
    """Reporting disabled accounts would bury the enabled ones that matter."""
    findings = await _collect(
        LocalAccountScanner(),
        {"local_users": [_user("old", Enabled=False, PasswordRequired=False)]},
    )
    assert findings == []


@pytest.mark.asyncio
async def test_the_builtin_administrator_is_matched_on_its_sid_not_its_name():
    """
    Renaming the built-in Administrator is exactly what an attacker does to
    make it look ordinary. RID 500 is what does not change.
    """
    findings = await _collect(
        LocalAccountScanner(),
        {"local_users": [_user("HelpdeskSvc", SID="S-1-5-21-9-9-9-500")]},
    )
    match = next(f for f in findings if "Built-in Administrator" in f.title)
    assert match.severity == "high"
    assert "HelpdeskSvc" in match.title
    assert "cannot be locked out" in match.description


@pytest.mark.asyncio
async def test_an_enabled_guest_account_is_reported():
    findings = await _collect(
        LocalAccountScanner(),
        {"local_users": [_user("Guest", SID="S-1-5-21-9-9-9-501")]},
    )
    match = next(f for f in findings if "Guest account" in f.title)
    assert match.severity == "high"
    assert "unattributable" in match.description


@pytest.mark.asyncio
async def test_an_account_with_no_recorded_logon_counts_as_dormant():
    """
    A never-used enabled account is at least as concerning as an old one, so
    a missing timestamp must not be read as "recently active".
    """
    findings = await _collect(
        LocalAccountScanner(), {"local_users": [_user("neverused", LastLogon=None)]}
    )
    match = next(f for f in findings if "dormant" in f.title)
    assert "no sign-in ever recorded" in match.description


@pytest.mark.asyncio
async def test_a_recently_used_account_is_not_dormant():
    from datetime import datetime, timezone

    recent = datetime.now(timezone.utc).isoformat()
    findings = await _collect(
        LocalAccountScanner(), {"local_users": [_user("active", LastLogon=recent)]}
    )
    assert not any("dormant" in f.title for f in findings)


@pytest.mark.asyncio
async def test_the_dormant_finding_admits_some_are_legitimate():
    """
    Service and break-glass accounts look identical to abandoned ones from
    here. Claiming otherwise would send someone to disable a working account.
    """
    findings = await _collect(
        LocalAccountScanner(), {"local_users": [_user("svc", LastLogon=None)]}
    )
    match = next(f for f in findings if "dormant" in f.title)
    assert "needs a person" in match.description


@pytest.mark.asyncio
async def test_non_expiring_passwords_are_low_not_alarming():
    findings = await _collect(
        LocalAccountScanner(), {"local_users": [_user("svc", PasswordExpires=None)]}
    )
    match = next(f for f in findings if "non-expiring" in f.title)
    assert match.severity == "low"
    assert "deliberate for service accounts" in match.description


# ======================================================================
# Privileged groups
# ======================================================================

@pytest.mark.asyncio
async def test_a_crowded_administrators_group_is_raised():
    members = [
        {"Name": f"CORP\\user{i}", "ObjectClass": "User", "PrincipalSource": "ActiveDirectory"}
        for i in range(6)
    ]
    findings = await _collect(PrivilegedGroupScanner(), {"local_administrators": members})
    assert findings[0].severity == "medium"
    assert "6 principal(s)" in findings[0].title


@pytest.mark.asyncio
async def test_a_small_administrators_group_is_informational_not_a_problem():
    members = [
        {"Name": "Administrator", "ObjectClass": "User", "PrincipalSource": "Local"},
        {"Name": "CORP\\Domain Admins", "ObjectClass": "Group", "PrincipalSource": "ActiveDirectory"},
    ]
    findings = await _collect(PrivilegedGroupScanner(), {"local_administrators": members})
    assert findings[0].severity == "informational"


@pytest.mark.asyncio
async def test_local_members_are_called_out_separately():
    """
    A domain group is revoked centrally when someone leaves. A local account
    persists on the host, so it is the one that outlives the employment.
    """
    members = [
        {"Name": "oldadmin", "ObjectClass": "User", "PrincipalSource": "Local"},
        {"Name": "CORP\\Domain Admins", "ObjectClass": "Group", "PrincipalSource": "ActiveDirectory"},
    ]
    findings = await _collect(PrivilegedGroupScanner(), {"local_administrators": members})
    assert "not revoked when someone leaves" in findings[0].description
    assert findings[0].raw_data["local_members"] == ["oldadmin"]


# ======================================================================
# Password policy
# ======================================================================

_STRONG_POLICY = """
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          1
Maximum password age (days):                          90
Minimum password length:                              14
Length of password history maintained:                24
Lockout threshold:                                    5
"""

_WEAK_POLICY = """
Minimum password length:                              0
Maximum password age (days):                          Unlimited
Length of password history maintained:                None
Lockout threshold:                                    Never
"""


@pytest.mark.asyncio
async def test_a_policy_meeting_the_baseline_produces_nothing():
    findings = await _collect(PasswordPolicyScanner(), {"password_policy": _STRONG_POLICY})
    assert findings == []


@pytest.mark.asyncio
async def test_no_lockout_threshold_is_reported_as_unlimited_guessing():
    findings = await _collect(PasswordPolicyScanner(), {"password_policy": _WEAK_POLICY})
    assert findings[0].severity == "high"
    assert "guessed\nindefinitely" in findings[0].description.replace("  ", " ") or (
        "indefinitely" in findings[0].description
    )
    assert findings[0].mitre_technique == "T1110"


@pytest.mark.asyncio
async def test_the_policy_finding_says_it_covers_local_accounts_only():
    """
    Domain accounts are governed by domain policy. Implying otherwise would
    report a fraction of the picture as the whole one.
    """
    findings = await _collect(PasswordPolicyScanner(), {"password_policy": _WEAK_POLICY})
    assert "Domain accounts are governed separately" in findings[0].description


@pytest.mark.asyncio
async def test_an_unreadable_policy_yields_nothing_rather_than_guessing():
    assert await _collect(PasswordPolicyScanner(), {"password_policy": None}) == []
    assert await _collect(PasswordPolicyScanner(), {"password_policy": "   "}) == []


# ======================================================================
# The agent
# ======================================================================

@pytest.mark.asyncio
async def test_one_failing_scanner_does_not_lose_the_others():
    """
    The account inventory is useful even when the policy read fails. An agent
    that abandons everything on a single error reports nothing rather than
    something.
    """
    class Exploding(PasswordPolicyScanner):
        async def scan(self, ctx):
            raise RuntimeError("net accounts is unavailable")
            yield  # pragma: no cover

    agent = IAMAgent(
        windows_api=FixtureWindowsAPI(
            {"local_users": [_user("kiosk", PasswordRequired=False)]}
        )
    )
    agent._scanners = [LocalAccountScanner(), Exploding()]

    findings = await agent.run(AgentTask(agent_type="iam", timeout_seconds=30))
    assert any("no password" in f.title for f in findings)


@pytest.mark.asyncio
async def test_the_health_check_states_its_scope():
    """
    "IAM agent: healthy" could reasonably be read as covering the directory.
    It does not, and the health check says so.
    """
    health = await IAMAgent(windows_api=FixtureWindowsAPI({})).health_check()
    assert health["healthy"] is True
    assert "domain identity is not assessed" in health["scope"]


@pytest.mark.asyncio
async def test_the_agent_yields_nothing_when_the_host_reports_nothing():
    agent = IAMAgent(windows_api=FixtureWindowsAPI({}))
    assert await agent.run(AgentTask(agent_type="iam", timeout_seconds=30)) == []

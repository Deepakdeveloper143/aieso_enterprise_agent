from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Optional

from app.agents.scanner_base import BaseScanner, ScannerContext
from app.agents.windows_api import (
    PS_LOCAL_ADMINS,
    PS_LOCAL_USERS,
    PS_PASSWORD_POLICY,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# An enabled account nobody has signed into for this long is a standing
# credential with no owner watching it. Ninety days is the common audit
# baseline; it is a floor, not a recommendation.
STALE_ACCOUNT_DAYS = 90

# Well-known SIDs, matched on suffix because the domain portion varies per
# machine. Matching on *name* would miss a renamed built-in account — which is
# exactly what an attacker does to make one look ordinary.
_BUILTIN_ADMINISTRATOR_RID = "-500"
_GUEST_RID = "-501"


def _as_list(value: Any) -> list[dict[str, Any]]:
    """
    Normalize PowerShell's JSON.

    `ConvertTo-Json` emits a bare object rather than a one-element array when a
    query returns exactly one row. A caller that assumes a list silently sees
    nothing in the single-account case — which on a workstation is the common
    case, not the edge one.
    """
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _parse_ps_date(value: Any) -> Optional[datetime]:
    """
    Read a PowerShell serialized date.

    Handles both the ISO form and the `/Date(1699999999999)/` form, which is
    what `ConvertTo-Json` emits for DateTime on Windows PowerShell 5.1 — the
    version shipped with Windows and therefore the one actually running here.
    """
    if not value:
        return None
    if isinstance(value, dict):
        value = value.get("DateTime") or value.get("value")
    if not isinstance(value, str):
        return None

    epoch_match = re.search(r"/Date\((-?\d+)\)/", value)
    if epoch_match:
        try:
            return datetime.fromtimestamp(
                int(epoch_match.group(1)) / 1000, tz=timezone.utc
            )
        except (ValueError, OSError, OverflowError):
            return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class LocalAccountScanner(BaseScanner):
    """
    Local accounts and the standing risk each one carries.

    Reports what is true rather than what is unusual: an enabled account with
    no password requirement is a finding on every host it appears on, because
    the risk does not diminish with familiarity.
    """

    name = "local_accounts"
    description = "Local user accounts, their state, and dormant credentials."

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        raw = await ctx.windows_api.run_powershell(PS_LOCAL_USERS)
        accounts = _as_list(raw)
        if not accounts:
            logger.debug("No local accounts returned; skipping identity checks.")
            return

        now = datetime.now(timezone.utc)
        stale: list[dict[str, Any]] = []
        no_password: list[str] = []
        never_expires: list[str] = []

        for account in accounts:
            name = str(account.get("Name") or "").strip()
            if not name:
                continue
            enabled = bool(account.get("Enabled"))
            sid = str(account.get("SID") or "")

            if not enabled:
                # A disabled account carries no standing risk. Reporting it
                # would bury the enabled ones that do.
                continue

            if account.get("PasswordRequired") is False:
                no_password.append(name)

            if account.get("PasswordExpires") in (None, "") and name.lower() != "guest":
                never_expires.append(name)

            last_logon = _parse_ps_date(account.get("LastLogon"))
            age_days = (now - last_logon).days if last_logon else None
            if age_days is None or age_days >= STALE_ACCOUNT_DAYS:
                stale.append(
                    {"name": name, "days": age_days, "sid": sid}
                )

            if sid.endswith(_BUILTIN_ADMINISTRATOR_RID):
                yield AgentFinding(
                    finding_type="identity_risk",
                    severity="high",
                    title=f"Built-in Administrator account '{name}' is enabled",
                    description=(
                        f"The built-in Administrator (RID 500) is enabled on this host.\n\n"
                        f"It cannot be locked out by failed-logon policy, which makes it the "
                        f"one local account an attacker can attempt indefinitely. Its use is "
                        f"also difficult to attribute: everyone who knows the password is the "
                        f"same user in the event log.\n\n"
                        f"Renaming it does not help — this was matched on its SID, which is "
                        f"what an attacker enumerates too."
                    ),
                    raw_data={"account": name, "sid": sid},
                    asset_path=f"LocalAccount\\{name}",
                    mitre_technique="T1078.003",
                    confidence_score=1.0,
                    tags=["identity", "privileged_account"],
                )

            if sid.endswith(_GUEST_RID):
                yield AgentFinding(
                    finding_type="identity_risk",
                    severity="high",
                    title=f"Guest account '{name}' is enabled",
                    description=(
                        "The Guest account is enabled. It permits unauthenticated local "
                        "access under an identity that maps to no person, so anything done "
                        "through it is unattributable.\n\n"
                        "Windows disables this by default; an enabled Guest account is "
                        "almost always a leftover from troubleshooting."
                    ),
                    raw_data={"account": name, "sid": sid},
                    asset_path=f"LocalAccount\\{name}",
                    mitre_technique="T1078.001",
                    confidence_score=1.0,
                    tags=["identity", "anonymous_access"],
                )

        if no_password:
            yield AgentFinding(
                finding_type="identity_risk",
                severity="critical",
                title=f"{len(no_password)} enabled account(s) require no password",
                description=(
                    "These accounts are enabled and can be used with an empty password:\n\n"
                    + "\n".join(f"  • {name}" for name in sorted(no_password))
                    + "\n\nAnyone with local or network access to this host can authenticate "
                    "as them. No other control on the endpoint compensates for this."
                ),
                raw_data={"accounts": sorted(no_password)},
                asset_path="LocalAccount\\passwordless",
                mitre_technique="T1078.003",
                confidence_score=1.0,
                tags=["identity", "weak_authentication"],
            )

        if stale:
            yield AgentFinding(
                finding_type="identity_risk",
                severity="medium",
                title=f"{len(stale)} enabled account(s) appear dormant",
                description=(
                    f"Enabled with no sign-in recorded in the last {STALE_ACCOUNT_DAYS} "
                    f"days:\n\n"
                    + "\n".join(
                        f"  • {item['name']} — "
                        + (
                            f"last sign-in {item['days']} days ago"
                            if item["days"] is not None
                            else "no sign-in ever recorded"
                        )
                        for item in sorted(stale, key=lambda i: i["name"])[:20]
                    )
                    + "\n\nA dormant account is a live credential nobody is watching: its "
                    "misuse produces no anomaly against a baseline of no activity.\n\n"
                    "Some of these are legitimate service or break-glass accounts. This "
                    "reports the state; deciding which is which needs a person."
                ),
                raw_data={"accounts": stale[:50]},
                asset_path="LocalAccount\\dormant",
                confidence_score=0.85,
                tags=["identity", "account_hygiene"],
            )

        if never_expires:
            yield AgentFinding(
                finding_type="identity_risk",
                severity="low",
                title=f"{len(never_expires)} account(s) have non-expiring passwords",
                description=(
                    "These accounts' passwords never expire:\n\n"
                    + "\n".join(f"  • {name}" for name in sorted(never_expires)[:20])
                    + "\n\nThis is deliberate for service accounts and a gap for people. "
                    "The risk is duration: a credential compromised once stays valid "
                    "indefinitely, so there is no point at which exposure lapses on its own."
                ),
                raw_data={"accounts": sorted(never_expires)[:50]},
                asset_path="LocalAccount\\non_expiring",
                confidence_score=0.9,
                tags=["identity", "credential_lifetime"],
            )


class PrivilegedGroupScanner(BaseScanner):
    """
    Who holds local administrator rights.

    The single most useful identity question on an endpoint: local admin is
    what turns a phished user session into full control of the host.
    """

    name = "privileged_groups"
    description = "Membership of the local Administrators group."

    # Above this, membership has stopped being a considered decision. Chosen
    # from what a workstation actually needs: the built-in Administrator, one
    # domain admin group, and a management service account.
    CROWDED_THRESHOLD = 4

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        raw = await ctx.windows_api.run_powershell(PS_LOCAL_ADMINS)
        members = _as_list(raw)
        if not members:
            return

        names = [str(m.get("Name") or "").strip() for m in members]
        names = [name for name in names if name]

        # Local accounts in the group are the ones that matter most: a domain
        # group can be managed centrally and revoked centrally, while a local
        # account persists on this host even after the user leaves.
        local_members = [
            str(m.get("Name") or "")
            for m in members
            if str(m.get("PrincipalSource") or "").lower() == "local"
        ]

        yield AgentFinding(
            finding_type="identity_risk",
            severity="medium" if len(names) > self.CROWDED_THRESHOLD else "informational",
            title=f"{len(names)} principal(s) hold local administrator rights",
            description=(
                "Members of the local Administrators group:\n\n"
                + "\n".join(
                    f"  • {str(m.get('Name'))} ({m.get('PrincipalSource') or 'unknown'}, "
                    f"{m.get('ObjectClass') or 'unknown'})"
                    for m in members[:25]
                )
                + (
                    "\n\nLocal administrator is what turns a compromised user session into "
                    "full control of this host, so the list should be short enough that "
                    "every entry is explainable."
                )
                + (
                    f"\n\n{len(local_members)} of these are local accounts, which persist on "
                    f"this machine and are not revoked when someone leaves the organization."
                    if local_members
                    else ""
                )
            ),
            raw_data={
                "members": names[:50],
                "local_members": local_members[:50],
                "total": len(names),
            },
            asset_path="LocalGroup\\Administrators",
            mitre_technique="T1078.003",
            confidence_score=1.0,
            tags=["identity", "privilege"],
        )


class PasswordPolicyScanner(BaseScanner):
    """
    The local password policy, as the machine actually enforces it.

    Read from `net accounts` rather than from Group Policy templates: what
    matters is the effective setting on this host, which is what an attacker
    meets.
    """

    name = "password_policy"
    description = "Effective local password and lockout policy."

    MINIMUM_LENGTH = 12
    MAXIMUM_AGE_DAYS = 365

    _FIELDS = {
        "minimum_length": re.compile(r"Minimum password length\s*:\s*(\d+|None)", re.I),
        "maximum_age": re.compile(r"Maximum password age \(days\)\s*:\s*(\d+|Unlimited)", re.I),
        "lockout_threshold": re.compile(r"Lockout threshold\s*:\s*(\d+|Never)", re.I),
        "history": re.compile(r"Length of password history maintained\s*:\s*(\d+|None)", re.I),
    }

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        raw = await ctx.windows_api.run_powershell(PS_PASSWORD_POLICY)
        if not isinstance(raw, str) or not raw.strip():
            return

        parsed: dict[str, str] = {}
        for key, pattern in self._FIELDS.items():
            match = pattern.search(raw)
            if match:
                parsed[key] = match.group(1)

        weaknesses: list[str] = []

        length = parsed.get("minimum_length")
        if length in (None, "None", "0"):
            weaknesses.append("No minimum password length is enforced.")
        elif length.isdigit() and int(length) < self.MINIMUM_LENGTH:
            weaknesses.append(
                f"Minimum password length is {length}; {self.MINIMUM_LENGTH} or more is "
                f"the common baseline."
            )

        threshold = parsed.get("lockout_threshold")
        if threshold in ("Never", None):
            weaknesses.append(
                "No account lockout threshold: local passwords can be guessed "
                "indefinitely without the account ever locking."
            )

        age = parsed.get("maximum_age")
        if age and age.isdigit() and int(age) > self.MAXIMUM_AGE_DAYS:
            weaknesses.append(f"Passwords may remain unchanged for {age} days.")

        if not weaknesses:
            return

        yield AgentFinding(
            finding_type="misconfiguration",
            severity="high" if len(weaknesses) > 1 else "medium",
            title="Local password policy is weaker than the common baseline",
            description=(
                "Effective policy on this host:\n\n"
                + "\n".join(f"  • {issue}" for issue in weaknesses)
                + "\n\nThis is the policy applied to local accounts on this machine. "
                "Domain accounts are governed separately and are not covered by this "
                "check."
            ),
            raw_data={"parsed_policy": parsed, "weaknesses": weaknesses},
            asset_path="Policy\\LocalPassword",
            mitre_technique="T1110",
            confidence_score=0.95,
            tags=["identity", "policy", "brute_force"],
        )

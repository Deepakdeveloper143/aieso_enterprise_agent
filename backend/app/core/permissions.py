from __future__ import annotations

from enum import Enum
from typing import Optional


class Role(str, Enum):
    READONLY = "readonly"
    EXECUTIVE = "executive"
    ANALYST = "analyst"
    SOC_MANAGER = "soc_manager"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"


class Permission(str, Enum):
    # Read
    FINDING_READ = "finding:read"
    SCAN_READ = "scan:read"
    APPROVAL_READ = "approval:read"
    WORKFLOW_READ = "workflow:read"
    AGENT_READ = "agent:read"
    AUDIT_READ = "audit:read"
    REPORT_READ = "report:read"

    # Operations
    SCAN_RUN = "scan:run"
    AGENT_DISPATCH = "agent:dispatch"
    FINDING_SUPPRESS = "finding:suppress"

    # Governance — the decisions that authorize endpoint changes
    APPROVAL_DECIDE = "approval:decide"
    WORKFLOW_ADVANCE = "workflow:advance"
    REMEDIATION_EXECUTE = "remediation:execute"

    # Secrets. Split from ordinary administration because revealing a stored
    # credential is categorically different from managing one: an
    # administrator routinely needs to rotate a secret without ever needing
    # to see its current value.
    SECRET_MANAGE = "secret:manage"
    SECRET_REVEAL = "secret:reveal"

    # Platform services
    NOTIFICATION_MANAGE = "notification:manage"

    # Platform operations — what the system itself is doing and costing
    METRICS_READ = "metrics:read"
    COST_READ = "cost:read"
    EVALUATION_READ = "evaluation:read"
    EVALUATION_RUN = "evaluation:run"

    # Administration
    USER_MANAGE = "user:manage"
    POLICY_MANAGE = "policy:manage"
    ORG_MANAGE = "org:manage"
    COST_MANAGE = "cost:manage"


_READ_ONLY: set[Permission] = {
    Permission.FINDING_READ,
    Permission.SCAN_READ,
    Permission.APPROVAL_READ,
    Permission.WORKFLOW_READ,
    Permission.AGENT_READ,
}

_EXECUTIVE: set[Permission] = _READ_ONLY | {
    Permission.REPORT_READ,
    # Spend is a budget-holder's concern before it is an engineer's, so the
    # executive role reads it without gaining any operational capability.
    Permission.COST_READ,
}

# Analysts investigate and run scans, and may decide low-risk approvals. They
# cannot authorize high-risk remediation — see MIN_ROLE_FOR_RISK below.
_ANALYST: set[Permission] = _EXECUTIVE | {
    Permission.SCAN_RUN,
    Permission.AGENT_DISPATCH,
    Permission.FINDING_SUPPRESS,
    Permission.APPROVAL_DECIDE,
    Permission.WORKFLOW_ADVANCE,
    Permission.AUDIT_READ,
    # An analyst needs to know whether a detector is trustworthy before acting
    # on what it reports, so evaluation history is readable at this level.
    Permission.EVALUATION_READ,
}

_SOC_MANAGER: set[Permission] = _ANALYST | {
    Permission.REMEDIATION_EXECUTE,
    Permission.POLICY_MANAGE,
    Permission.METRICS_READ,
    # Running a suite is comparatively expensive and writes a scored record
    # others will act on, so triggering one sits above merely reading results.
    Permission.EVALUATION_RUN,
}

_ADMIN: set[Permission] = _SOC_MANAGER | {
    Permission.USER_MANAGE,
    Permission.ORG_MANAGE,
    Permission.COST_MANAGE,
    Permission.SECRET_MANAGE,
    Permission.NOTIFICATION_MANAGE,
}

# SECRET_REVEAL is deliberately absent from every role below super admin.
# Storing and rotating a credential is routine administration; reading one
# back out is the single most consequential read in the platform, and the
# two are separated so an administrator's day-to-day work does not carry
# the authority to exfiltrate every credential the organization holds.

_SUPER_ADMIN: set[Permission] = set(Permission)

ROLE_PERMISSIONS: dict[Role, set[Permission]] = {
    Role.READONLY: _READ_ONLY,
    Role.EXECUTIVE: _EXECUTIVE,
    Role.ANALYST: _ANALYST,
    Role.SOC_MANAGER: _SOC_MANAGER,
    Role.ADMIN: _ADMIN,
    Role.SUPER_ADMIN: _SUPER_ADMIN,
}

# Ordering for "at least this role" checks. Not a permission superset test —
# a role could be given a narrow permission without inheriting the rank.
ROLE_RANK: dict[Role, int] = {
    Role.READONLY: 0,
    Role.EXECUTIVE: 1,
    Role.ANALYST: 2,
    Role.SOC_MANAGER: 3,
    Role.ADMIN: 4,
    Role.SUPER_ADMIN: 5,
}

# Separation of duties: authorizing a change to a production endpoint should
# scale with its blast radius. Isolating a device or killing a process on a
# critical finding is a manager-level decision, not an analyst's.
MIN_ROLE_FOR_RISK: dict[str, Role] = {
    "critical": Role.SOC_MANAGER,
    "high": Role.SOC_MANAGER,
    "medium": Role.ANALYST,
    "low": Role.ANALYST,
    "minimal": Role.ANALYST,
}

_DEFAULT_APPROVAL_ROLE = Role.SOC_MANAGER


def parse_role(value: str) -> Optional[Role]:
    try:
        return Role(value)
    except ValueError:
        return None


def permissions_for(role_value: str) -> set[Permission]:
    """Permissions granted to a role. An unrecognized role gets nothing."""
    role = parse_role(role_value)
    if role is None:
        return set()
    return ROLE_PERMISSIONS.get(role, set())


def has_permission(role_value: str, permission: Permission) -> bool:
    return permission in permissions_for(role_value)


def role_rank(role_value: str) -> int:
    role = parse_role(role_value)
    return ROLE_RANK.get(role, -1) if role else -1


def can_approve_risk(role_value: str, risk_level: Optional[str]) -> bool:
    """
    Whether `role_value` may authorize remediation at `risk_level`.

    An unrecognized risk level requires the higher authority rather than the
    lower: an unclassified action is not evidence that it is safe.
    """
    if not has_permission(role_value, Permission.APPROVAL_DECIDE):
        return False
    required = MIN_ROLE_FOR_RISK.get((risk_level or "").lower(), _DEFAULT_APPROVAL_ROLE)
    return role_rank(role_value) >= ROLE_RANK[required]


def required_role_for_risk(risk_level: Optional[str]) -> Role:
    return MIN_ROLE_FOR_RISK.get((risk_level or "").lower(), _DEFAULT_APPROVAL_ROLE)

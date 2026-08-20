from __future__ import annotations

from app.core.base_agent import BaseAgent
from app.core.permissions import Permission

# ----------------------------------------------------------------------
# Capability model and authorization.
#
# A2A capabilities are derived from each agent's declared `capabilities` list —
# the agent registry stays the single source of truth, so a capability is never
# defined in two places that can drift. An agent that advertises
# `["vulnerability.scan", "cve.analyze"]` exposes exactly those over A2A.
#
# Two authorization gates, and the second is the one that protects the product:
#
#   1. The caller must hold `agent:dispatch` — the same permission the existing
#      dispatch API requires. A2A grants no authority the caller lacks.
#
#   2. **Privileged capabilities are refused outright.** No agent may be asked,
#      over A2A, to execute a remediation, isolate a device, or change the
#      system. Those actions have one path — the human approval workflow — and
#      A2A must never become a second one. This is what makes "A2A cannot bypass
#      human approval" a mechanism rather than a promise.
# ----------------------------------------------------------------------

# Capability name fragments that denote a state-changing or privileged action.
# Matched case-insensitively against the requested capability. Deliberately
# broad: the failure mode of missing one is that a privileged action slips
# through A2A, so the net is cast wide and a read-only capability that trips it
# by accident is a naming problem to fix, not a security hole.
_PRIVILEGED_FRAGMENTS = (
    "remediat",
    "execute",
    "isolate",
    "quarantine",
    "terminate",
    "kill",
    "delete",
    "disable",
    "block",
    "rollback",
    "install",
    "uninstall",
    "modify",
    "write",
    "rotate",
    "revoke",
    "shutdown",
)


def is_privileged(capability: str) -> bool:
    lowered = capability.lower()
    return any(fragment in lowered for fragment in _PRIVILEGED_FRAGMENTS)


def agent_capabilities(agent: BaseAgent) -> list[str]:
    """
    The A2A capabilities an agent advertises.

    Namespaced by agent type so `scan` on the security agent and `scan` on the
    vulnerability agent are distinct capability names, and every capability
    traces back to the agent that owns it.
    """
    declared = list(getattr(agent, "capabilities", []) or [])
    prefix = f"{agent.agent_type}."
    namespaced = [
        cap if cap.startswith(prefix) else f"{agent.agent_type}.{cap}"
        for cap in declared
    ]
    # Every agent can always be asked to run its default task.
    default = f"{agent.agent_type}.execute"
    if default not in namespaced:
        namespaced.append(default)
    return namespaced


def agent_task_types(agent: BaseAgent) -> list[str]:
    return [f"{agent.agent_type}.execute"]


# The permission a caller must hold to make any A2A task request. One gate,
# reusing the platform's RBAC — not a parallel scheme.
REQUIRED_PERMISSION = Permission.AGENT_DISPATCH


class AuthorizationDecision:
    """The outcome of authorizing one A2A request. Truthy when allowed."""

    __slots__ = ("allowed", "code", "reason")

    def __init__(self, allowed: bool, code: str = "", reason: str = "") -> None:
        self.allowed = allowed
        self.code = code
        self.reason = reason

    def __bool__(self) -> bool:
        return self.allowed

    @classmethod
    def allow(cls) -> "AuthorizationDecision":
        return cls(True)

    @classmethod
    def deny(cls, code: str, reason: str) -> "AuthorizationDecision":
        return cls(False, code, reason)


def authorize(
    *,
    caller_permissions: tuple[str, ...],
    requested_capabilities: tuple[str, ...],
    agent_card_capabilities: list[str],
) -> AuthorizationDecision:
    """
    Decide whether one A2A task request may proceed.

    Order matters: privilege is checked first, so a request for a privileged
    capability is reported as privileged rather than merely unknown — the
    caller needs to know it must go through approval, not that it typed the
    name wrong.
    """
    for capability in requested_capabilities:
        if is_privileged(capability):
            return AuthorizationDecision.deny(
                "PRIVILEGED_CAPABILITY_DENIED",
                (
                    f"Capability {capability!r} is privileged. Privileged actions "
                    f"are never dispatched over A2A — they must go through the "
                    f"human approval workflow."
                ),
            )

    if REQUIRED_PERMISSION.value not in caller_permissions:
        return AuthorizationDecision.deny(
            "AUTHORIZATION_DENIED",
            f"Caller lacks the {REQUIRED_PERMISSION.value} permission.",
        )

    allowed = set(agent_card_capabilities)
    unmet = [c for c in requested_capabilities if c not in allowed]
    if unmet:
        return AuthorizationDecision.deny(
            "CAPABILITY_NOT_OFFERED",
            f"The recipient does not offer: {', '.join(sorted(unmet))}.",
        )

    return AuthorizationDecision.allow()

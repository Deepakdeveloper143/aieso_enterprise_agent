from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional

from app.core.permissions import Permission, Role
from app.exceptions import AIESOBaseError

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# What a manager may ask an endpoint to do.
#
# This registry is the entire security argument for remote management. The
# console never sends a command; it queues one of these names with validated
# parameters, and the endpoint decides how — or whether — to carry it out.
#
# The alternative, a queue that carries a shell string, would make the
# management server a remote shell for every machine in the estate: whoever
# compromises the console owns the fleet, and no amount of authentication on
# the console changes that. An allowlist bounds the blast radius to operations
# somebody deliberately wrote down.
#
# Nothing here is added lightly. A new entry is a new thing an administrator
# can cause to happen on every laptop in the company.
# ----------------------------------------------------------------------


class OperationError(AIESOBaseError):
    """An endpoint operation was unknown or its parameters were invalid."""

    def __init__(self, message: str, code: str = "INVALID_OPERATION") -> None:
        super().__init__(message, code=code)


class EndpointOperation(str, Enum):
    """Every operation the management plane can queue for an endpoint."""

    # --- Read-only: collect and report -------------------------------
    QUICK_SCAN = "quick_scan"
    DEEP_SCAN = "deep_scan"
    SECURITY_SCAN = "security_scan"
    NETWORK_SCAN = "network_scan"
    QUANTUM_SCAN = "quantum_scan"
    COMPLIANCE_SCAN = "compliance_scan"
    THREAT_HUNT = "threat_hunt"
    COLLECT_INVENTORY = "collect_inventory"
    HEALTH_CHECK = "health_check"
    GENERATE_REPORT = "generate_report"

    # --- Agent lifecycle ---------------------------------------------
    RESTART_AGENT = "restart_agent"
    UPDATE_POLICY = "update_policy"

    # --- State-changing: gated behind an approval --------------------
    APPLY_REMEDIATION = "apply_remediation"
    ISOLATE_DEVICE = "isolate_device"
    RELEASE_ISOLATION = "release_isolation"


@dataclass(frozen=True)
class ParameterSpec:
    """One accepted parameter for an operation."""

    name: str
    kind: type
    required: bool = False
    default: Any = None
    choices: Optional[tuple[Any, ...]] = None
    max_length: Optional[int] = None
    description: str = ""


@dataclass(frozen=True)
class OperationSpec:
    """
    The contract for one operation.

    `changes_state` is the field that matters. Anything true here cannot be
    dispatched without an approval that has actually been granted — the queue
    refuses to hand it out otherwise, so a remote change cannot bypass the same
    human gate a local one goes through.
    """

    operation: EndpointOperation
    summary: str
    changes_state: bool
    # The seniority required to *queue* it. Separate from the approval gate:
    # queuing a fleet-wide deep scan is disruptive enough to restrict even
    # though it changes nothing.
    minimum_role: Role
    required_permission: Permission
    # How long the endpoint has to finish once it starts, and how long the task
    # may sit unclaimed before it is abandoned.
    execution_timeout_seconds: int = 900
    queue_ttl_seconds: int = 86_400
    parameters: tuple[ParameterSpec, ...] = ()
    # Whether this operation is meaningful when the device has been isolated.
    # Releasing isolation obviously must be; queuing a deep scan on a
    # quarantined machine mostly is not.
    allowed_while_isolated: bool = False
    agent_types: tuple[str, ...] = field(default_factory=tuple)


_SCAN_TYPE_CHOICES = ("quick", "full", "targeted")

REGISTRY: dict[EndpointOperation, OperationSpec] = {
    EndpointOperation.QUICK_SCAN: OperationSpec(
        operation=EndpointOperation.QUICK_SCAN,
        summary="Scan high-priority areas: processes, startup entries, key registry paths.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        execution_timeout_seconds=600,
        agent_types=("security",),
        parameters=(
            ParameterSpec(
                "scanners",
                list,
                description="Restrict to named scanners. Omit to run all of them.",
            ),
        ),
    ),
    EndpointOperation.DEEP_SCAN: OperationSpec(
        operation=EndpointOperation.DEEP_SCAN,
        summary="Full endpoint scan across every module.",
        changes_state=False,
        # Disruptive rather than dangerous: a fleet-wide deep scan is hours of
        # every machine's disk and CPU, which is a capacity decision.
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.SCAN_RUN,
        execution_timeout_seconds=3_600,
        agent_types=("security", "network", "quantum"),
    ),
    EndpointOperation.SECURITY_SCAN: OperationSpec(
        operation=EndpointOperation.SECURITY_SCAN,
        summary="Endpoint security posture: Defender, firewall, persistence, malware.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        agent_types=("security",),
        parameters=(
            ParameterSpec("scan_type", str, default="quick", choices=_SCAN_TYPE_CHOICES),
            ParameterSpec("scanners", list),
        ),
    ),
    EndpointOperation.NETWORK_SCAN: OperationSpec(
        operation=EndpointOperation.NETWORK_SCAN,
        summary="Connections, listening ports, DNS, beaconing, and firewall rules.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        agent_types=("network",),
        parameters=(
            ParameterSpec("scan_type", str, default="quick", choices=_SCAN_TYPE_CHOICES),
        ),
    ),
    EndpointOperation.QUANTUM_SCAN: OperationSpec(
        operation=EndpointOperation.QUANTUM_SCAN,
        summary="Cryptographic inventory, certificates, and post-quantum readiness.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        agent_types=("quantum",),
    ),
    EndpointOperation.COMPLIANCE_SCAN: OperationSpec(
        operation=EndpointOperation.COMPLIANCE_SCAN,
        summary="Assess the endpoint against configured compliance baselines.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        agent_types=("security",),
        parameters=(ParameterSpec("framework", str, max_length=60),),
    ),
    EndpointOperation.THREAT_HUNT: OperationSpec(
        operation=EndpointOperation.THREAT_HUNT,
        summary="Proactively hunt for supplied indicators of compromise.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        execution_timeout_seconds=1_800,
        agent_types=("security", "network"),
        parameters=(
            ParameterSpec(
                "ioc_hashes",
                list,
                description="File hashes to search for.",
            ),
            ParameterSpec(
                "ioc_addresses",
                list,
                description="IP addresses or domains to look for in connections.",
            ),
        ),
    ),
    EndpointOperation.COLLECT_INVENTORY: OperationSpec(
        operation=EndpointOperation.COLLECT_INVENTORY,
        summary="Report installed software, services, and hardware details.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.SCAN_RUN,
        execution_timeout_seconds=300,
        agent_types=("security",),
    ),
    EndpointOperation.HEALTH_CHECK: OperationSpec(
        operation=EndpointOperation.HEALTH_CHECK,
        summary="Report agent health and local subsystem status.",
        changes_state=False,
        minimum_role=Role.READONLY,
        required_permission=Permission.AGENT_READ,
        execution_timeout_seconds=120,
        queue_ttl_seconds=3_600,
        allowed_while_isolated=True,
    ),
    EndpointOperation.GENERATE_REPORT: OperationSpec(
        operation=EndpointOperation.GENERATE_REPORT,
        summary="Produce a local report from findings already held on the device.",
        changes_state=False,
        minimum_role=Role.ANALYST,
        required_permission=Permission.REPORT_READ,
        execution_timeout_seconds=600,
        parameters=(
            ParameterSpec(
                "report_type",
                str,
                required=True,
                choices=("security", "compliance", "network", "quantum", "executive"),
            ),
        ),
    ),
    EndpointOperation.RESTART_AGENT: OperationSpec(
        operation=EndpointOperation.RESTART_AGENT,
        summary="Restart the local AI-ESO agent service.",
        # Restarts the security agent itself rather than modifying the OS. It
        # briefly leaves the endpoint unmonitored, which is a real consequence,
        # so it needs seniority — but it is not a system change requiring the
        # remediation approval workflow.
        changes_state=False,
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.AGENT_DISPATCH,
        execution_timeout_seconds=300,
        queue_ttl_seconds=3_600,
        allowed_while_isolated=True,
    ),
    EndpointOperation.UPDATE_POLICY: OperationSpec(
        operation=EndpointOperation.UPDATE_POLICY,
        summary="Fetch and apply the current organizational policy.",
        changes_state=False,
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.POLICY_MANAGE,
        execution_timeout_seconds=300,
        allowed_while_isolated=True,
        parameters=(ParameterSpec("policy_version", str, max_length=50),),
    ),
    # ------------------------------------------------------------------
    # State-changing operations.
    #
    # Every one of these carries changes_state=True, which makes an approved
    # ApprovalRequest a precondition for dispatch. The endpoint applies its own
    # local gate on top — UAC, rollback capture, verification — so a manager's
    # approval authorizes the change without bypassing anything the device
    # would otherwise require.
    # ------------------------------------------------------------------
    EndpointOperation.APPLY_REMEDIATION: OperationSpec(
        operation=EndpointOperation.APPLY_REMEDIATION,
        summary="Apply an approved remediation plan for a specific finding.",
        changes_state=True,
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.REMEDIATION_EXECUTE,
        execution_timeout_seconds=1_800,
        # Short queue life by design. An approval reflects a judgement about
        # the endpoint's state at a moment in time; applying it a week later,
        # after the machine has changed, is not what was approved.
        queue_ttl_seconds=21_600,
        parameters=(
            ParameterSpec(
                "finding_id",
                str,
                required=True,
                max_length=64,
                description="The finding this remediation resolves.",
            ),
            ParameterSpec(
                "workflow_id",
                str,
                required=True,
                max_length=64,
                description="The workflow whose approved plan is being applied.",
            ),
        ),
    ),
    EndpointOperation.ISOLATE_DEVICE: OperationSpec(
        operation=EndpointOperation.ISOLATE_DEVICE,
        summary="Cut the endpoint off from the network except the management channel.",
        changes_state=True,
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.REMEDIATION_EXECUTE,
        execution_timeout_seconds=600,
        # Isolation is an incident action. If it has not been collected within
        # the hour the incident has moved on, and isolating a machine on the
        # strength of an hours-old decision is its own kind of outage.
        queue_ttl_seconds=3_600,
        parameters=(
            ParameterSpec(
                "reason",
                str,
                required=True,
                max_length=500,
                description="Why the device is being isolated. Recorded in the audit trail.",
            ),
        ),
    ),
    EndpointOperation.RELEASE_ISOLATION: OperationSpec(
        operation=EndpointOperation.RELEASE_ISOLATION,
        summary="Restore normal network access to an isolated endpoint.",
        changes_state=True,
        minimum_role=Role.SOC_MANAGER,
        required_permission=Permission.REMEDIATION_EXECUTE,
        execution_timeout_seconds=600,
        queue_ttl_seconds=3_600,
        # Necessarily reachable on an isolated device, or isolation would be
        # a one-way door that needs a desk visit to undo.
        allowed_while_isolated=True,
        parameters=(ParameterSpec("reason", str, max_length=500),),
    ),
}


def get_spec(operation: str | EndpointOperation) -> OperationSpec:
    """Resolve an operation name to its contract."""
    try:
        resolved = (
            operation
            if isinstance(operation, EndpointOperation)
            else EndpointOperation(operation)
        )
    except ValueError:
        raise OperationError(
            f"Unknown endpoint operation {operation!r}. "
            f"Permitted operations: {', '.join(sorted(op.value for op in EndpointOperation))}",
            code="UNKNOWN_OPERATION",
        )
    return REGISTRY[resolved]


def validate_parameters(
    operation: str | EndpointOperation, parameters: Optional[Mapping[str, Any]]
) -> dict[str, Any]:
    """
    Check and normalize an operation's parameters.

    Unknown keys are rejected rather than dropped. Silently ignoring one means
    a manager who mistypes `scanner` for `scanners` gets a scan that quietly
    did something other than what they asked for, and no error to explain it.

    Validation happens at the console, before the row is written, so a
    malformed task is refused where somebody can fix it rather than on a
    thousand endpoints where nobody sees it.
    """
    spec = get_spec(operation)
    supplied = dict(parameters or {})
    allowed = {parameter.name: parameter for parameter in spec.parameters}

    unknown = sorted(set(supplied) - set(allowed))
    if unknown:
        raise OperationError(
            f"Operation '{spec.operation.value}' does not accept {unknown}. "
            f"Accepted parameters: {sorted(allowed) or 'none'}",
            code="UNKNOWN_PARAMETER",
        )

    validated: dict[str, Any] = {}
    for name, parameter in allowed.items():
        if name not in supplied or supplied[name] is None:
            if parameter.required:
                raise OperationError(
                    f"Operation '{spec.operation.value}' requires the "
                    f"'{name}' parameter: {parameter.description or 'no description'}",
                    code="MISSING_PARAMETER",
                )
            if parameter.default is not None:
                validated[name] = parameter.default
            continue

        value = supplied[name]

        # bool is a subclass of int, so an explicit check keeps `True` from
        # satisfying an int parameter.
        if parameter.kind is not bool and isinstance(value, bool):
            raise OperationError(
                f"Parameter '{name}' expects {parameter.kind.__name__}, got bool.",
                code="INVALID_PARAMETER",
            )
        if not isinstance(value, parameter.kind):
            raise OperationError(
                f"Parameter '{name}' expects {parameter.kind.__name__}, "
                f"got {type(value).__name__}.",
                code="INVALID_PARAMETER",
            )
        if parameter.choices is not None and value not in parameter.choices:
            raise OperationError(
                f"Parameter '{name}' must be one of {list(parameter.choices)}; got {value!r}.",
                code="INVALID_PARAMETER",
            )
        if parameter.max_length is not None and len(str(value)) > parameter.max_length:
            raise OperationError(
                f"Parameter '{name}' exceeds its maximum length of {parameter.max_length}.",
                code="INVALID_PARAMETER",
            )
        if parameter.kind is list:
            if len(value) > 200:
                raise OperationError(
                    f"Parameter '{name}' accepts at most 200 entries.",
                    code="INVALID_PARAMETER",
                )
            # List contents reach an endpoint and are matched against real
            # host state, so they are constrained to short scalars rather than
            # arbitrary nested structures.
            for item in value:
                if not isinstance(item, (str, int)) or len(str(item)) > 256:
                    raise OperationError(
                        f"Parameter '{name}' accepts only short strings or numbers.",
                        code="INVALID_PARAMETER",
                    )
        validated[name] = value

    return validated


def describe_operations() -> list[dict[str, Any]]:
    """The catalogue, for the console to render and for the API to document."""
    return [
        {
            "operation": spec.operation.value,
            "summary": spec.summary,
            "changes_state": spec.changes_state,
            "requires_approval": spec.changes_state,
            "minimum_role": spec.minimum_role.value,
            "required_permission": spec.required_permission.value,
            "execution_timeout_seconds": spec.execution_timeout_seconds,
            "queue_ttl_seconds": spec.queue_ttl_seconds,
            "allowed_while_isolated": spec.allowed_while_isolated,
            "agent_types": list(spec.agent_types),
            "parameters": [
                {
                    "name": parameter.name,
                    "type": parameter.kind.__name__,
                    "required": parameter.required,
                    "default": parameter.default,
                    "choices": list(parameter.choices) if parameter.choices else None,
                    "description": parameter.description,
                }
                for parameter in spec.parameters
            ],
        }
        for spec in sorted(REGISTRY.values(), key=lambda item: item.operation.value)
    ]


STATE_CHANGING_OPERATIONS: frozenset[EndpointOperation] = frozenset(
    spec.operation for spec in REGISTRY.values() if spec.changes_state
)

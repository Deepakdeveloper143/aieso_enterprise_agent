"""
AI-ESO Management Plane.

Centralized fleet management for enrolled Windows endpoints: device identity,
groups, a task queue, and the health telemetry the live console renders.

Three properties define the design, and none of them are negotiable:

*The management plane queues; endpoints execute.* Every task names an operation
from the fixed allowlist in `operations.py`. There is no path from this package
to a command string on a device. A queue carrying shell text would make the
console a remote shell for every machine in the estate, and whoever compromised
the console would own the fleet.

*Endpoints authenticate as themselves.* A device holds a credential scoped to
one device, never a user's token. Compromising a laptop yields the authority of
that laptop and nothing more.

*Remote state changes obey the same approval gate as local ones.* An operation
marked `changes_state` cannot be dispatched, and cannot be claimed, without an
`ApprovalRequest` that is actually approved and unexpired. Managing devices
remotely does not create a second, thinner path around the human decision.
"""

from app.management.enrollment import (
    DeviceAuthError,
    DeviceIdentity,
    EnrolledDevice,
    EnrollmentError,
    EnrollmentService,
    IssuedToken,
    compute_hardware_fingerprint,
)
from app.management.fleet import (
    HEARTBEAT_INTERVAL_SECONDS,
    OFFLINE_AFTER_SECONDS,
    FleetError,
    FleetService,
    FleetSummary,
)
from app.management.operations import (
    REGISTRY,
    STATE_CHANGING_OPERATIONS,
    EndpointOperation,
    OperationError,
    OperationSpec,
    describe_operations,
    get_spec,
    validate_parameters,
)
from app.management.task_queue import (
    TERMINAL_STATUSES,
    ClaimedTask,
    DispatchResult,
    EndpointTaskQueue,
    TaskQueueError,
)

__all__ = [
    "DeviceAuthError",
    "DeviceIdentity",
    "EnrolledDevice",
    "EnrollmentError",
    "EnrollmentService",
    "IssuedToken",
    "compute_hardware_fingerprint",
    "HEARTBEAT_INTERVAL_SECONDS",
    "OFFLINE_AFTER_SECONDS",
    "FleetError",
    "FleetService",
    "FleetSummary",
    "REGISTRY",
    "STATE_CHANGING_OPERATIONS",
    "EndpointOperation",
    "OperationError",
    "OperationSpec",
    "describe_operations",
    "get_spec",
    "validate_parameters",
    "TERMINAL_STATUSES",
    "ClaimedTask",
    "DispatchResult",
    "EndpointTaskQueue",
    "TaskQueueError",
]

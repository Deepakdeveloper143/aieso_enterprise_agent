from __future__ import annotations

from enum import Enum
from typing import Optional

# ----------------------------------------------------------------------
# The investigation state machine.
#
# This is the *front half* of the platform's lifecycle: many agents running
# against one incident, producing correlated findings. What happens to each
# resulting finding afterwards — explain, recommend, approve, execute, verify,
# roll back — is `app.core.workflow_engine.WorkflowEngine`, which already
# exists and is not duplicated here.
#
# The split is not arbitrary. One investigation produces N findings, and each
# finding has its own approval and remediation lifecycle that outlives the
# investigation. Modelling both in one state machine would mean an
# investigation could not finish until every remediation it uncovered had been
# approved, which is not how an incident actually works.
# ----------------------------------------------------------------------


class InvestigationStage(str, Enum):
    CREATED = "created"
    PLANNING = "planning"
    QUEUED = "queued"
    INVESTIGATING = "investigating"
    CORRELATING = "correlating"
    ASSESSING_RISK = "assessing_risk"
    EXPLAINING = "explaining"
    RECOMMENDING = "recommending"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    ESCALATED = "escalated"


# Legal forward transitions. Anything not listed is refused rather than
# tolerated: a state machine that accepts an unexpected jump silently is one
# where a bug produces a plausible-looking record instead of an error.
#
# CANCELLED and ESCALATED are both reachable from every non-terminal stage.
# A user cancelling must not have to wait for the run to reach a convenient
# point, and "a person owns this now" is a valid conclusion at any moment —
# including before the agents run, which is exactly when a responder decides
# not to bother with them.
_TRANSITIONS: dict[InvestigationStage, set[InvestigationStage]] = {
    InvestigationStage.CREATED: {
        InvestigationStage.PLANNING,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.PLANNING: {
        InvestigationStage.QUEUED,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.QUEUED: {
        InvestigationStage.INVESTIGATING,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.INVESTIGATING: {
        InvestigationStage.CORRELATING,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.CORRELATING: {
        InvestigationStage.ASSESSING_RISK,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.ASSESSING_RISK: {
        InvestigationStage.EXPLAINING,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.EXPLAINING: {
        InvestigationStage.RECOMMENDING,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.RECOMMENDING: {
        InvestigationStage.COMPLETED,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    },
    InvestigationStage.COMPLETED: set(),
    InvestigationStage.FAILED: set(),
    InvestigationStage.CANCELLED: set(),
    InvestigationStage.ESCALATED: set(),
}

TERMINAL_STAGES: frozenset[InvestigationStage] = frozenset(
    {
        InvestigationStage.COMPLETED,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    }
)

# The order the console renders as a timeline. Terminal stages are excluded —
# they are an outcome, not a step.
PROGRESS_STAGES: tuple[InvestigationStage, ...] = (
    InvestigationStage.CREATED,
    InvestigationStage.PLANNING,
    InvestigationStage.QUEUED,
    InvestigationStage.INVESTIGATING,
    InvestigationStage.CORRELATING,
    InvestigationStage.ASSESSING_RISK,
    InvestigationStage.EXPLAINING,
    InvestigationStage.RECOMMENDING,
)


def can_transition(current: InvestigationStage, target: InvestigationStage) -> bool:
    return target in _TRANSITIONS.get(current, set())


def is_terminal(stage: InvestigationStage | str) -> bool:
    try:
        resolved = InvestigationStage(stage)
    except ValueError:
        # An unrecognized stage is treated as non-terminal so a corrupted row
        # can still be driven to FAILED rather than becoming unmanageable.
        return False
    return resolved in TERMINAL_STAGES


def next_stage(current: InvestigationStage) -> Optional[InvestigationStage]:
    """The single forward step, ignoring failure and cancellation branches."""
    try:
        index = PROGRESS_STAGES.index(current)
    except ValueError:
        return None
    if index + 1 < len(PROGRESS_STAGES):
        return PROGRESS_STAGES[index + 1]
    return InvestigationStage.COMPLETED

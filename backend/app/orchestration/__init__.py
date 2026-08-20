"""
Multi-agent investigation orchestration.

The front half of the platform's lifecycle: many agents running against one
incident, producing correlated findings. What happens to each finding
afterwards — explain, recommend, approve, execute, verify, roll back — belongs
to `app.core.workflow_engine`, which already exists and is not duplicated here.
"""
from app.orchestration.correlation import Aggregation, aggregate, correlate, recommendations
from app.orchestration.engine import InvestigationEngine, InvestigationError
from app.orchestration.plan import (
    InvestigationPlan,
    PlanError,
    TaskSpec,
    available_playbooks,
    build_plan,
)
from app.orchestration.scheduler import InvestigationScheduler, TaskOutcome
from app.orchestration.stages import InvestigationStage, is_terminal

__all__ = [
    "Aggregation",
    "InvestigationEngine",
    "InvestigationError",
    "InvestigationPlan",
    "InvestigationScheduler",
    "InvestigationStage",
    "PlanError",
    "TaskOutcome",
    "TaskSpec",
    "aggregate",
    "available_playbooks",
    "build_plan",
    "correlate",
    "is_terminal",
    "recommendations",
]

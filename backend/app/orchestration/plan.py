from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from app.exceptions import AIESOBaseError

logger = logging.getLogger(__name__)

# Ceiling on how much one investigation may ask of the estate. A plan is built
# from a template plus caller parameters, and without a bound a caller could
# describe a graph that occupies every agent slot the process has.
MAX_TASKS_PER_PLAN = 32


class PlanError(AIESOBaseError):
    def __init__(self, message: str, code: str = "PLAN_INVALID") -> None:
        super().__init__(message, code=code)


@dataclass(frozen=True)
class TaskSpec:
    """
    One agent invocation inside an investigation.

    `depends_on` names other specs in the same plan. A dependency is not a
    scheduling hint — a task whose required dependency failed does not run at
    all, because its payload was going to be built from that dependency's
    output and running it anyway produces a confident answer from missing
    input.
    """

    key: str
    agent_type: str
    payload: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    # An optional dependency may fail without blocking this task. Threat
    # intelligence enrichment is the archetype: useful when it works, and not
    # a reason to abandon a ransomware investigation when the feed is down.
    optional_dependencies: tuple[str, ...] = ()
    # A task that is itself optional does not fail the investigation.
    optional: bool = False
    timeout_seconds: int = 300
    max_attempts: int = 1
    priority: int = 5
    description: str = ""

    def __post_init__(self) -> None:
        if not self.key:
            raise PlanError("A task needs a key.")
        if not self.agent_type:
            raise PlanError(f"Task {self.key!r} needs an agent type.")
        if self.timeout_seconds <= 0:
            raise PlanError(f"Task {self.key!r} has a non-positive timeout.")
        if self.max_attempts < 1:
            raise PlanError(f"Task {self.key!r} must allow at least one attempt.")
        overlap = set(self.depends_on) & set(self.optional_dependencies)
        if overlap:
            # A dependency cannot be both required and optional; the two
            # answer opposite questions about what to do when it fails.
            raise PlanError(
                f"Task {self.key!r} lists {sorted(overlap)} as both required and "
                f"optional dependencies."
            )

    @property
    def all_dependencies(self) -> tuple[str, ...]:
        return tuple(self.depends_on) + tuple(self.optional_dependencies)


@dataclass(frozen=True)
class InvestigationPlan:
    """
    A validated DAG of agent invocations.

    Validation happens at construction rather than at execution, so a cyclic or
    dangling plan is refused while someone is looking at it instead of halfway
    through an incident response.
    """

    investigation_type: str
    tasks: tuple[TaskSpec, ...]
    summary: str = ""

    def __post_init__(self) -> None:
        if not self.tasks:
            raise PlanError("A plan needs at least one task.", code="PLAN_EMPTY")
        if len(self.tasks) > MAX_TASKS_PER_PLAN:
            raise PlanError(
                f"A plan may contain at most {MAX_TASKS_PER_PLAN} tasks; this one has "
                f"{len(self.tasks)}.",
                code="PLAN_TOO_LARGE",
            )

        seen: set[str] = set()
        for task in self.tasks:
            if task.key in seen:
                raise PlanError(f"Duplicate task key {task.key!r}.", code="PLAN_DUPLICATE_KEY")
            seen.add(task.key)

        for task in self.tasks:
            missing = [dep for dep in task.all_dependencies if dep not in seen]
            if missing:
                raise PlanError(
                    f"Task {task.key!r} depends on unknown task(s): {sorted(missing)}.",
                    code="PLAN_DANGLING_DEPENDENCY",
                )
            if task.key in task.all_dependencies:
                raise PlanError(
                    f"Task {task.key!r} depends on itself.", code="PLAN_CYCLE"
                )

        # Computed here purely to raise on a cycle. The result is recomputed by
        # `levels()`; doing it twice is cheap and keeps construction the single
        # place a malformed plan can be rejected.
        self.levels()

    @property
    def by_key(self) -> dict[str, TaskSpec]:
        return {task.key: task for task in self.tasks}

    def levels(self) -> list[list[TaskSpec]]:
        """
        Tasks grouped into dependency levels, earliest first.

        Every task in a level can run concurrently with the others in it. This
        is Kahn's algorithm; the remainder after it drains is exactly the set of
        nodes in a cycle, which is what makes the error message useful.
        """
        indegree = {task.key: len(task.all_dependencies) for task in self.tasks}
        dependents: dict[str, list[str]] = {task.key: [] for task in self.tasks}
        for task in self.tasks:
            for dependency in task.all_dependencies:
                dependents[dependency].append(task.key)

        by_key = self.by_key
        ready = sorted(key for key, degree in indegree.items() if degree == 0)
        if not ready:
            raise PlanError(
                "Every task depends on another; the plan is cyclic.", code="PLAN_CYCLE"
            )

        grouped: list[list[TaskSpec]] = []
        resolved = 0
        while ready:
            grouped.append([by_key[key] for key in ready])
            following: list[str] = []
            for key in ready:
                resolved += 1
                for dependent in dependents[key]:
                    indegree[dependent] -= 1
                    if indegree[dependent] == 0:
                        following.append(dependent)
            ready = sorted(following)

        if resolved != len(self.tasks):
            stuck = sorted(key for key, degree in indegree.items() if degree > 0)
            raise PlanError(
                f"The plan contains a dependency cycle involving: {stuck}.",
                code="PLAN_CYCLE",
            )
        return grouped

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_type": self.investigation_type,
            "summary": self.summary,
            "tasks": [
                {
                    "key": task.key,
                    "agent_type": task.agent_type,
                    "depends_on": list(task.depends_on),
                    "optional_dependencies": list(task.optional_dependencies),
                    "optional": task.optional,
                    "timeout_seconds": task.timeout_seconds,
                    "max_attempts": task.max_attempts,
                    "description": task.description,
                }
                for task in self.tasks
            ],
            "levels": [[task.key for task in level] for level in self.levels()],
        }


# ----------------------------------------------------------------------
# Playbooks
#
# Routing is deterministic and declared, not inferred by a model. Which agents
# run against a ransomware alert is a security decision that has to be
# reviewable, reproducible, and identical on every run — a model choosing it
# per-invocation makes an investigation unauditable and lets prompt content
# steer which parts of the estate get touched.
#
# Note what is absent: no playbook dispatches every agent. Running the GitHub
# agent during a ransomware investigation costs time and produces findings
# nobody asked for, which is how a queue becomes noise.
# ----------------------------------------------------------------------


def _ransomware(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="host",
            agent_type="security",
            payload={**payload, "scan_type": "full"},
            timeout_seconds=600,
            priority=1,
            description="Processes, persistence, and file activity on the endpoint.",
        ),
        TaskSpec(
            key="network",
            agent_type="network",
            payload=payload,
            timeout_seconds=300,
            priority=1,
            description="Active connections, beaconing, and outbound destinations.",
        ),
        TaskSpec(
            key="intel",
            agent_type="threat_intel",
            payload=payload,
            # Enrichment reads what the first two found, and is optional in
            # both directions: a feed outage must not stop a ransomware
            # investigation, and its absence must not be reported as a clean
            # result either.
            optional_dependencies=("host", "network"),
            optional=True,
            timeout_seconds=180,
            priority=2,
            description="Reputation and campaign attribution for observed indicators.",
        ),
    )


def _endpoint_health(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="host",
            agent_type="security",
            payload={**payload, "scan_type": payload.get("scan_type", "quick")},
            timeout_seconds=420,
            description="Endpoint security posture.",
        ),
        TaskSpec(
            key="patching",
            agent_type="vulnerability",
            payload=payload,
            # Independent of the host scan: software inventory and running
            # processes answer different questions, so serializing them would
            # double the wall clock for no added signal.
            optional=True,
            timeout_seconds=240,
            description="End-of-support software and update latency.",
        ),
        TaskSpec(
            key="identity",
            agent_type="iam",
            payload=payload,
            # Runs alongside the host scan rather than after it: account state
            # and running processes are independent questions, and serializing
            # them would double the time for no added signal.
            optional=True,
            timeout_seconds=180,
            description="Local accounts, privileged group membership, password policy.",
        ),
        TaskSpec(
            key="compliance",
            agent_type="compliance",
            payload=payload,
            optional_dependencies=("host",),
            optional=True,
            timeout_seconds=300,
            description="Baseline controls and configuration drift.",
        ),
    )


def _crypto_posture(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="crypto",
            agent_type="quantum",
            payload=payload,
            timeout_seconds=420,
            description="Cryptographic inventory and quantum readiness.",
        ),
        TaskSpec(
            key="guidance",
            agent_type="knowledge",
            payload={**payload, "query": "post-quantum migration policy"},
            depends_on=("crypto",),
            optional=True,
            timeout_seconds=120,
            description="Organizational policy covering the algorithms found.",
        ),
    )


def _supply_chain(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="repository",
            agent_type="github",
            payload=payload,
            timeout_seconds=600,
            description="Secrets, dependencies, workflows, and branch protection.",
        ),
        TaskSpec(
            key="intel",
            agent_type="threat_intel",
            payload=payload,
            optional_dependencies=("repository",),
            optional=True,
            timeout_seconds=180,
            description="Known exploitation of the disclosed vulnerabilities.",
        ),
    )


def _network_intrusion(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="network",
            agent_type="network",
            payload=payload,
            timeout_seconds=300,
            priority=1,
            description="Connections, listeners, and DNS behaviour.",
        ),
        TaskSpec(
            key="host",
            agent_type="security",
            payload=payload,
            # Runs only after the network agent: what to look for on the host
            # depends on what was seen on the wire.
            depends_on=("network",),
            timeout_seconds=420,
            description="The processes behind the observed connections.",
        ),
        TaskSpec(
            key="intel",
            agent_type="threat_intel",
            payload=payload,
            optional_dependencies=("network", "host"),
            optional=True,
            timeout_seconds=180,
            description="Reputation for the remote endpoints involved.",
        ),
    )


def _cloud_posture(payload: dict[str, Any]) -> tuple[TaskSpec, ...]:
    return (
        TaskSpec(
            key="cloud",
            agent_type="cloud_security",
            payload=payload,
            timeout_seconds=300,
            description=(
                "Read-only AWS and Azure posture. Reports NOT_CONFIGURED for any "
                "provider without credentials — never a fabricated clean scan."
            ),
        ),
    )


_PLAYBOOKS = {
    "ransomware": ("Contain and attribute a suspected ransomware event.", _ransomware),
    "endpoint_health": ("Assess one endpoint's security posture.", _endpoint_health),
    "crypto_posture": ("Inventory cryptography and assess quantum exposure.", _crypto_posture),
    "supply_chain": ("Review a repository for supply-chain risk.", _supply_chain),
    "network_intrusion": ("Trace suspicious network activity to its process.", _network_intrusion),
    "cloud_posture": ("Assess AWS and Azure security posture.", _cloud_posture),
}


def available_playbooks() -> list[dict[str, Any]]:
    """What a console can offer, with the agents each one will actually run."""
    catalogue = []
    for name, (summary, builder) in sorted(_PLAYBOOKS.items()):
        tasks = builder({})
        catalogue.append(
            {
                "investigation_type": name,
                "summary": summary,
                "agents": sorted({task.agent_type for task in tasks}),
                "task_count": len(tasks),
            }
        )
    return catalogue


def build_plan(
    investigation_type: str,
    payload: Optional[dict[str, Any]] = None,
    available_agents: Optional[Iterable[str]] = None,
) -> InvestigationPlan:
    """
    Resolve a playbook into a validated plan.

    `available_agents` prunes tasks whose agent is not registered in this
    deployment. Optional tasks are dropped with a warning; a required one is an
    error, because silently omitting it would produce an investigation that
    looks complete and never examined the thing it was created for.
    """
    entry = _PLAYBOOKS.get(investigation_type)
    if entry is None:
        raise PlanError(
            f"Unknown investigation type {investigation_type!r}. Known types: "
            f"{', '.join(sorted(_PLAYBOOKS))}.",
            code="PLAN_UNKNOWN_TYPE",
        )

    summary, builder = entry
    tasks = builder(dict(payload or {}))

    if available_agents is not None:
        registered = set(available_agents)
        missing_required = [
            task.agent_type
            for task in tasks
            if task.agent_type not in registered and not task.optional
        ]
        if missing_required:
            raise PlanError(
                f"This deployment has no {', '.join(sorted(set(missing_required)))} agent, "
                f"which a {investigation_type} investigation requires.",
                code="PLAN_AGENT_UNAVAILABLE",
            )

        dropped = {task.key for task in tasks if task.agent_type not in registered}
        if dropped:
            logger.warning(
                "Dropping optional task(s) %s from the %s plan: no agent registered.",
                sorted(dropped),
                investigation_type,
            )
            tasks = tuple(
                TaskSpec(
                    key=task.key,
                    agent_type=task.agent_type,
                    payload=task.payload,
                    # A dependency that was dropped is removed from whatever
                    # depended on it, otherwise the plan fails validation for a
                    # reference to a task that was deliberately pruned.
                    depends_on=tuple(d for d in task.depends_on if d not in dropped),
                    optional_dependencies=tuple(
                        d for d in task.optional_dependencies if d not in dropped
                    ),
                    optional=task.optional,
                    timeout_seconds=task.timeout_seconds,
                    max_attempts=task.max_attempts,
                    priority=task.priority,
                    description=task.description,
                )
                for task in tasks
                if task.key not in dropped
            )

    return InvestigationPlan(
        investigation_type=investigation_type, tasks=tasks, summary=summary
    )

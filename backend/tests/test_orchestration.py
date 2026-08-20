"""
Multi-agent investigation orchestration.

The tests that matter here are about *partial failure*. A DAG where everything
succeeds is easy; the interesting question is what an investigation reports
when one agent times out, when a dependency never ran, and when someone
cancels halfway through. Getting that wrong produces the worst possible
outcome for a security tool: a clean-looking result from a scan that did not
happen.
"""
from __future__ import annotations

import asyncio
from typing import AsyncIterator

import pytest

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.orchestration.correlation import aggregate, correlate, recommendations
from app.orchestration.plan import (
    InvestigationPlan,
    PlanError,
    TaskSpec,
    available_playbooks,
    build_plan,
)
from app.orchestration.scheduler import InvestigationScheduler, TaskOutcome
from app.orchestration.stages import (
    InvestigationStage,
    can_transition,
    is_terminal,
    next_stage,
)


def _finding(
    title: str = "Something",
    severity: str = "medium",
    asset_path: str | None = None,
    technique: str | None = None,
    raw: dict | None = None,
) -> AgentFinding:
    return AgentFinding(
        finding_type="misconfiguration",
        severity=severity,
        title=title,
        description="…",
        asset_path=asset_path,
        mitre_technique=technique,
        raw_data=raw or {},
    )


# ======================================================================
# Stages
# ======================================================================

def test_the_state_machine_refuses_a_jump_over_correlation():
    """
    Skipping correlation would produce a risk score computed from nothing.
    An unexpected transition is refused rather than tolerated.
    """
    assert can_transition(
        InvestigationStage.INVESTIGATING, InvestigationStage.CORRELATING
    )
    assert not can_transition(
        InvestigationStage.INVESTIGATING, InvestigationStage.RECOMMENDING
    )


def test_cancellation_is_reachable_from_every_working_stage():
    """
    An operator cancelling during an incident must not have to wait for the
    run to reach a convenient point.
    """
    working = [
        InvestigationStage.CREATED,
        InvestigationStage.PLANNING,
        InvestigationStage.QUEUED,
        InvestigationStage.INVESTIGATING,
        InvestigationStage.CORRELATING,
        InvestigationStage.ASSESSING_RISK,
        InvestigationStage.EXPLAINING,
        InvestigationStage.RECOMMENDING,
    ]
    for stage in working:
        assert can_transition(stage, InvestigationStage.CANCELLED), stage


def test_terminal_stages_lead_nowhere():
    for stage in (
        InvestigationStage.COMPLETED,
        InvestigationStage.FAILED,
        InvestigationStage.CANCELLED,
        InvestigationStage.ESCALATED,
    ):
        assert is_terminal(stage)
        assert not can_transition(stage, InvestigationStage.INVESTIGATING)


def test_an_unrecognized_stage_is_not_treated_as_terminal():
    """A corrupted row must stay drivable to FAILED rather than become stuck."""
    assert is_terminal("not-a-stage") is False


def test_the_progress_order_ends_at_completed():
    assert next_stage(InvestigationStage.RECOMMENDING) is InvestigationStage.COMPLETED


# ======================================================================
# Plan and DAG
# ======================================================================

def test_every_playbook_builds_and_is_acyclic():
    for entry in available_playbooks():
        plan = build_plan(entry["investigation_type"])
        assert plan.levels()


def test_ransomware_runs_host_and_network_together_then_enriches():
    """
    Host and network have no dependency on each other, so they belong in the
    same level. Intelligence reads what they found, so it cannot.
    """
    plan = build_plan("ransomware")
    levels = [[task.key for task in level] for level in plan.levels()]
    assert levels == [["host", "network"], ["intel"]]


def test_network_intrusion_is_sequential_because_the_host_query_depends_on_the_wire():
    plan = build_plan("network_intrusion")
    levels = [[task.key for task in level] for level in plan.levels()]
    assert levels[0] == ["network"]
    assert "host" in levels[1]


def test_a_cycle_is_refused_at_construction():
    with pytest.raises(PlanError) as exc:
        InvestigationPlan(
            investigation_type="custom",
            tasks=(
                TaskSpec(key="a", agent_type="security", depends_on=("b",)),
                TaskSpec(key="b", agent_type="network", depends_on=("a",)),
            ),
        )
    assert exc.value.code == "PLAN_CYCLE"


def test_a_dangling_dependency_is_refused():
    with pytest.raises(PlanError) as exc:
        InvestigationPlan(
            investigation_type="custom",
            tasks=(TaskSpec(key="a", agent_type="security", depends_on=("ghost",)),),
        )
    assert exc.value.code == "PLAN_DANGLING_DEPENDENCY"


def test_a_dependency_cannot_be_both_required_and_optional():
    """The two answer opposite questions about what to do when it fails."""
    with pytest.raises(PlanError):
        TaskSpec(
            key="a",
            agent_type="security",
            depends_on=("b",),
            optional_dependencies=("b",),
        )


def test_a_missing_required_agent_refuses_the_plan():
    """
    Silently omitting a required agent would produce an investigation that
    looks complete and never examined the thing it was created for.
    """
    with pytest.raises(PlanError) as exc:
        build_plan("ransomware", available_agents={"network", "threat_intel"})
    assert exc.value.code == "PLAN_AGENT_UNAVAILABLE"


def test_a_missing_optional_agent_is_dropped_along_with_references_to_it():
    plan = build_plan("ransomware", available_agents={"security", "network"})
    keys = {task.key for task in plan.tasks}
    assert keys == {"host", "network"}
    # The pruned task must not survive as a dangling dependency on another.
    for task in plan.tasks:
        assert "intel" not in task.all_dependencies


# ======================================================================
# Scheduler
# ======================================================================

def _plan(*tasks: TaskSpec) -> InvestigationPlan:
    return InvestigationPlan(investigation_type="test", tasks=tasks)


@pytest.mark.asyncio
async def test_independent_tasks_run_concurrently():
    """Bounded concurrency, not serialization: a level runs as one batch."""
    active = 0
    peak = 0

    async def runner(spec, upstream):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return [_finding(spec.key)]

    plan = _plan(
        TaskSpec(key="a", agent_type="security"),
        TaskSpec(key="b", agent_type="network"),
        TaskSpec(key="c", agent_type="quantum"),
    )
    outcomes = await InvestigationScheduler(runner, concurrency=3).run(plan)

    assert peak > 1
    assert all(outcome.succeeded for outcome in outcomes.values())


@pytest.mark.asyncio
async def test_concurrency_is_actually_bounded():
    active = 0
    peak = 0

    async def runner(spec, upstream):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return []

    plan = _plan(*(TaskSpec(key=f"t{i}", agent_type="security") for i in range(6)))
    await InvestigationScheduler(runner, concurrency=2).run(plan)
    assert peak <= 2


@pytest.mark.asyncio
async def test_one_agent_failing_does_not_abort_its_siblings():
    """
    An investigation that abandons everything because one feed timed out is
    less useful than one that reports what it did find.
    """
    async def runner(spec, upstream):
        if spec.key == "b":
            raise RuntimeError("agent exploded")
        return [_finding(spec.key)]

    plan = _plan(
        TaskSpec(key="a", agent_type="security"),
        TaskSpec(key="b", agent_type="network"),
        TaskSpec(key="c", agent_type="quantum"),
    )
    outcomes = await InvestigationScheduler(runner).run(plan)

    assert outcomes["a"].succeeded
    assert outcomes["c"].succeeded
    assert outcomes["b"].status == "failed"
    assert "agent exploded" in outcomes["b"].error


@pytest.mark.asyncio
async def test_a_task_whose_required_dependency_failed_is_skipped_not_run():
    """
    Running it anyway would produce a confident answer from missing input,
    which is worse than reporting that it could not run.
    """
    ran: list[str] = []

    async def runner(spec, upstream):
        ran.append(spec.key)
        if spec.key == "first":
            raise RuntimeError("no")
        return []

    plan = _plan(
        TaskSpec(key="first", agent_type="security"),
        TaskSpec(key="second", agent_type="network", depends_on=("first",)),
    )
    outcomes = await InvestigationScheduler(runner).run(plan)

    assert ran == ["first"]
    assert outcomes["second"].status == "skipped"
    assert "first" in outcomes["second"].skip_reason


@pytest.mark.asyncio
async def test_an_optional_dependency_failing_still_lets_the_dependent_run():
    async def runner(spec, upstream):
        if spec.key == "intel":
            raise RuntimeError("feed down")
        return [_finding(spec.key)]

    plan = _plan(
        TaskSpec(key="intel", agent_type="threat_intel"),
        TaskSpec(key="host", agent_type="security", optional_dependencies=("intel",)),
    )
    outcomes = await InvestigationScheduler(runner).run(plan)

    assert outcomes["intel"].status == "failed"
    assert outcomes["host"].succeeded


@pytest.mark.asyncio
async def test_a_task_that_overruns_its_timeout_is_recorded_as_timed_out():
    async def runner(spec, upstream):
        await asyncio.sleep(5)
        return []

    plan = _plan(TaskSpec(key="slow", agent_type="security", timeout_seconds=1))
    # The spec's timeout is in whole seconds; patch it low enough to keep the
    # test fast without changing the code under test.
    object.__setattr__(plan.tasks[0], "timeout_seconds", 1)

    outcomes = await InvestigationScheduler(runner).run(plan)
    assert outcomes["slow"].status == "timed_out"
    assert "did not finish" in outcomes["slow"].error


@pytest.mark.asyncio
async def test_a_retried_task_succeeds_on_its_second_attempt(monkeypatch):
    monkeypatch.setattr("app.orchestration.scheduler._RETRY_BACKOFF", (0.0, 0.0))
    attempts = 0

    async def runner(spec, upstream):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient")
        return [_finding("recovered")]

    plan = _plan(TaskSpec(key="flaky", agent_type="security", max_attempts=2))
    outcomes = await InvestigationScheduler(runner).run(plan)

    assert outcomes["flaky"].succeeded
    assert outcomes["flaky"].attempt == 2


@pytest.mark.asyncio
async def test_cancelling_stops_later_levels_and_marks_them_cancelled():
    scheduler = None
    ran: list[str] = []

    async def runner(spec, upstream):
        ran.append(spec.key)
        scheduler.cancel()
        return []

    plan = _plan(
        TaskSpec(key="first", agent_type="security"),
        TaskSpec(key="second", agent_type="network", depends_on=("first",)),
    )
    scheduler = InvestigationScheduler(runner)
    outcomes = await scheduler.run(plan)

    assert ran == ["first"]
    assert outcomes["second"].status == "cancelled"


@pytest.mark.asyncio
async def test_upstream_findings_reach_the_dependent_task():
    seen: dict = {}

    async def runner(spec, upstream):
        if spec.key == "second":
            seen.update(upstream)
        return [_finding(spec.key)]

    plan = _plan(
        TaskSpec(key="first", agent_type="security"),
        TaskSpec(key="second", agent_type="network", depends_on=("first",)),
    )
    await InvestigationScheduler(runner).run(plan)

    assert "first" in seen
    assert seen["first"][0].title == "first"


@pytest.mark.asyncio
async def test_a_failing_progress_hook_does_not_lose_the_investigation():
    """Progress reporting is observability; losing a status update must not
    lose the run."""
    async def runner(spec, upstream):
        return [_finding(spec.key)]

    async def broken_hook(outcome):
        raise RuntimeError("hook is broken")

    plan = _plan(TaskSpec(key="a", agent_type="security"))
    outcomes = await InvestigationScheduler(runner, on_progress=broken_hook).run(plan)
    assert outcomes["a"].succeeded


# ======================================================================
# Correlation and risk
# ======================================================================

def _outcome(key: str, agent: str, findings: list[AgentFinding], status="succeeded"):
    return TaskOutcome(key=key, agent_type=agent, status=status, findings=findings)


def test_two_agents_seeing_the_same_asset_correlate():
    outcomes = {
        "host": _outcome(
            "host", "security", [_finding("Bad process", "high", asset_path=r"C:\Temp\x.exe")]
        ),
        "net": _outcome(
            "net", "network", [_finding("Beacon", "high", asset_path=r"c:\temp\X.EXE")]
        ),
    }
    correlations = correlate(outcomes)

    assert len(correlations) == 1
    # Case-folded, because Windows paths are case-insensitive and two agents
    # reporting the same file in different cases are reporting one thing.
    assert correlations[0].key == r"c:\temp\x.exe"
    assert sorted(correlations[0].agents) == ["network", "security"]


def test_one_agent_alone_is_not_corroboration():
    outcomes = {
        "host": _outcome(
            "host",
            "security",
            [
                _finding("A", "high", asset_path="/same"),
                _finding("B", "high", asset_path="/same"),
            ],
        )
    }
    assert correlate(outcomes) == []


def test_indicators_in_raw_data_correlate_across_agents():
    outcomes = {
        "net": _outcome(
            "net", "network", [_finding("Outbound", "high", raw={"remote_address": "203.0.113.7"})]
        ),
        "intel": _outcome(
            "intel", "threat_intel", [_finding("Known C2", "critical", raw={"ip": "203.0.113.7"})]
        ),
    }
    correlations = correlate(outcomes)
    assert len(correlations) == 1
    assert correlations[0].kind == "indicator"
    assert correlations[0].highest_severity == "critical"


def test_one_critical_outranks_many_lows():
    """Triage that sorts by volume sends people to the wrong host."""
    critical = aggregate({"a": _outcome("a", "security", [_finding("X", "critical")])})
    many_lows = aggregate(
        {"a": _outcome("a", "security", [_finding(f"L{i}", "low") for i in range(20)])}
    )
    assert critical.risk_score > many_lows.risk_score


def test_repeated_findings_at_one_severity_saturate():
    """A host with ten of the same misconfiguration is one misconfigured host."""
    one = aggregate({"a": _outcome("a", "security", [_finding("M", "medium")])})
    ten = aggregate(
        {"a": _outcome("a", "security", [_finding(f"M{i}", "medium") for i in range(10)])}
    )
    assert ten.risk_score < one.risk_score * 10


def test_a_failed_required_task_marks_the_result_incomplete():
    """
    The single most important assertion in this file. "Nothing was found" and
    "we could not look" must not be indistinguishable.
    """
    plan = _plan(
        TaskSpec(key="host", agent_type="security"),
        TaskSpec(key="intel", agent_type="threat_intel", optional=True),
    )
    outcomes = {
        "host": _outcome("host", "security", [], status="failed"),
        "intel": _outcome("intel", "threat_intel", []),
    }
    result = aggregate(outcomes, plan)

    assert result.complete is False
    assert any("security" in gap for gap in result.gaps)


def test_a_failed_optional_task_is_a_gap_but_not_incompleteness():
    plan = _plan(
        TaskSpec(key="host", agent_type="security"),
        TaskSpec(key="intel", agent_type="threat_intel", optional=True),
    )
    outcomes = {
        "host": _outcome("host", "security", [_finding("Fine", "low")]),
        "intel": _outcome("intel", "threat_intel", [], status="failed"),
    }
    result = aggregate(outcomes, plan)

    assert result.complete is True
    # Still reported: a degraded run should say so even when it is not
    # incomplete.
    assert result.gaps


def test_without_a_plan_any_failure_counts_against_completeness():
    """Over-reporting a gap sends someone to look; under-reporting one tells
    them a partial scan was clean."""
    result = aggregate({"a": _outcome("a", "security", [], status="failed")})
    assert result.complete is False


def test_findings_are_ordered_by_severity_then_title():
    outcomes = {
        "a": _outcome(
            "a",
            "security",
            [_finding("zebra", "low"), _finding("apple", "critical"), _finding("beta", "critical")],
        )
    }
    result = aggregate(outcomes)
    assert [f.title for f in result.findings] == ["apple", "beta", "zebra"]


def test_an_incomplete_investigation_recommends_re_running_it():
    result = aggregate({"a": _outcome("a", "security", [], status="failed")})
    actions = [item["action"] for item in recommendations(result)]
    assert any("Re-run" in action for action in actions)


def test_a_clean_complete_investigation_recommends_nothing():
    plan = _plan(TaskSpec(key="a", agent_type="security"))
    result = aggregate({"a": _outcome("a", "security", [])}, plan)
    items = recommendations(result)
    assert len(items) == 1
    assert items[0]["priority"] == "informational"


def test_corroborated_high_severity_leads_the_recommendations():
    outcomes = {
        "host": _outcome("host", "security", [_finding("P", "high", asset_path="/x")]),
        "net": _outcome("net", "network", [_finding("Q", "high", asset_path="/x")]),
    }
    plan = _plan(
        TaskSpec(key="host", agent_type="security"),
        TaskSpec(key="net", agent_type="network"),
    )
    items = recommendations(aggregate(outcomes, plan))
    assert "/x" in items[0]["action"]
    assert "2 agents" in items[0]["rationale"]


# ======================================================================
# The agent contract's failure semantics
# ======================================================================

@pytest.mark.asyncio
async def test_a_crashed_agent_is_silent_by_default_and_loud_in_strict_mode():
    """
    `BaseAgent.run` returns partial findings when an agent raises, which makes
    "the agent failed" and "the agent found nothing" identical to the caller.
    For a security tool that is the worst possible ambiguity — a broken scan
    renders as a clean one.

    The default is kept for backward compatibility. Any caller that reports
    completeness passes `strict=True`, and the orchestration engine does.
    """
    from app.core.base_agent import AgentTask

    class ExplodingAgent(BaseAgent):
        agent_type = "security"
        version = "test"

        async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
            raise RuntimeError("the endpoint is unreachable")
            yield  # pragma: no cover — makes this an async generator

        async def health_check(self) -> dict:
            return {"healthy": True}

    agent = ExplodingAgent()
    task = AgentTask(agent_type="security", timeout_seconds=5)

    # Backward compatible: no exception, and an empty list that says nothing.
    assert await agent.run(task) == []

    with pytest.raises(RuntimeError, match="unreachable"):
        await agent.run(task, strict=True)


def test_high_severity_findings_always_produce_an_action():
    """
    Found by running a real investigation: 39 findings, ten of them high, risk
    score 100 — and the recommendation read "No action required."

    An earlier version only branched on `critical`, so an estate with no
    criticals fell through to the reassuring default. That is the exact false
    reassurance this product must never produce.
    """
    plan = _plan(TaskSpec(key="host", agent_type="security"))
    outcomes = {
        "host": _outcome(
            "host", "security", [_finding(f"H{i}", "high") for i in range(10)]
        )
    }
    result = aggregate(outcomes, plan)
    assert result.risk_score > 50

    items = recommendations(result)
    assert items[0]["priority"] == "high"
    assert "10 high finding(s)" in items[0]["action"]
    assert not any("No action required" in item["action"] for item in items)


def test_medium_only_findings_are_triage_not_silence():
    plan = _plan(TaskSpec(key="host", agent_type="security"))
    result = aggregate(
        {"host": _outcome("host", "security", [_finding("M", "medium")])}, plan
    )
    items = recommendations(result)
    assert items[0]["priority"] == "medium"
    assert "Triage" in items[0]["action"]


def test_only_a_genuinely_clean_run_says_no_action_required():
    plan = _plan(TaskSpec(key="host", agent_type="security"))
    result = aggregate(
        {"host": _outcome("host", "security", [_finding("L", "low")])}, plan
    )
    items = recommendations(result)
    assert items[0]["action"] == "No action required from this investigation."

from __future__ import annotations

import pytest

from app.core.base_agent import AgentFinding
from app.evaluation.cases import get_suite, list_suites
from app.evaluation.fixtures import FixtureWindowsAPI, clean_host, run_key_persistence_host
from app.evaluation.harness import AgentEvaluationHarness
from app.evaluation.scoring import (
    ExpectedFinding,
    SuiteScore,
    score_case,
    severity_distance,
)
from app.exceptions import EvaluationSuiteNotFoundError
from tests.factories import seed_org, seed_user


def _finding(
    finding_type: str = "misconfiguration",
    severity: str = "high",
    title: str = "Something is wrong",
    asset: str = "Microsoft Defender",
) -> AgentFinding:
    return AgentFinding(
        finding_type=finding_type,
        severity=severity,
        title=title,
        description="Detail about the condition.",
        asset_path=asset,
    )


# ----------------------------------------------------------------------
# Matching
# ----------------------------------------------------------------------

def test_finding_type_must_match_exactly_but_wording_is_matched_loosely():
    """
    Title text is presentation and changes freely; what the scanner claims to
    have found is the contract.
    """
    expectation = ExpectedFinding(
        finding_type="misconfiguration",
        severity="critical",
        must_contain=("real-time protection",),
    )

    assert expectation.matches(
        _finding(title="Microsoft Defender: Real-Time Protection is disabled")
    )
    assert not expectation.matches(_finding(finding_type="persistence"))
    assert not expectation.matches(_finding(title="Firewall is disabled"))


def test_asset_pattern_distinguishes_two_findings_of_the_same_type():
    expectation = ExpectedFinding(
        finding_type="misconfiguration",
        severity="critical",
        asset_pattern=r"Public",
    )
    assert expectation.matches(_finding(asset="Windows Firewall\\Public"))
    assert not expectation.matches(_finding(asset="Windows Firewall\\Domain"))


@pytest.mark.parametrize(
    "left,right,expected",
    [("critical", "critical", 0), ("critical", "high", 1), ("critical", "low", 3)],
)
def test_severity_distance_counts_bands(left, right, expected):
    assert severity_distance(left, right) == expected


def test_an_unrecognized_severity_is_maximally_distant():
    """A severity the platform cannot parse cannot be routed by the approval gate either."""
    assert severity_distance("critical", "catastrophic") == 5


# ----------------------------------------------------------------------
# Scoring
# ----------------------------------------------------------------------

def test_each_expectation_consumes_at_most_one_finding():
    """
    Otherwise one detection could satisfy several expectations and the suite
    would report full recall while the agent had found a single thing.
    """
    expectations = (
        ExpectedFinding("misconfiguration", "high", label="a"),
        ExpectedFinding("misconfiguration", "high", label="b"),
    )
    score = score_case("case", "security", expectations, [_finding()])

    assert score.true_positives == 1
    assert score.false_negatives == 1
    assert score.status == "failed"


def test_unexpected_findings_count_as_false_positives():
    score = score_case("case", "security", (), [_finding(), _finding()])
    assert score.false_positives == 2
    assert score.precision == 0.0
    assert score.status == "failed"


def test_a_clean_case_with_no_findings_scores_perfectly():
    """
    Returning 0.0 for an empty denominator would penalize exactly the correct
    behaviour on a clean-system fixture.
    """
    score = score_case("case", "security", (), [])
    assert score.precision == 1.0
    assert score.recall == 1.0
    assert score.status == "passed"


def test_allow_extra_findings_suppresses_false_positive_counting():
    score = score_case(
        "case",
        "security",
        (ExpectedFinding("misconfiguration", "high"),),
        [_finding(), _finding(finding_type="persistence")],
        allow_extra_findings=True,
    )
    assert score.true_positives == 1
    assert score.false_positives == 0
    assert score.status == "passed"


def test_a_wrong_severity_lowers_accuracy_without_failing_by_default():
    score = score_case(
        "case",
        "security",
        (ExpectedFinding("misconfiguration", "critical"),),
        [_finding(severity="medium")],
    )
    assert score.true_positives == 1
    assert score.severity_accuracy == 0.0
    assert score.status == "passed"


def test_a_wrong_severity_fails_the_case_when_it_gates_approval():
    score = score_case(
        "case",
        "security",
        (
            ExpectedFinding(
                "misconfiguration", "critical", severity_is_critical_to_case=True
            ),
        ),
        [_finding(severity="medium")],
    )
    assert score.status == "failed"
    assert any("severity" in entry for entry in score.missed)


def test_suite_precision_is_micro_averaged():
    """
    Macro averaging would give a case with one expectation the same weight as
    one with twelve, so a suite could be skewed by adding trivial cases.
    """
    suite = SuiteScore(suite="s")
    suite.cases.append(
        score_case(
            "many",
            "security",
            tuple(ExpectedFinding("misconfiguration", "high") for _ in range(10)),
            [_finding() for _ in range(10)],
        )
    )
    suite.cases.append(score_case("one", "security", (), [_finding()]))

    # 10 true positives against 1 false positive.
    assert suite.precision == pytest.approx(10 / 11)


def test_overall_score_weights_recall_above_precision():
    """A missed detection is a compromise nobody hears about."""
    missed = SuiteScore(suite="s")
    missed.cases.append(
        score_case(
            "missed",
            "security",
            (ExpectedFinding("misconfiguration", "high"),),
            [],
        )
    )

    noisy = SuiteScore(suite="s")
    noisy.cases.append(score_case("noisy", "security", (), [_finding()]))

    assert missed.overall_score < noisy.overall_score


def test_p95_case_duration_is_reported():
    suite = SuiteScore(suite="s")
    for duration in (10, 20, 30, 4_000):
        case = score_case("c", "security", (), [])
        case.duration_ms = duration
        suite.cases.append(case)

    assert suite.p95_case_duration_ms == 4_000


# ----------------------------------------------------------------------
# Fixtures
# ----------------------------------------------------------------------

async def test_registry_lookups_are_case_insensitive_like_windows():
    api = FixtureWindowsAPI(run_key_persistence_host())
    values = await api.read_registry_values(
        "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    )
    assert "SecurityUpdater" in values


async def test_an_undescribed_query_returns_no_information_rather_than_raising():
    """
    Mirrors the real API, where a missing cmdlet yields None. A fixture only
    has to describe the part of the host its case is about.
    """
    api = FixtureWindowsAPI(clean_host())
    from app.agents.quantum.windows_commands import PS_CERTIFICATE_STORE

    assert await api.run_powershell(PS_CERTIFICATE_STORE) is None


async def test_a_failing_command_is_indistinguishable_from_an_absent_one():
    fixture = clean_host()
    fixture.failing_commands = frozenset({"defender_status"})
    api = FixtureWindowsAPI(fixture)

    from app.agents.windows_api import PS_DEFENDER_STATUS

    assert await api.run_powershell(PS_DEFENDER_STATUS) is None


# ----------------------------------------------------------------------
# Suites and harness
# ----------------------------------------------------------------------

def test_suites_are_registered_and_the_all_alias_covers_them():
    names = {entry["suite"] for entry in list_suites()}
    assert {"security_core", "security_resilience", "all"} <= names

    # Compared by case name: EvaluationCase carries a dict of options and is
    # therefore unhashable, which is also why register_suite deduplicates by
    # name rather than by identity.
    combined = {case.name for case in get_suite("security_core")} | {
        case.name for case in get_suite("security_resilience")
    }
    assert combined <= {case.name for case in get_suite("all")}


def test_registering_a_suite_extends_the_all_alias_without_duplicating():
    from app.evaluation.cases import register_suite

    from app.evaluation import cases as case_module

    original_all = case_module._SUITES["all"]
    extra = (
        case_module.EvaluationCase(
            name="tenant_specific_case",
            suite="tenant",
            agent_type="security",
            fixture_factory=clean_host,
            scanners=("defender",),
        ),
    )
    try:
        register_suite("tenant", extra)
        register_suite("tenant", extra)  # idempotent
        all_names = [case.name for case in get_suite("all")]
        assert all_names.count("tenant_specific_case") == 1
    finally:
        case_module._SUITES["all"] = original_all
        case_module._SUITES.pop("tenant", None)


def test_an_unknown_suite_is_reported_rather_than_silently_empty():
    with pytest.raises(EvaluationSuiteNotFoundError):
        get_suite("does-not-exist")


async def test_the_shipped_suites_pass_against_their_fixtures():
    """
    The regression guard for the guard. If detection logic changes such that a
    seeded condition stops being found, this is what says so.
    """
    score, _ = await AgentEvaluationHarness(db=None).run_suite("all", persist=False)

    assert score.errored_cases == 0
    assert score.recall == 1.0
    assert score.precision == 1.0
    assert score.overall_score >= 0.95


async def test_a_clean_host_produces_no_findings():
    score, _ = await AgentEvaluationHarness(db=None).run_suite(
        "security_core", persist=False
    )
    clean = next(
        case for case in score.cases if case.case_name == "clean_host_produces_no_findings"
    )
    assert clean.false_positives == 0
    assert clean.detected_count == 0


async def test_an_unreachable_host_yields_nothing_rather_than_guesses():
    score, _ = await AgentEvaluationHarness(db=None).run_suite(
        "security_resilience", persist=False
    )
    assert all(case.status == "passed" for case in score.cases)
    assert all(case.detected_count == 0 for case in score.cases)


async def test_a_run_is_persisted_with_its_per_case_detail(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    user = await seed_user(db_session, org, "manager@acme.test", "soc_manager")

    score, run = await AgentEvaluationHarness(db_session).run_suite(
        "security_core", organization_id=org.id, triggered_by=user.id, persist=True
    )

    assert run is not None
    assert run.status == "completed"
    assert run.total_cases == score.total_cases
    assert run.passed_threshold is True
    assert run.environment["platform"]

    from sqlalchemy import select

    from app.models.evaluation import EvaluationCaseResult

    results = (
        await db_session.execute(
            select(EvaluationCaseResult).where(EvaluationCaseResult.run_id == run.id)
        )
    ).scalars().all()
    assert len(results) == score.total_cases


async def test_a_score_drop_against_the_previous_run_is_flagged(db_session):
    org = await seed_org(db_session, "Acme", "acme")

    from app.models.evaluation import EvaluationRun

    db_session.add(
        EvaluationRun(
            organization_id=org.id,
            suite="security_core",
            status="completed",
            overall_score=1.0,
        )
    )
    await db_session.flush()

    harness = AgentEvaluationHarness(db_session)
    # Force a miss by pointing a case's expectation at something absent.
    from app.evaluation import cases as case_module

    original = case_module._SUITES["security_core"]
    degraded = original + (
        case_module.EvaluationCase(
            name="synthetic_regression",
            suite="security_core",
            agent_type="security",
            fixture_factory=clean_host,
            scanners=("defender",),
            expectations=(
                ExpectedFinding("misconfiguration", "critical", label="never_present"),
            ),
        ),
    )
    case_module._SUITES["security_core"] = degraded
    try:
        _, run = await harness.run_suite(
            "security_core", organization_id=org.id, persist=True
        )
    finally:
        case_module._SUITES["security_core"] = original

    assert run is not None
    assert run.is_regression is True
    assert run.previous_score == 1.0

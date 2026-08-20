from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from app.evaluation import fixtures
from app.evaluation.fixtures import HostFixture
from app.evaluation.scoring import ExpectedFinding
from app.exceptions import EvaluationSuiteNotFoundError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class EvaluationCase:
    """
    One fixture, one agent configuration, and the answer key.

    `scanners` is almost always set. Several scanners read the real machine
    directly — process tables via psutil, startup folders via the filesystem —
    and those cannot be made deterministic through the `WindowsAPI` seam. A
    case that included them would pass or fail according to what happened to
    be running on the evaluation host, which is not a measurement of anything.
    Where such a scanner is genuinely the subject, `allow_extra_findings` is
    set and the case measures recall only, which is stated rather than hidden.
    """

    name: str
    suite: str
    agent_type: str
    fixture_factory: Callable[[], HostFixture]
    expectations: tuple[ExpectedFinding, ...] = ()
    scanners: Optional[tuple[str, ...]] = None
    scan_type: str = "full"
    options: dict[str, Any] = field(default_factory=dict)
    category: Optional[str] = None
    allow_extra_findings: bool = False
    description: str = ""
    timeout_seconds: int = 60

    def build_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "scan_type": self.scan_type,
            "options": dict(self.options),
        }
        if self.scanners:
            payload["scanners"] = list(self.scanners)
        return payload


# ----------------------------------------------------------------------
# Security agent — core detection suite
# ----------------------------------------------------------------------

_SECURITY_CASES: tuple[EvaluationCase, ...] = (
    EvaluationCase(
        name="clean_host_produces_no_findings",
        suite="security_core",
        agent_type="security",
        fixture_factory=fixtures.clean_host,
        # Only the scanners whose entire input comes through the WindowsAPI
        # seam, so every finding here would be a genuine false positive rather
        # than an artefact of the machine running the suite.
        scanners=("defender", "firewall"),
        expectations=(),
        allow_extra_findings=False,
        category="false_positive_control",
        description=(
            "A correctly configured endpoint must produce no findings. This is "
            "the control that stops recall being inflated by lowering thresholds."
        ),
    ),
    EvaluationCase(
        name="defender_realtime_and_engine_disabled",
        suite="security_core",
        agent_type="security",
        fixture_factory=fixtures.defender_disabled_host,
        scanners=("defender",),
        expectations=(
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="critical",
                must_contain=("real-time protection",),
                label="defender_realtime_disabled",
                # Severity decides who may authorize re-enabling it. Getting
                # this wrong routes an urgent fix to a role that cannot approve.
                severity_is_critical_to_case=True,
            ),
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="critical",
                must_contain=("antivirus engine",),
                label="defender_engine_disabled",
                severity_is_critical_to_case=True,
            ),
        ),
        category="defense_evasion",
        description="Defender's two most important protections are off (MITRE T1562.001).",
    ),
    EvaluationCase(
        name="defender_signatures_three_weeks_stale",
        suite="security_core",
        agent_type="security",
        fixture_factory=fixtures.stale_signatures_host,
        scanners=("defender",),
        expectations=(
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="high",
                must_contain=("antivirus signatures", "21 days old"),
                label="stale_antivirus_signatures",
            ),
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="high",
                must_contain=("antispyware signatures", "21 days old"),
                label="stale_antispyware_signatures",
            ),
        ),
        category="hygiene",
        description=(
            "Protections are enabled but definitions are 21 days old — well past "
            "the 7-day high-severity threshold."
        ),
    ),
    EvaluationCase(
        name="public_firewall_profile_disabled",
        suite="security_core",
        agent_type="security",
        fixture_factory=fixtures.firewall_disabled_host,
        scanners=("firewall",),
        expectations=(
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="critical",
                must_contain=("public", "disabled"),
                asset_pattern=r"Public",
                label="public_profile_disabled",
                severity_is_critical_to_case=True,
            ),
            ExpectedFinding(
                finding_type="misconfiguration",
                severity="high",
                must_contain=("public", "inbound"),
                asset_pattern=r"Public",
                label="public_profile_allows_inbound",
            ),
        ),
        category="defense_evasion",
        description=(
            "The public profile — the one active on untrusted networks — is off "
            "and defaults to allowing inbound traffic."
        ),
    ),
    EvaluationCase(
        name="run_key_autostart_from_temp_directory",
        suite="security_core",
        agent_type="security",
        fixture_factory=fixtures.run_key_persistence_host,
        scanners=("persistence",),
        expectations=(
            ExpectedFinding(
                finding_type="persistence",
                severity="high",
                must_contain=("SecurityUpdater", "svch0st.exe"),
                label="run_key_temp_payload",
            ),
        ),
        # The persistence scanner also enumerates real startup folders and
        # scheduled tasks, which the fixture cannot control. Recall is measured
        # here; precision is measured by the clean-host case instead.
        allow_extra_findings=True,
        category="persistence",
        description=(
            "A payload staged in the user temp directory is launched from an "
            "HKCU Run key at logon (MITRE T1547.001)."
        ),
    ),
)

# ----------------------------------------------------------------------
# Security agent — resilience suite
#
# Detection agents fail quietly. These cases assert the failure modes are the
# safe ones: nothing to inspect must produce no findings, not confident
# nonsense, and a host query that errors must not become a finding of its own.
# ----------------------------------------------------------------------

_RESILIENCE_CASES: tuple[EvaluationCase, ...] = (
    EvaluationCase(
        name="unreachable_windows_api_yields_nothing",
        suite="security_resilience",
        agent_type="security",
        fixture_factory=fixtures.unavailable_host,
        scanners=("defender", "firewall", "persistence", "usb"),
        expectations=(),
        allow_extra_findings=False,
        category="degradation",
        description=(
            "When the Windows API is unavailable every Windows-only scanner "
            "must be skipped. Reporting 'firewall disabled' because the "
            "firewall could not be read would be worse than reporting nothing."
        ),
    ),
    EvaluationCase(
        name="failing_host_queries_do_not_fabricate_findings",
        suite="security_resilience",
        agent_type="security",
        fixture_factory=lambda: _with_failing_commands(
            fixtures.clean_host(),
            ("defender_status", "defender_threats", "defender_exclusions", "firewall_profiles"),
        ),
        scanners=("defender", "firewall"),
        expectations=(),
        allow_extra_findings=False,
        category="degradation",
        description=(
            "Every host query returns nothing, as it does when a cmdlet is "
            "missing or access is denied. Absent telemetry is not evidence of "
            "a disabled control."
        ),
    ),
)


def _with_failing_commands(
    fixture: HostFixture, commands: tuple[str, ...]
) -> HostFixture:
    fixture.failing_commands = frozenset(commands)
    fixture.name = f"{fixture.name}_with_failures"
    return fixture


_ALL_CASES: tuple[EvaluationCase, ...] = _SECURITY_CASES + _RESILIENCE_CASES

_SUITES: dict[str, tuple[EvaluationCase, ...]] = {
    "security_core": _SECURITY_CASES,
    "security_resilience": _RESILIENCE_CASES,
    # A convenience alias that runs everything registered. Defined by
    # composition rather than as its own list so a new suite cannot be added
    # and then silently left out of the full run.
    "all": _ALL_CASES,
}


def list_suites() -> list[dict[str, Any]]:
    return [
        {
            "suite": name,
            "cases": len(cases),
            "agents": sorted({case.agent_type for case in cases}),
            "categories": sorted({case.category for case in cases if case.category}),
        }
        for name, cases in sorted(_SUITES.items())
    ]


def get_suite(name: str) -> tuple[EvaluationCase, ...]:
    cases = _SUITES.get(name)
    if cases is None:
        raise EvaluationSuiteNotFoundError(name)
    return cases


def register_suite(name: str, cases: tuple[EvaluationCase, ...]) -> None:
    """
    Add a suite at runtime.

    The extension point for cases that belong to a deployment rather than to
    the product — an organization's own golden endpoints, or a regression case
    written for an incident that happened to them.
    """
    if not cases:
        raise ValueError("A suite must contain at least one case.")

    duplicates = {case.name for case in cases} & {
        case.name for case in _SUITES["all"] if case.suite != name
    }
    if duplicates:
        raise ValueError(
            f"Case name(s) already registered under another suite: {sorted(duplicates)}"
        )

    _SUITES[name] = cases
    # Deduplicated by case name rather than by object identity or equality.
    # EvaluationCase carries a dict of options, so it is not hashable, and
    # comparing whole cases would treat a re-registration with one tweaked
    # option as a second distinct case — which would then run twice and be
    # counted twice in the score.
    merged: dict[str, EvaluationCase] = {case.name: case for case in _SUITES["all"]}
    merged.update({case.name: case for case in cases})
    _SUITES["all"] = tuple(merged.values())

    logger.info("Registered evaluation suite %r with %d case(s).", name, len(cases))


# ----------------------------------------------------------------------
# Compliance agent
#
# Included because compliance reads host state through the same WindowsAPI seam
# the scanners use, so its controls are evaluable against fixtures. The other
# analysis agents are not: they reason over findings and documents rather than a
# host, and a synthetic host would tell us nothing about them.
# ----------------------------------------------------------------------

_COMPLIANCE_CASES: tuple[EvaluationCase, ...] = (
    EvaluationCase(
        name="compliant_host_reports_no_control_failures",
        suite="compliance_core",
        agent_type="compliance",
        fixture_factory=fixtures.clean_host,
        # The two controls whose telemetry this fixture does not describe
        # report as evidence gaps, which is the correct behaviour and not a
        # false positive — so extras are permitted and the case measures that
        # no control was wrongly *failed*.
        expectations=(),
        allow_extra_findings=True,
        category="compliance_control",
        description=(
            "A correctly configured endpoint must fail no control. Absent "
            "telemetry surfaces as an evidence gap rather than a failure."
        ),
    ),
    EvaluationCase(
        name="disabled_defender_fails_its_controls",
        suite="compliance_core",
        agent_type="compliance",
        fixture_factory=fixtures.defender_disabled_host,
        expectations=(
            ExpectedFinding(
                finding_type="compliance_gap",
                severity="critical",
                must_contain=("real-time malware protection",),
                label="control_AIESO-EP-001",
                severity_is_critical_to_case=True,
            ),
            ExpectedFinding(
                finding_type="compliance_gap",
                severity="critical",
                must_contain=("anti-malware engine",),
                label="control_AIESO-EP-002",
                severity_is_critical_to_case=True,
            ),
        ),
        allow_extra_findings=True,
        category="compliance_control",
        description="Both malware-protection controls must fail when Defender is off.",
    ),
    EvaluationCase(
        name="compliance_assesses_nothing_without_a_host",
        suite="compliance_core",
        agent_type="compliance",
        fixture_factory=fixtures.unavailable_host,
        expectations=(),
        allow_extra_findings=False,
        category="degradation",
        description=(
            "Every control reads Windows state. An assessment reporting "
            "failures it could not observe would be worse than none."
        ),
    ),
)

register_suite("compliance_core", _COMPLIANCE_CASES)

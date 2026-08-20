from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

from app.core.base_agent import AgentFinding

# ----------------------------------------------------------------------
# Scoring a detection agent against known answers.
#
# The metric that matters for a security scanner is not "did it run". It is
# whether it found what was there and refrained from inventing what was not,
# and those two failures are not interchangeable: a missed persistence
# mechanism is an undetected compromise, while a false positive is an analyst's
# afternoon. Reporting a single accuracy figure hides which one is happening.
# ----------------------------------------------------------------------

_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: index for index, name in enumerate(_SEVERITY_ORDER)}


@dataclass(frozen=True)
class ExpectedFinding:
    """
    One thing an agent is supposed to notice in a fixture.

    Matching is intentionally loose on wording and strict on identity. A
    scanner's title text is presentation and changes freely; what it claims to
    have found is the contract. So `finding_type` must match exactly, while
    the human-readable parts are matched by substring.
    """

    finding_type: str
    severity: str
    # Substrings that must all appear somewhere in the finding's title,
    # description, asset path, or evidence. Used to distinguish two findings of
    # the same type — "a suspicious process" from "*this* suspicious process".
    must_contain: tuple[str, ...] = ()
    asset_pattern: Optional[str] = None
    # When true, getting the severity wrong fails the case rather than merely
    # lowering the severity score. Reserved for findings whose severity decides
    # who may authorize the remediation.
    severity_is_critical_to_case: bool = False
    label: str = ""

    def describe(self) -> str:
        return self.label or f"{self.finding_type}({self.severity})"

    def matches(self, finding: AgentFinding) -> bool:
        if finding.finding_type != self.finding_type:
            return False

        if self.asset_pattern:
            asset = finding.asset_path or ""
            if not re.search(self.asset_pattern, asset, re.IGNORECASE):
                return False

        if self.must_contain:
            haystack = " ".join(
                [
                    finding.title or "",
                    finding.description or "",
                    finding.asset_path or "",
                    str(finding.raw_data or {}),
                ]
            ).lower()
            if not all(token.lower() in haystack for token in self.must_contain):
                return False

        return True


@dataclass
class CaseScore:
    """The result of comparing one fixture's expectations to what was found."""

    case_name: str
    agent_type: str
    category: Optional[str] = None
    expected_count: int = 0
    detected_count: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    severity_matches: int = 0
    duration_ms: int = 0
    missed: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    error: Optional[str] = None
    status: str = "passed"

    @property
    def precision(self) -> float:
        denominator = self.true_positives + self.false_positives
        # An agent that reported nothing on a fixture containing nothing is
        # perfectly precise. Returning 0.0 for an empty denominator would
        # penalize exactly the correct behaviour on a clean-system fixture.
        return self.true_positives / denominator if denominator else 1.0

    @property
    def recall(self) -> float:
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else 1.0

    @property
    def severity_accuracy(self) -> float:
        return self.severity_matches / self.true_positives if self.true_positives else 1.0

    def to_dict(self) -> dict[str, object]:
        return {
            "case": self.case_name,
            "agent_type": self.agent_type,
            "category": self.category,
            "status": self.status,
            "expected": self.expected_count,
            "detected": self.detected_count,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "severity_accuracy": round(self.severity_accuracy, 4),
            "duration_ms": self.duration_ms,
            "missed": self.missed,
            "unexpected": self.unexpected,
            "error": self.error,
        }


@dataclass
class SuiteScore:
    """Aggregated results across every case in a suite."""

    suite: str
    cases: list[CaseScore] = field(default_factory=list)
    duration_ms: int = 0

    @property
    def total_cases(self) -> int:
        return len(self.cases)

    @property
    def passed_cases(self) -> int:
        return sum(1 for case in self.cases if case.status == "passed")

    @property
    def failed_cases(self) -> int:
        return sum(1 for case in self.cases if case.status == "failed")

    @property
    def errored_cases(self) -> int:
        return sum(1 for case in self.cases if case.status == "errored")

    def _totals(self) -> tuple[int, int, int, int]:
        true_positives = sum(case.true_positives for case in self.cases)
        false_positives = sum(case.false_positives for case in self.cases)
        false_negatives = sum(case.false_negatives for case in self.cases)
        severity_matches = sum(case.severity_matches for case in self.cases)
        return true_positives, false_positives, false_negatives, severity_matches

    @property
    def precision(self) -> float:
        """
        Micro-averaged precision.

        Micro rather than macro: averaging per-case rates would give a fixture
        containing one expected finding the same weight as one containing
        twelve, so a suite could be gamed — or accidentally skewed — by adding
        trivial cases.
        """
        true_positives, false_positives, _, _ = self._totals()
        denominator = true_positives + false_positives
        return true_positives / denominator if denominator else 1.0

    @property
    def recall(self) -> float:
        true_positives, _, false_negatives, _ = self._totals()
        denominator = true_positives + false_negatives
        return true_positives / denominator if denominator else 1.0

    @property
    def f1_score(self) -> float:
        precision, recall = self.precision, self.recall
        return (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )

    @property
    def severity_accuracy(self) -> float:
        true_positives, _, _, severity_matches = self._totals()
        return severity_matches / true_positives if true_positives else 1.0

    @property
    def overall_score(self) -> float:
        """
        A single figure for trend tracking, weighted toward not missing things.

        Recall carries the most weight because a missed detection is a
        compromise nobody hears about, while a false positive is visible the
        moment it appears. Severity accuracy is included because severity
        decides which role may authorize the remediation — an under-rated
        critical finding routes an urgent fix to someone who cannot approve it.
        """
        return round(
            0.45 * self.recall
            + 0.35 * self.precision
            + 0.20 * self.severity_accuracy,
            6,
        )

    @property
    def p95_case_duration_ms(self) -> int:
        """
        The slow tail of case durations.

        Reported alongside correctness because an agent that becomes accurate
        by taking four minutes per scan has not improved: the supervisor's task
        timeout will cut it off in production, turning a latency regression
        into a silent detection regression.
        """
        if not self.cases:
            return 0
        durations = sorted(case.duration_ms for case in self.cases)
        index = max(0, int(round(0.95 * (len(durations) - 1))))
        return durations[index]

    def to_dict(self) -> dict[str, object]:
        return {
            "suite": self.suite,
            "total_cases": self.total_cases,
            "passed": self.passed_cases,
            "failed": self.failed_cases,
            "errored": self.errored_cases,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "severity_accuracy": round(self.severity_accuracy, 4),
            "overall_score": self.overall_score,
            "duration_ms": self.duration_ms,
            "p95_case_duration_ms": self.p95_case_duration_ms,
            "cases": [case.to_dict() for case in self.cases],
        }


def severity_distance(expected: str, actual: str) -> int:
    """
    How many bands apart two severities are.

    An unknown severity is treated as maximally distant rather than as a
    mismatch of one step: a severity the system does not recognize cannot be
    routed correctly by the approval gate either.
    """
    left = _SEVERITY_RANK.get((expected or "").lower())
    right = _SEVERITY_RANK.get((actual or "").lower())
    if left is None or right is None:
        return len(_SEVERITY_ORDER)
    return abs(left - right)


def score_case(
    case_name: str,
    agent_type: str,
    expectations: Sequence[ExpectedFinding],
    findings: Iterable[AgentFinding],
    duration_ms: int = 0,
    category: Optional[str] = None,
    allow_extra_findings: bool = False,
) -> CaseScore:
    """
    Compare what an agent found against what the fixture contains.

    Each expectation consumes at most one finding, and each finding satisfies
    at most one expectation. Without that, one detection could satisfy several
    expectations at once and a suite would report full recall while the agent
    had found a single thing.
    """
    produced = list(findings)
    score = CaseScore(
        case_name=case_name,
        agent_type=agent_type,
        category=category,
        expected_count=len(expectations),
        detected_count=len(produced),
        duration_ms=duration_ms,
    )

    unmatched = list(produced)
    severity_failed_hard = False

    for expectation in expectations:
        match: Optional[AgentFinding] = None
        for candidate in unmatched:
            if expectation.matches(candidate):
                match = candidate
                break

        if match is None:
            score.false_negatives += 1
            score.missed.append(expectation.describe())
            continue

        unmatched.remove(match)
        score.true_positives += 1

        if severity_distance(expectation.severity, match.severity) == 0:
            score.severity_matches += 1
        elif expectation.severity_is_critical_to_case:
            severity_failed_hard = True
            score.missed.append(
                f"{expectation.describe()}: severity {match.severity!r}, "
                f"expected {expectation.severity!r}"
            )

    # Findings a fixture does not account for are false positives — unless the
    # fixture explicitly permits them. Some scanners legitimately report
    # environmental observations alongside the seeded condition, and forcing
    # those into the expectation list would make the fixture a transcript of
    # the current implementation rather than a statement of what it should find.
    if not allow_extra_findings:
        score.false_positives = len(unmatched)
        score.unexpected = [
            f"{finding.finding_type}: {finding.title}" for finding in unmatched[:10]
        ]

    if score.error:
        score.status = "errored"
    elif score.false_negatives or severity_failed_hard or score.false_positives:
        score.status = "failed"
    else:
        score.status = "passed"

    return score

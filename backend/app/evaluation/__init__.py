"""
AI-ESO Agent Evaluation Suite.

Detection agents fail quietly. A scanner that stops recognizing a persistence
technique after a Windows update still returns successfully, still reports zero
findings, and still looks healthy on every dashboard — the absence of an alert
is indistinguishable from safety. Nothing else in the platform can tell those
apart, which is what this layer is for.

The method is deliberately unglamorous: run the production agents against
synthetic hosts whose contents are known exactly, and compare what came back
to the answer key. Precision and recall are reported separately because they
fail in opposite directions — an agent that reports everything has perfect
recall and is useless — and severity accuracy is reported alongside them
because severity decides which role may authorize the remediation.

The suite is read-only. It exercises detection, never remediation: an
evaluation capable of changing host state would be a route around the
workflow's approval gate.
"""

from app.evaluation.cases import (
    EvaluationCase,
    get_suite,
    list_suites,
    register_suite,
)
from app.evaluation.fixtures import FixtureWindowsAPI, HostFixture
from app.evaluation.harness import AgentEvaluationHarness
from app.evaluation.scoring import (
    CaseScore,
    ExpectedFinding,
    SuiteScore,
    score_case,
    severity_distance,
)

__all__ = [
    "EvaluationCase",
    "get_suite",
    "list_suites",
    "register_suite",
    "FixtureWindowsAPI",
    "HostFixture",
    "AgentEvaluationHarness",
    "CaseScore",
    "ExpectedFinding",
    "SuiteScore",
    "score_case",
    "severity_distance",
]

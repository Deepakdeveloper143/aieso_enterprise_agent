"""
AI-ESO Compliance Agent.

Assesses endpoint configuration against published baselines and produces the
evidence an auditor actually asks for.

Three properties shape the design:

*Controls are pure functions over a single collected snapshot.* Host state is
gathered once per assessment, then every control is evaluated against it. That
makes controls testable without a Windows host and keeps the assessment
internally consistent — a snapshot cannot show the firewall enabled for one
control and disabled for the next.

*A control that cannot be evaluated is `not_assessed`, never a failure.* Absent
telemetry is not evidence of a misconfiguration. Reporting it as one both
manufactures findings and trains people to dismiss the real failures beside
them as collector noise.

*Framework mappings are offered as a starting point, not a certification.* One
control maps to several frameworks because the underlying technical requirement
is usually identical across them. `describe_coverage` states the limits in the
output itself: these checks are technical endpoint configuration only, and most
of any published framework covers governance and process that no endpoint agent
can observe.
"""

from app.agents.compliance.agent import ComplianceAgent
from app.agents.compliance.baseline import (
    BASELINE,
    BASELINE_BY_ID,
    controls_for,
    describe_coverage,
    supported_frameworks,
)
from app.agents.compliance.controls import (
    Control,
    ControlResult,
    ControlStatus,
    Framework,
    FrameworkMapping,
)

__all__ = [
    "ComplianceAgent",
    "BASELINE",
    "BASELINE_BY_ID",
    "controls_for",
    "describe_coverage",
    "supported_frameworks",
    "Control",
    "ControlResult",
    "ControlStatus",
    "Framework",
    "FrameworkMapping",
]

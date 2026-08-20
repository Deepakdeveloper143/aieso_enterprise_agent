from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

from app.agents.reporting.renderers import supported_formats
from app.agents.reporting.service import REPORT_TYPES
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A report nobody has generated in this long is not being read. Deliberately
# generous: monthly reporting is common, so a shorter window would fire on a
# perfectly healthy cadence.
_STALE_REPORTING_DAYS = 90


class ReportingAgent(BaseAgent):
    """
    Reports on the reporting.

    Generating a report is not agent work — it is a request/response operation
    the API serves directly through `ReportingService`, because a caller who
    asked for a report wants the document, not a job identifier to poll.

    What an agent can usefully contribute is the thing invisible from inside any
    single request: whether reporting is happening at all. An organization with
    a compliance obligation and no report generated in three months has a
    finding, and nothing else in the platform is positioned to notice it.

    Payload:
      payload["reports"]     — existing report records, as dicts
      payload["obligations"] — report types this organization is expected to run
    """

    agent_type = "reporting"
    version = "1.0.0"
    capabilities = [
        "executive_reporting",
        "compliance_reporting",
        "threat_reporting",
        "remediation_reporting",
        "multi_format_export",
        "reporting_cadence_audit",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        # Accepted for signature parity with the scanning agents — the
        # supervisor and evaluation harness construct every agent identically —
        # but unused, because this agent does not read the host.
        self._windows_api = windows_api

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        obligations = [
            str(item)
            for item in (task.payload.get("obligations") or ())
            if str(item) in REPORT_TYPES
        ]
        if not obligations:
            logger.info(
                "ReportingAgent: no reporting obligations declared; nothing to audit."
            )
            return

        reports = self._parse(task.payload.get("reports"))
        now = datetime.now(timezone.utc)

        latest: dict[str, datetime] = {}
        for report in reports:
            report_type = str(report.get("report_type") or "")
            generated = self._parse_timestamp(report.get("created_at"))
            if not report_type or generated is None:
                continue
            if report_type not in latest or generated > latest[report_type]:
                latest[report_type] = generated

        for obligation in obligations:
            last = latest.get(obligation)
            if last is None:
                yield self._never_generated(obligation)
                continue
            age_days = (now - last).days
            if age_days > _STALE_REPORTING_DAYS:
                yield self._stale(obligation, last, age_days)

    # ------------------------------------------------------------------

    @staticmethod
    def _never_generated(report_type: str) -> AgentFinding:
        label = report_type.replace("_", " ")
        return AgentFinding(
            finding_type="compliance_gap",
            severity="medium",
            title=f"No {label} report has ever been generated",
            description=(
                f"This organization has declared a {label} reporting obligation, "
                f"but no such report exists.\n\n"
                "Most compliance regimes require evidence that security posture is "
                "reviewed on a cadence. An unproduced report is an audit finding "
                "regardless of how well the underlying controls actually perform."
            ),
            raw_data={"report_type": report_type, "last_generated": None},
            asset_path=f"Reporting\\{report_type}",
            confidence_score=1.0,
            tags=["reporting", "governance", "cadence"],
        )

    @staticmethod
    def _stale(report_type: str, last: datetime, age_days: int) -> AgentFinding:
        label = report_type.replace("_", " ")
        return AgentFinding(
            finding_type="compliance_gap",
            severity="low",
            title=f"{label.capitalize()} reporting has lapsed",
            description=(
                f"The most recent {label} report was generated on "
                f"{last.date().isoformat()}, {age_days} days ago.\n\n"
                "Reporting tends to lapse quietly — nothing fails, it simply stops "
                "being produced, and the gap is discovered during an audit rather "
                "than before one."
            ),
            raw_data={
                "report_type": report_type,
                "last_generated": last.isoformat(),
                "age_days": age_days,
            },
            asset_path=f"Reporting\\{report_type}",
            confidence_score=1.0,
            tags=["reporting", "governance", "cadence"],
        )

    @staticmethod
    def _parse(raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, (list, tuple)):
            return []
        return [item for item in raw if isinstance(item, dict)]

    @staticmethod
    def _parse_timestamp(value: Any) -> Optional[datetime]:
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    async def health_check(self) -> dict[str, Any]:
        formats = supported_formats()
        return {
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "reads_host": False,
            "report_types": list(REPORT_TYPES),
            "formats": [f["format"] for f in formats if f["supported"]],
            # Published rather than hidden, so a console can grey out PDF with
            # an explanation instead of offering it and failing.
            "unsupported_formats": [
                {"format": f["format"], "reason": f["reason"]}
                for f in formats
                if not f["supported"]
            ],
            "metrics": self._metrics.to_dict(),
        }

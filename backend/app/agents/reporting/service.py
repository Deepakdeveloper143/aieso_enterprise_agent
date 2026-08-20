from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.reporting.renderers import (
    ReportDocument,
    ReportFormat,
    Section,
    render,
)
from app.core.llm import LLMClient, LLMError
from app.exceptions import AIESOBaseError
from app.models.audit import Report
from app.models.device import Device
from app.models.finding import Finding
from app.models.organization import Organization
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, WorkflowState

logger = logging.getLogger(__name__)

_SEVERITIES = ("critical", "high", "medium", "low", "informational")

# Report types this service knows how to build. An unknown type is refused
# rather than producing an empty document — a report with no content reads as
# "nothing is wrong" rather than "nothing was collected".
REPORT_TYPES: tuple[str, ...] = (
    "executive_summary",
    "security",
    "compliance",
    "remediation",
    "endpoint_health",
    "threat",
)


class ReportError(AIESOBaseError):
    def __init__(self, message: str, code: str = "REPORT_ERROR") -> None:
        super().__init__(message, code=code)


class ReportingService:
    """
    Builds reports from what the platform recorded.

    Every figure in a report is computed with a query. The language model is
    given those figures and asked to write the narrative around them — it is
    never asked what the numbers are.

    That separation is the whole design. A model asked to summarize a security
    posture will produce plausible counts, and a plausible count in an
    executive report is worse than no report: it is wrong in a format that
    invites being forwarded to a board. So the arithmetic is deterministic and
    auditable, the prose is generated, and the document states which is which.

    A model failure degrades to a computed summary rather than failing the
    report.
    """

    def __init__(self, db: AsyncSession, llm: Optional[LLMClient] = None) -> None:
        self._db = db
        self._llm = llm

    # ------------------------------------------------------------------

    async def generate(
        self,
        organization_id: uuid.UUID,
        report_type: str = "executive_summary",
        days: int = 30,
        generated_by: Optional[uuid.UUID] = None,
        use_llm: bool = True,
    ) -> tuple[ReportDocument, Report]:
        """Build a report and persist its record."""
        if report_type not in REPORT_TYPES:
            raise ReportError(
                f"Unknown report type {report_type!r}. Available: {', '.join(REPORT_TYPES)}",
                code="UNKNOWN_REPORT_TYPE",
            )

        organization = (
            await self._db.execute(
                select(Organization).where(Organization.id == organization_id)
            )
        ).scalar_one_or_none()
        if organization is None:
            raise ReportError("Organization not found.", code="ORG_NOT_FOUND")

        period_end = datetime.now(timezone.utc)
        period_start = period_end - timedelta(days=max(1, min(400, days)))

        builder = {
            "executive_summary": self._build_executive,
            "security": self._build_security,
            "compliance": self._build_compliance,
            "remediation": self._build_remediation,
            "endpoint_health": self._build_endpoint_health,
            "threat": self._build_threat,
        }[report_type]

        document = await builder(organization, period_start, period_end)

        if use_llm and self._llm is not None:
            await self._add_narrative(document)

        record = Report(
            organization_id=organization_id,
            report_type=report_type,
            title=document.title,
            period_start=period_start.isoformat(),
            period_end=period_end.isoformat(),
            summary=document.summary[:8000] if document.summary else None,
            content=document.to_dict(),
            status="completed",
            generated_by=generated_by,
            model_used=document.model_used,
        )
        self._db.add(record)
        await self._db.flush()

        logger.info(
            "Generated %s report for organization %s covering %d day(s).",
            report_type,
            organization_id,
            days,
        )
        return document, record

    def render(self, document: ReportDocument, output_format: str) -> str:
        return render(document, output_format)

    def render_bytes(self, document: ReportDocument, output_format: str) -> bytes:
        """
        Render any format as bytes, text formats included.

        One entry point for anything writing a file or an HTTP body, so a
        caller does not have to know which formats happen to be binary.
        """
        from app.agents.reporting.renderers import render_bytes as _render_bytes

        return _render_bytes(document, output_format)

    # ------------------------------------------------------------------
    # Collection
    # ------------------------------------------------------------------

    async def _severity_counts(
        self, organization_id: uuid.UUID, since: datetime, until: datetime
    ) -> dict[str, int]:
        rows = (
            await self._db.execute(
                select(Finding.severity, func.count(Finding.id))
                .where(
                    Finding.organization_id == organization_id,
                    Finding.created_at >= since,
                    Finding.created_at < until,
                )
                .group_by(Finding.severity)
            )
        ).all()
        counts = {severity: 0 for severity in _SEVERITIES}
        for severity, count in rows:
            if severity in counts:
                counts[severity] = int(count)
        return counts

    async def _open_by_status(
        self, organization_id: uuid.UUID
    ) -> dict[str, int]:
        rows = (
            await self._db.execute(
                select(Finding.remediation_status, func.count(Finding.id))
                .where(Finding.organization_id == organization_id)
                .group_by(Finding.remediation_status)
            )
        ).all()
        return {str(status): int(count) for status, count in rows}

    async def _top_findings(
        self, organization_id: uuid.UUID, since: datetime, limit: int = 15
    ) -> list[Finding]:
        return list(
            (
                await self._db.execute(
                    select(Finding)
                    .where(
                        Finding.organization_id == organization_id,
                        Finding.created_at >= since,
                        Finding.remediation_status.notin_(
                            ("resolved", "suppressed", "false_positive")
                        ),
                    )
                    .order_by(Finding.risk_score.desc(), Finding.created_at.desc())
                    .limit(limit)
                )
            ).scalars()
        )

    # ------------------------------------------------------------------
    # Builders
    # ------------------------------------------------------------------

    def _document(
        self,
        organization: Organization,
        title: str,
        report_type: str,
        start: datetime,
        end: datetime,
    ) -> ReportDocument:
        return ReportDocument(
            title=title,
            report_type=report_type,
            organization=organization.name,
            period_start=start,
            period_end=end,
        )

    async def _build_executive(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization,
            f"Security Posture — {organization.name}",
            "executive_summary",
            start,
            end,
        )

        counts = await self._severity_counts(organization.id, start, end)
        statuses = await self._open_by_status(organization.id)
        devices = int(
            (
                await self._db.execute(
                    select(func.count(Device.id)).where(
                        Device.organization_id == organization.id
                    )
                )
            ).scalar_one()
            or 0
        )
        pending = int(
            (
                await self._db.execute(
                    select(func.count(ApprovalRequest.id)).where(
                        ApprovalRequest.organization_id == organization.id,
                        ApprovalRequest.status == "pending",
                    )
                )
            ).scalar_one()
            or 0
        )
        resolved = statuses.get("resolved", 0)

        document.sections.append(
            Section(
                title="Position",
                narrative=(
                    "Counts cover findings first seen in this period. Devices and "
                    "pending decisions are current at the time of generation."
                ),
                metrics={
                    "critical_findings": counts["critical"],
                    "high_findings": counts["high"],
                    "managed_devices": devices,
                    "awaiting_decision": pending,
                    "resolved_to_date": resolved,
                },
            )
        )

        top = await self._top_findings(organization.id, start, limit=10)
        document.sections.append(
            Section(
                title="Highest-risk open findings",
                narrative=(
                    "Ordered by computed risk score, which folds severity together "
                    "with detection confidence."
                    if top
                    else "No open findings above the reporting threshold."
                ),
                columns=("Risk", "Severity", "Finding", "Asset", "Status"),
                rows=[
                    (
                        round(finding.risk_score, 1),
                        finding.severity,
                        finding.title[:110],
                        (finding.asset_path or "—")[:70],
                        finding.remediation_status,
                    )
                    for finding in top
                ],
            )
        )

        if pending:
            document.caveats.append(
                f"{pending} remediation(s) are awaiting a human decision and have "
                f"not been applied. AI-ESO does not change an endpoint without one."
            )
        document.caveats.append(
            "Covers endpoints enrolled in AI-ESO only. Unmanaged devices are "
            "outside its visibility and are not represented in these figures."
        )
        return document

    async def _build_security(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization, "Security Findings Report", "security", start, end
        )

        counts = await self._severity_counts(organization.id, start, end)
        document.sections.append(
            Section(title="Findings by severity", metrics=dict(counts))
        )

        by_type = (
            await self._db.execute(
                select(Finding.finding_type, func.count(Finding.id))
                .where(
                    Finding.organization_id == organization.id,
                    Finding.created_at >= start,
                )
                .group_by(Finding.finding_type)
                .order_by(func.count(Finding.id).desc())
            )
        ).all()
        document.sections.append(
            Section(
                title="Findings by category",
                columns=("Category", "Count"),
                rows=[(str(name), int(count)) for name, count in by_type],
            )
        )

        top = await self._top_findings(organization.id, start, limit=25)
        document.sections.append(
            Section(
                title="Open findings",
                columns=("Risk", "Severity", "Type", "Finding", "Asset", "First seen"),
                rows=[
                    (
                        round(finding.risk_score, 1),
                        finding.severity,
                        finding.finding_type,
                        finding.title[:100],
                        (finding.asset_path or "—")[:60],
                        finding.created_at.date().isoformat() if finding.created_at else "—",
                    )
                    for finding in top
                ],
            )
        )
        return document

    async def _build_compliance(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization, "Compliance Assessment", "compliance", start, end
        )

        gaps = list(
            (
                await self._db.execute(
                    select(Finding)
                    .where(
                        Finding.organization_id == organization.id,
                        Finding.finding_type == "compliance_gap",
                        Finding.remediation_status.notin_(("resolved", "suppressed")),
                    )
                    .order_by(Finding.severity, Finding.title)
                    .limit(200)
                )
            ).scalars()
        )

        # Evidence gaps are separated from failures throughout. "We could not
        # determine this" and "this is wrong" are different conclusions, and an
        # assessment that merges them either overstates compliance or invents
        # failures from missing telemetry.
        failures = [f for f in gaps if not (f.raw_data or {}).get("is_evidence_gap")]
        evidence_gaps = [f for f in gaps if (f.raw_data or {}).get("is_evidence_gap")]

        document.sections.append(
            Section(
                title="Control status",
                metrics={
                    "controls_failing": len(failures),
                    "evidence_gaps": len(evidence_gaps),
                },
                narrative=(
                    "A failing control was observed not to meet its requirement. "
                    "An evidence gap means the required host state could not be "
                    "collected — the control may well be satisfied, but AI-ESO "
                    "cannot attest to it."
                ),
            )
        )

        document.sections.append(
            Section(
                title="Failing controls",
                columns=("Severity", "Control", "Frameworks"),
                rows=[
                    (
                        finding.severity,
                        finding.title[:110],
                        ", ".join((finding.raw_data or {}).get("frameworks", []))[:90],
                    )
                    for finding in failures
                ],
            )
        )

        if evidence_gaps:
            document.sections.append(
                Section(
                    title="Evidence gaps",
                    columns=("Control", "Reason"),
                    rows=[
                        (
                            finding.title[:110],
                            ((finding.raw_data or {}).get("result", {}) or {}).get(
                                "reason", "—"
                            )[:120],
                        )
                        for finding in evidence_gaps
                    ],
                )
            )

        document.caveats.append(
            "Technical endpoint configuration only. Most clauses in any published "
            "framework cover governance and process that cannot be observed from "
            "an endpoint; this report is evidence toward an assessment, not an "
            "assessment."
        )
        document.caveats.append(
            "Framework mappings are a starting point for an assessor. Reasonable "
            "auditors disagree about which clause a technical setting satisfies."
        )
        return document

    async def _build_remediation(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization, "Remediation Activity", "remediation", start, end
        )

        approvals = list(
            (
                await self._db.execute(
                    select(ApprovalRequest)
                    .where(
                        ApprovalRequest.organization_id == organization.id,
                        ApprovalRequest.created_at >= start,
                    )
                    .order_by(ApprovalRequest.created_at.desc())
                    .limit(200)
                )
            ).scalars()
        )
        by_status: dict[str, int] = {}
        for approval in approvals:
            by_status[approval.status] = by_status.get(approval.status, 0) + 1

        document.sections.append(
            Section(
                title="Decisions",
                metrics=by_status
                or {"no_approval_requests": 0},
                narrative=(
                    "Every endpoint change AI-ESO applies passes through one of "
                    "these decisions. Nothing is applied without an approval."
                ),
            )
        )
        document.sections.append(
            Section(
                title="Approval requests",
                columns=("Raised", "Risk", "Status", "Action", "Decided"),
                rows=[
                    (
                        approval.created_at.date().isoformat() if approval.created_at else "—",
                        approval.risk_level,
                        approval.status,
                        approval.action_summary[:90],
                        approval.decided_at.date().isoformat() if approval.decided_at else "—",
                    )
                    for approval in approvals[:60]
                ],
            )
        )

        stalled = [a for a in approvals if a.status == "pending"]
        if stalled:
            document.caveats.append(
                f"{len(stalled)} request(s) are still awaiting a decision. The "
                f"underlying conditions remain present on their endpoints."
            )
        return document

    async def _build_endpoint_health(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization, "Endpoint Health", "endpoint_health", start, end
        )

        devices = list(
            (
                await self._db.execute(
                    select(Device)
                    .where(Device.organization_id == organization.id)
                    .order_by(Device.risk_score.desc())
                    .limit(200)
                )
            ).scalars()
        )
        isolated = sum(1 for device in devices if device.is_isolated)
        offline = sum(1 for device in devices if device.agent_status == "offline")

        document.sections.append(
            Section(
                title="Fleet",
                metrics={
                    "devices": len(devices),
                    "offline": offline,
                    "isolated": isolated,
                    "average_risk": (
                        round(sum(d.risk_score for d in devices) / len(devices), 1)
                        if devices
                        else 0
                    ),
                },
            )
        )
        document.sections.append(
            Section(
                title="Devices by risk",
                columns=("Host", "Status", "Risk", "Agent", "Last seen"),
                rows=[
                    (
                        device.hostname,
                        "isolated" if device.is_isolated else device.agent_status,
                        round(device.risk_score, 1),
                        device.agent_version or "—",
                        device.last_seen_at.date().isoformat()
                        if device.last_seen_at
                        else "never",
                    )
                    for device in devices[:80]
                ],
            )
        )

        if offline:
            document.caveats.append(
                f"{offline} device(s) have not reported recently. Their figures are "
                f"the last known values and may not reflect current state."
            )
        return document

    async def _build_threat(
        self, organization: Organization, start: datetime, end: datetime
    ) -> ReportDocument:
        document = self._document(
            organization, "Threat Report", "threat", start, end
        )

        threats = list(
            (
                await self._db.execute(
                    select(Finding)
                    .where(
                        Finding.organization_id == organization.id,
                        Finding.created_at >= start,
                        Finding.severity.in_(("critical", "high")),
                    )
                    .order_by(Finding.risk_score.desc())
                    .limit(100)
                )
            ).scalars()
        )

        by_technique: dict[str, int] = {}
        for finding in threats:
            if finding.mitre_technique:
                by_technique[finding.mitre_technique] = (
                    by_technique.get(finding.mitre_technique, 0) + 1
                )

        exploited = [
            finding
            for finding in threats
            if "known_exploited" in (finding.tags or [])
        ]

        document.sections.append(
            Section(
                title="Threat activity",
                metrics={
                    "critical_and_high": len(threats),
                    "known_exploited": len(exploited),
                    "distinct_techniques": len(by_technique),
                },
                narrative=(
                    "'Known exploited' means the underlying vulnerability is being "
                    "used against live estates, not merely that it scores highly."
                ),
            )
        )
        document.sections.append(
            Section(
                title="Observed techniques",
                columns=("Technique", "Tactic", "Findings"),
                rows=[
                    (
                        technique,
                        next(
                            (
                                f.mitre_tactic
                                for f in threats
                                if f.mitre_technique == technique and f.mitre_tactic
                            ),
                            "—",
                        ),
                        count,
                    )
                    for technique, count in sorted(
                        by_technique.items(), key=lambda item: item[1], reverse=True
                    )
                ],
            )
        )
        return document

    # ------------------------------------------------------------------
    # Narrative
    # ------------------------------------------------------------------

    async def _add_narrative(self, document: ReportDocument) -> None:
        """
        Ask the model to write prose around the computed figures.

        The figures are passed in and the model is told to use only those. It
        is never asked what the numbers are — a model asked to summarize a
        security posture produces plausible counts, and a plausible count in a
        report headed for a board is worse than no report at all.

        Failure leaves the computed sections intact and the summary empty.
        """
        if self._llm is None:
            return

        facts = {
            "organization": document.organization,
            "period": document.period_label,
            "sections": [
                {
                    "title": section.title,
                    "metrics": section.metrics,
                    "row_count": len(section.rows),
                    "sample_rows": [list(row) for row in section.rows[:5]],
                }
                for section in document.sections
            ],
            "caveats": document.caveats,
        }

        prompt = (
            "Write a short executive summary for this security report — three "
            "paragraphs at most, in plain language for a non-technical reader.\n\n"
            "Use ONLY the figures below. Do not state any number that does not "
            "appear here, do not estimate, and do not infer trends: this is a "
            "single period with no comparison data. If the figures are sparse, "
            "say the period was quiet rather than filling the space.\n\n"
            "REPORT DATA (authoritative; computed, not generated):\n"
            "<<<DATA\n"
            f"{facts}\n"
            "DATA"
        )

        try:
            response = await self._llm.complete(prompt, operation="executive_report")
        except LLMError as exc:
            logger.warning("Report narrative generation failed: %s", exc)
            return
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("Unexpected report narrative failure: %s", exc, exc_info=True)
            return

        content = (response.content or "").strip()
        if not content:
            return

        document.summary = content
        document.ai_generated_summary = True
        document.model_used = response.model
        document.caveats.append(
            "The summary was generated by a language model from the computed "
            "figures. Every number in the tables is derived from recorded data; "
            "the prose is not."
        )

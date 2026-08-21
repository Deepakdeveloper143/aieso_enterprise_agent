from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.permissions import Permission, has_permission
from app.models.finding import AIExplanation, Finding, Recommendation
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest

logger = logging.getLogger(__name__)

# How much a single lookup may return. The assistant summarizes; handing the
# model hundreds of rows costs tokens without improving the answer, and a large
# result is a sign the question needed narrowing rather than more data.
_MAX_ROWS = 25


@dataclass
class Citation:
    source_type: str
    label: str
    source_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {"source_type": self.source_type, "source_id": self.source_id, "label": self.label}


@dataclass
class ToolResult:
    """
    What one lookup produced.

    `data` is what the model is allowed to read; `citations` is what the user is
    shown so a claim can be traced back to a record.
    """

    tool_name: str
    data: Any = None
    citations: list[Citation] = field(default_factory=list)
    succeeded: bool = True
    error: Optional[str] = None
    result_count: int = 0
    latency_ms: int = 0
    arguments: dict[str, Any] = field(default_factory=dict)

    @property
    def is_empty(self) -> bool:
        return self.result_count == 0


class ToolDenied(Exception):
    """The caller's role does not carry the permission this tool requires."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    permission: Permission
    handler: Callable[..., Awaitable[ToolResult]]


class SecurityToolbox:
    """
    The only way the assistant reaches data.

    Every tool is allowlisted by name, scoped to the caller's organization, and
    gated on the caller's permissions. There is deliberately no tool that
    deletes, executes, or accepts raw SQL — the model proposes nothing it could
    then carry out, so a prompt that talks the model into "running" something
    has nothing to reach.

    Exactly one tool writes: `propose_investigation` creates an investigation
    in its *planned* state. No agent is dispatched, nothing is scanned, and the
    playbook is chosen by keyword matching in `intent.py` rather than by the
    model — so a prompt cannot steer which agents would run. Starting it
    remains a separate, explicit act by a person.

    Organization scope comes from the authenticated token, never from an
    argument, so a crafted question cannot widen it.
    """

    def __init__(self, db: AsyncSession, user: CurrentUser) -> None:
        self._db = db
        self._user = user

    # ------------------------------------------------------------------
    # Registry
    # ------------------------------------------------------------------

    def specs(self) -> dict[str, ToolSpec]:
        return {
            spec.name: spec
            for spec in (
                ToolSpec(
                    "security_posture",
                    "Counts of open findings by severity, plus the pending approval backlog.",
                    Permission.FINDING_READ,
                    self._security_posture,
                ),
                ToolSpec(
                    "list_findings",
                    "Open findings, most severe first, optionally filtered by severity or type.",
                    Permission.FINDING_READ,
                    self._list_findings,
                ),
                ToolSpec(
                    "get_finding",
                    "One finding with its stored AI explanation and recommendation.",
                    Permission.FINDING_READ,
                    self._get_finding,
                ),
                ToolSpec(
                    "list_pending_approvals",
                    "Remediation decisions currently awaiting a human.",
                    Permission.APPROVAL_READ,
                    self._list_pending_approvals,
                ),
                ToolSpec(
                    "recent_scans",
                    "The most recent scans and what each produced.",
                    Permission.SCAN_READ,
                    self._recent_scans,
                ),
                ToolSpec(
                    "secure_share_summary",
                    (
                        "Quantum-safe secure file shares: counts, the caller's own "
                        "shares (sent and received) with status and expiry, and recent "
                        "blocked/denied attempts with their reason. Metadata only — no "
                        "keys, secrets, or file contents."
                    ),
                    Permission.FINDING_READ,
                    self._secure_share_summary,
                ),
                ToolSpec(
                    "propose_investigation",
                    (
                        "Plan a multi-agent investigation and return the agents it "
                        "would run. Does not start it."
                    ),
                    # scan:run, not finding:read. Planning an investigation is
                    # the first half of asking the estate to be scanned, and it
                    # should need the same authority as the second half.
                    Permission.SCAN_RUN,
                    self._propose_investigation,
                ),
            )
        }

    def available(self) -> list[ToolSpec]:
        """Tools this caller's role may use."""
        return [
            spec
            for spec in self.specs().values()
            if has_permission(self._user.role, spec.permission)
        ]

    async def run(self, name: str, **arguments: Any) -> ToolResult:
        spec = self.specs().get(name)
        if spec is None:
            # Unreachable from user input — the router only emits known names —
            # but a typo in a new intent must fail loudly rather than silently
            # answering with no data.
            raise KeyError(f"Unknown tool: {name}")

        if not has_permission(self._user.role, spec.permission):
            raise ToolDenied(
                f"Role '{self._user.role}' lacks {spec.permission.value} for {name}"
            )

        started = time.monotonic()
        try:
            result = await spec.handler(**arguments)
        except Exception as exc:
            logger.error("Assistant tool '%s' failed: %s", name, exc, exc_info=True)
            return ToolResult(
                tool_name=name,
                succeeded=False,
                error=str(exc)[:500],
                latency_ms=int((time.monotonic() - started) * 1000),
                arguments=arguments,
            )

        result.latency_ms = int((time.monotonic() - started) * 1000)
        result.arguments = arguments
        return result

    # ------------------------------------------------------------------
    # Tools
    # ------------------------------------------------------------------

    @property
    def _org(self) -> uuid.UUID:
        return self._user.organization_id

    async def _security_posture(self) -> ToolResult:
        severity_rows = await self._db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(
                Finding.organization_id == self._org,
                Finding.remediation_status.notin_(["resolved", "false_positive", "suppressed"]),
            )
            .group_by(Finding.severity)
        )
        by_severity = {severity: count for severity, count in severity_rows.all()}

        pending = await self._db.scalar(
            select(func.count(ApprovalRequest.id)).where(
                ApprovalRequest.organization_id == self._org,
                ApprovalRequest.status == "pending",
            )
        )
        total = sum(by_severity.values())

        return ToolResult(
            tool_name="security_posture",
            data={
                "open_findings_by_severity": by_severity,
                "open_findings_total": total,
                "pending_approvals": pending or 0,
            },
            citations=[Citation("posture", f"{total} open finding(s) in this organization")],
            result_count=total,
        )

    async def _secure_share_summary(self) -> ToolResult:
        """
        Safe Secure Share metadata for the Copilot to explain.

        Org-wide counts plus the caller's own shares and recent blocked
        attempts with their reason — enough to answer "who received my file",
        "when does it expire", and "why was it blocked". No key, secret, share
        code, or file content is ever included.
        """
        from app.models.secure_share import SecureShare, SecureShareEvent
        from app.services import secure_share as ss_domain
        from app.services.secure_share_service import secure_share_metrics

        from app.services import malware as _malware

        metrics = await secure_share_metrics(self._db, self._org)
        # Scanner health so the Copilot can answer "is ClamAV available" and
        # "was my file scanned" truthfully. Safe fields only — no host/port.
        scanner = await _malware.get_malware_scanner().health_check()
        scanner_safe = {
            "provider": scanner.get("provider"),
            "available": scanner.get("available", False),
            "status": scanner.get("status"),
            "version": scanner.get("version"),
        }
        sent = (await self._db.scalars(
            select(SecureShare).where(
                SecureShare.organization_id == self._org,
                SecureShare.created_by == self._user.id,
            ).order_by(SecureShare.created_at.desc()).limit(10)
        )).all()
        received = (await self._db.scalars(
            select(SecureShare).where(
                SecureShare.organization_id == self._org,
                (SecureShare.recipient_user_id == self._user.id)
                | (SecureShare.recipient_email == self._user.email.lower()),
            ).order_by(SecureShare.created_at.desc()).limit(10)
        )).all()
        blocked = (await self._db.scalars(
            select(SecureShareEvent).where(
                SecureShareEvent.organization_id == self._org,
                SecureShareEvent.event_type.in_(["denied", "integrity_failure", "malware_detected"]),
            ).order_by(SecureShareEvent.created_at.desc()).limit(10)
        )).all()

        def _row(s: SecureShare) -> dict[str, Any]:
            return {
                "reference": s.share_reference,
                "recipient": s.recipient_email,
                "status": ss_domain.effective_status(s),
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
                "downloads": f"{s.downloads_used}/{s.max_downloads}",
            }

        return ToolResult(
            tool_name="secure_share_summary",
            data={
                "metrics": metrics,
                "malware_scanner": scanner_safe,
                "my_shares_sent": [_row(s) for s in sent],
                "my_shares_received": [_row(s) for s in received],
                "recent_blocked": [
                    {
                        "event": e.event_type,
                        "reason": e.detail,
                        "when": e.created_at.isoformat() if e.created_at else None,
                    }
                    for e in blocked
                ],
            },
            citations=[
                Citation("secure_share", f"{metrics['total_shares']} secure share(s), {metrics['active_shares']} active")
            ],
            result_count=metrics["total_shares"],
        )

    async def _list_findings(
        self,
        severity: Optional[str] = None,
        finding_type: Optional[str] = None,
        limit: int = 10,
    ) -> ToolResult:
        query = select(Finding).where(
            Finding.organization_id == self._org,
            Finding.remediation_status.notin_(["resolved", "false_positive", "suppressed"]),
        )
        if severity:
            query = query.where(Finding.severity == severity)
        if finding_type:
            query = query.where(Finding.finding_type == finding_type)

        query = query.order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc())
        rows = (await self._db.scalars(query.limit(min(limit, _MAX_ROWS)))).all()

        return ToolResult(
            tool_name="list_findings",
            data=[self._finding_summary(f) for f in rows],
            citations=[
                Citation("finding", f"{f.severity.upper()}: {f.title}", str(f.id)) for f in rows
            ],
            result_count=len(rows),
        )

    async def _get_finding(self, finding_id: str) -> ToolResult:
        try:
            parsed = uuid.UUID(str(finding_id))
        except (ValueError, AttributeError, TypeError):
            return ToolResult(
                tool_name="get_finding",
                succeeded=False,
                error="Not a valid finding id.",
            )

        finding = await self._db.scalar(
            select(Finding).where(
                Finding.id == parsed,
                # Scoped in the query rather than checked afterwards, so a
                # finding from another tenant is indistinguishable from one that
                # does not exist.
                Finding.organization_id == self._org,
            )
        )
        if finding is None:
            return ToolResult(
                tool_name="get_finding", succeeded=True, data=None, result_count=0
            )

        explanation = await self._db.scalar(
            select(AIExplanation).where(AIExplanation.finding_id == finding.id)
        )
        recommendation = await self._db.scalar(
            select(Recommendation).where(Recommendation.finding_id == finding.id)
        )

        data = self._finding_summary(finding)
        data["description"] = finding.description
        if explanation:
            data["analysis"] = {
                "explanation": explanation.explanation,
                "root_cause": explanation.root_cause,
                "attack_chain": explanation.attack_chain,
                "business_impact": explanation.business_impact,
            }
        if recommendation:
            data["recommendation"] = {
                "summary": recommendation.summary,
                "steps": recommendation.steps or [],
                "rollback_plan": recommendation.rollback_plan,
            }

        return ToolResult(
            tool_name="get_finding",
            data=data,
            citations=[Citation("finding", finding.title, str(finding.id))],
            result_count=1,
        )

    async def _list_pending_approvals(self, limit: int = 10) -> ToolResult:
        rows = (
            await self._db.scalars(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.organization_id == self._org,
                    ApprovalRequest.status == "pending",
                )
                .order_by(ApprovalRequest.created_at.desc())
                .limit(min(limit, _MAX_ROWS))
            )
        ).all()

        return ToolResult(
            tool_name="list_pending_approvals",
            data=[
                {
                    "id": str(a.id),
                    "title": a.title,
                    "risk_level": a.risk_level,
                    "action_summary": a.action_summary,
                    "expires_at": a.expires_at.isoformat() if a.expires_at else None,
                }
                for a in rows
            ],
            citations=[Citation("approval", a.title, str(a.id)) for a in rows],
            result_count=len(rows),
        )

    async def _recent_scans(self, limit: int = 5) -> ToolResult:
        rows = (
            await self._db.scalars(
                select(Scan)
                .where(Scan.organization_id == self._org)
                .order_by(Scan.created_at.desc())
                .limit(min(limit, _MAX_ROWS))
            )
        ).all()

        return ToolResult(
            tool_name="recent_scans",
            data=[
                {
                    "id": str(s.id),
                    "agent_type": s.agent_type,
                    "scan_type": s.scan_type,
                    "status": s.status,
                    "findings_count": s.findings_count,
                    "started_at": s.created_at.isoformat(),
                }
                for s in rows
            ],
            citations=[
                Citation("scan", f"{s.agent_type} {s.scan_type} scan", str(s.id)) for s in rows
            ],
            result_count=len(rows),
        )

    async def _propose_investigation(
        self, investigation_type: str = "endpoint_health"
    ) -> ToolResult:
        """
        Plan an investigation, and stop there.

        The one tool that writes. It creates the investigation row in its
        `created` stage and dispatches nothing — so the user gets a concrete
        thing to review and start, and the assistant never puts agents on the
        estate off the back of a sentence.

        The type comes from `intent.choose_playbook`, which matches keywords in
        Python. The model does not choose it, and cannot: by the time this runs
        the decision has already been made.
        """
        # Imported here rather than at module scope: the engine imports the
        # finding pipeline, which imports the workflow engine, and hoisting it
        # would make the assistant's tool module depend on half the platform to
        # answer "how many critical findings do I have".
        from app.orchestration.engine import InvestigationEngine
        from app.orchestration.plan import PlanError

        engine = InvestigationEngine(self._db)
        try:
            investigation = await engine.create(
                self._org,
                investigation_type=investigation_type,
                parameters={"requested_via": "security_assistant"},
                initiated_by=self._user.id,
            )
        except PlanError as exc:
            # A deployment without the required agents is a real answer, not an
            # error to hide: the user asked for something this server cannot do.
            return ToolResult(
                tool_name="propose_investigation",
                succeeded=False,
                error=exc.message,
            )

        await self._db.commit()

        plan = investigation.plan or {}
        agents = sorted({task["agent_type"] for task in plan.get("tasks", [])})

        return ToolResult(
            tool_name="propose_investigation",
            data={
                "investigation_id": str(investigation.id),
                "investigation_type": investigation.investigation_type,
                "title": investigation.title,
                "summary": investigation.summary,
                "stage": investigation.stage,
                "agents": agents,
                "levels": plan.get("levels", []),
                # Stated in the payload so the answer cannot imply otherwise.
                "started": False,
                "how_to_start": f"POST /api/v1/investigations/{investigation.id}/run",
            },
            citations=[
                Citation(
                    source_type="investigation",
                    source_id=str(investigation.id),
                    label=investigation.title,
                )
            ],
        )

    @staticmethod
    def _finding_summary(finding: Finding) -> dict[str, Any]:
        return {
            "id": str(finding.id),
            "title": finding.title,
            "severity": finding.severity,
            "finding_type": finding.finding_type,
            "risk_score": finding.risk_score,
            "asset_path": finding.asset_path,
            "mitre_technique": finding.mitre_technique,
            "occurrence_count": finding.occurrence_count,
            "remediation_status": finding.remediation_status,
        }

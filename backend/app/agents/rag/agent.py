from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Optional

from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A policy this far past its review date has stopped being a current statement
# of intent. Six months is generous — most policy regimes review annually — and
# is chosen so the finding means "nobody is looking after this" rather than
# "this is a few weeks late".
_SEVERELY_OVERDUE_DAYS = 180


class KnowledgeAgent(BaseAgent):
    """
    Audits the knowledge base itself.

    Retrieval is not this agent's job — that is `KnowledgeService`, called
    directly by the Security Assistant on the path where an answer is being
    composed. Routing every question through an agent dispatch would add a
    scheduling hop to an interactive request for no benefit.

    What an *agent* can usefully do here is report on the corpus as an asset:
    policies past their review date, documents with no owner, framework areas
    the corpus does not cover. Those are findings in the ordinary sense — a
    condition somebody should act on — and they are invisible from inside a
    single question.

    The agent reads only its own corpus, never the host. Payload:
      payload["documents"] — the corpus to audit, as dicts
    """

    agent_type = "rag"
    version = "1.0.0"
    capabilities = [
        "document_ingestion",
        "hybrid_retrieval",
        "citation_generation",
        "corpus_governance",
        "coverage_gap_analysis",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        # Accepted for signature parity with the scanning agents — the
        # supervisor and evaluation harness construct every agent identically —
        # but unused, because this agent does not read the host.
        self._windows_api = windows_api

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        documents = self._parse(task.payload.get("documents"))
        if not documents:
            logger.info("KnowledgeAgent: no documents supplied; nothing to audit.")
            return

        now = datetime.now(timezone.utc)

        for document in documents:
            finding = self._review_overdue(document, now)
            if finding is not None:
                yield finding

        unowned = [d for d in documents if not (d.get("owner") or "").strip()]
        if unowned:
            yield self._unowned_documents(unowned, len(documents))

    # ------------------------------------------------------------------

    def _review_overdue(
        self, document: dict[str, Any], now: datetime
    ) -> Optional[AgentFinding]:
        review_due = self._parse_timestamp(document.get("review_due"))
        if review_due is None or review_due >= now:
            return None

        overdue_days = (now - review_due).days
        # Graded rather than binary: a policy two weeks late is an
        # administrative nudge, one two years late is a governance failure, and
        # reporting them at the same severity makes the queue useless.
        severity = "medium" if overdue_days >= _SEVERELY_OVERDUE_DAYS else "low"

        return AgentFinding(
            finding_type="compliance_gap",
            severity=severity,
            title=f"Policy review overdue: {document.get('title', 'untitled')}",
            description=(
                f"'{document.get('title')}' was due for review on "
                f"{review_due.date().isoformat()} — {overdue_days} days ago.\n\n"
                "An unreviewed policy still governs behaviour and is still cited "
                "by the Security Assistant when analysts ask what the "
                "organization requires. If it no longer reflects practice, it is "
                "producing confidently wrong answers.\n\n"
                f"Owner: {document.get('owner') or 'unassigned'}"
            ),
            raw_data={
                "document_id": str(document.get("id", "")),
                "title": document.get("title"),
                "review_due": review_due.isoformat(),
                "overdue_days": overdue_days,
                "owner": document.get("owner"),
                "version": document.get("version"),
            },
            asset_path=f"Knowledge\\{document.get('source', document.get('title', ''))}"[:2048],
            confidence_score=1.0,
            tags=["knowledge_base", "governance", "review_overdue"],
        )

    @staticmethod
    def _unowned_documents(unowned: list[dict[str, Any]], total: int) -> AgentFinding:
        titles = [str(d.get("title", "untitled")) for d in unowned]
        return AgentFinding(
            finding_type="compliance_gap",
            severity="low",
            title=f"{len(unowned)} knowledge base document(s) have no owner",
            description=(
                f"{len(unowned)} of {total} documents have no assigned owner:\n\n"
                + "\n".join(f"  • {title}" for title in titles[:20])
                + (
                    f"\n  … and {len(titles) - 20} more"
                    if len(titles) > 20
                    else ""
                )
                + "\n\nAn unowned document has nobody accountable for keeping it "
                "accurate, which is how a corpus drifts into answering questions "
                "with statements that are no longer true. Most compliance "
                "frameworks also require documented ownership."
            ),
            raw_data={
                "unowned_count": len(unowned),
                "total_documents": total,
                "titles": titles[:50],
            },
            asset_path="Knowledge\\ownership",
            confidence_score=1.0,
            tags=["knowledge_base", "governance", "ownership"],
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
        return {
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "reads_host": False,
            # Stated because it is the design decision most likely to surprise
            # someone reading the architecture: retrieval is lexical unless a
            # deployment supplies an embedding provider, and that is a choice
            # rather than an omission.
            "retrieval": "lexical BM25; hybrid when an embedding provider is configured",
            "metrics": self._metrics.to_dict(),
        }

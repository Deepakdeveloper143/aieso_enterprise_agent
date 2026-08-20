from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Optional

from app.agents.notification.channels import available_channels
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A critical alert unacknowledged this long has not been seen by anyone. Four
# hours is chosen to survive a night shift handover without firing, while still
# catching an alert that fell into a muted channel.
_UNACKNOWLEDGED_HOURS = 4


class NotificationAgent(BaseAgent):
    """
    Audits whether alerts are actually reaching people.

    Sending is `NotificationService`, called on the path where the alert is
    raised — an alert routed through an agent dispatch would arrive later than
    the incident it describes.

    What an agent contributes is the question nobody asks until it matters:
    *are the alerts getting through?* A disabled channel, a fleet with no route
    for critical alerts, a queue of criticals nobody acknowledged — each is
    silent by nature, because a notification system that is failing produces
    exactly the same user experience as one with nothing to report.

    Payload:
      payload["stats"]            — the output of `NotificationService.stats`
      payload["channels"]         — channel summaries, as dicts
      payload["unacknowledged"]   — unacknowledged critical alerts, as dicts
    """

    agent_type = "notification"
    version = "1.0.0"
    capabilities = [
        "email_delivery",
        "webhook_delivery",
        "chat_delivery",
        "sms_delivery",
        "alert_deduplication",
        "delivery_governance",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        # Accepted for signature parity with the scanning agents; unused,
        # because this agent does not read the host.
        self._windows_api = windows_api

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        stats = task.payload.get("stats") if isinstance(task.payload.get("stats"), dict) else {}
        channels = self._parse(task.payload.get("channels"))
        unacknowledged = self._parse(task.payload.get("unacknowledged"))

        if not channels:
            yield self._no_channels()
        elif not stats.get("covers_critical", True):
            yield self._no_critical_route(channels)

        disabled = [c for c in channels if c.get("auto_disabled")]
        if disabled:
            yield self._auto_disabled(disabled)

        failing = [
            c
            for c in channels
            if c.get("is_enabled") and int(c.get("consecutive_failures") or 0) >= 3
        ]
        if failing:
            yield self._failing(failing)

        stale = [
            item
            for item in unacknowledged
            if self._older_than(item.get("created_at"), _UNACKNOWLEDGED_HOURS)
        ]
        if stale:
            yield self._unacknowledged(stale)

    # ------------------------------------------------------------------

    @staticmethod
    def _no_channels() -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="high",
            title="No notification channel is configured",
            description=(
                "This organization has no delivery route, so alerts are recorded "
                "in the console and nowhere else.\n\n"
                "Nothing is lost — every alert is in the database and the console "
                "shows it. But it will only be seen by someone who happens to "
                "look, which for a critical finding raised at 02:00 means it is "
                "seen at 09:00.\n\n"
                "Configure at least one channel that receives critical alerts."
            ),
            raw_data={"available_channel_types": available_channels()},
            asset_path="Notifications\\channels",
            confidence_score=1.0,
            tags=["notification", "coverage", "governance"],
        )

    @staticmethod
    def _no_critical_route(channels: list[dict[str, Any]]) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="high",
            title="No channel is configured to receive critical alerts",
            description=(
                f"{len(channels)} channel(s) are configured, but every one has a "
                f"minimum severity above critical or is disabled.\n\n"
                "Critical alerts are therefore recorded and never sent. This is "
                "the most consequential way a notification setup can be wrong, "
                "because it looks correct from the console — channels exist, and "
                "lower-severity alerts arrive normally."
            ),
            raw_data={
                "channels": [
                    {
                        "name": c.get("name"),
                        "minimum_severity": c.get("minimum_severity"),
                        "is_enabled": c.get("is_enabled"),
                    }
                    for c in channels[:20]
                ]
            },
            asset_path="Notifications\\coverage",
            confidence_score=1.0,
            tags=["notification", "coverage", "critical_gap"],
        )

    @staticmethod
    def _auto_disabled(disabled: list[dict[str, Any]]) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="high",
            title=f"{len(disabled)} notification channel(s) were disabled after repeated failures",
            description=(
                f"{len(disabled)} channel(s) failed enough consecutive deliveries "
                f"to be disabled automatically:\n\n"
                + "\n".join(
                    f"  • {c.get('name')} ({c.get('channel_type')}) — "
                    f"{c.get('last_error') or 'no error recorded'}"
                    for c in disabled[:10]
                )
                + "\n\nAlerts that would have gone to these routes are not being "
                "delivered. Disabling was deliberate — a dead channel otherwise "
                "consumes the retry budget a working one needs — but it means "
                "somebody has stopped receiving alerts without being told."
            ),
            raw_data={
                "channels": [
                    {
                        "name": c.get("name"),
                        "channel_type": c.get("channel_type"),
                        "last_error": c.get("last_error"),
                    }
                    for c in disabled[:20]
                ]
            },
            asset_path="Notifications\\delivery",
            confidence_score=1.0,
            tags=["notification", "delivery_failure"],
        )

    @staticmethod
    def _failing(failing: list[dict[str, Any]]) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="medium",
            title=f"{len(failing)} notification channel(s) are failing deliveries",
            description=(
                f"{len(failing)} channel(s) have consecutive delivery failures and "
                f"are heading toward being disabled:\n\n"
                + "\n".join(
                    f"  • {c.get('name')} — {c.get('consecutive_failures')} "
                    f"consecutive failure(s): {c.get('last_error') or 'unknown'}"
                    for c in failing[:10]
                )
                + "\n\nFix them before they are disabled, at which point alerts "
                "stop silently."
            ),
            raw_data={
                "channels": [
                    {
                        "name": c.get("name"),
                        "consecutive_failures": c.get("consecutive_failures"),
                    }
                    for c in failing[:20]
                ]
            },
            asset_path="Notifications\\delivery",
            confidence_score=1.0,
            tags=["notification", "delivery_failure", "degrading"],
        )

    @staticmethod
    def _unacknowledged(stale: list[dict[str, Any]]) -> AgentFinding:
        return AgentFinding(
            finding_type="compliance_gap",
            severity="medium",
            title=f"{len(stale)} critical alert(s) have gone unacknowledged",
            description=(
                f"{len(stale)} critical alert(s) have been outstanding for more "
                f"than {_UNACKNOWLEDGED_HOURS} hours with nobody acknowledging "
                f"them:\n\n"
                + "\n".join(f"  • {item.get('title')}" for item in stale[:15])
                + "\n\nEither they were not delivered, or they were delivered to "
                "somewhere nobody reads. Both are worth knowing, and the delivery "
                "records for these alerts will say which."
            ),
            raw_data={
                "count": len(stale),
                "titles": [item.get("title") for item in stale[:30]],
            },
            asset_path="Notifications\\acknowledgement",
            confidence_score=0.9,
            tags=["notification", "unacknowledged", "response_time"],
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _parse(raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, (list, tuple)):
            return []
        return [item for item in raw if isinstance(item, dict)]

    @staticmethod
    def _older_than(value: Any, hours: int) -> bool:
        if isinstance(value, datetime):
            parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        elif isinstance(value, str) and value.strip():
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return False
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            return False
        return parsed < datetime.now(timezone.utc) - timedelta(hours=hours)

    async def health_check(self) -> dict[str, Any]:
        return {
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "reads_host": False,
            "channel_types": [c["channel_type"] for c in available_channels()],
            # Stated because it is the property most worth knowing about this
            # subsystem: alert payloads are deliberately thin and redacted, and
            # the detail lives in the console behind authentication.
            "payload_policy": (
                "Alerts carry severity, title, and a console link only. Secrets "
                "and evidence never leave the trust boundary."
            ),
            "metrics": self._metrics.to_dict(),
        }

from __future__ import annotations

"""
Notification delivery diagnostics.

A read-only aggregation over the notification channels and delivery attempts
that already exist. It fabricates nothing: every count is a real row, and states
the backend does not actually track — provider DELIVERED/READ receipts,
escalation, quiet hours, digests — are reported as NOT AVAILABLE rather than
invented. In particular it never upgrades a "sent" to "delivered": the provider
only confirmed the message left, not that it arrived.

Org-scoped; reasons only over notification/channel/delivery rows.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.notification.channels import available_channels
from app.models.notification import Notification, NotificationChannel, NotificationDelivery


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class NotificationDiagnosticsService:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def diagnostics(self, organization_id: uuid.UUID, days: int = 7) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        since = now - timedelta(days=max(1, days))

        channels = list(
            (
                await self._db.execute(
                    select(NotificationChannel)
                    .where(NotificationChannel.organization_id == organization_id)
                    .order_by(NotificationChannel.name)
                )
            ).scalars().all()
        )
        deliveries = list(
            (
                await self._db.execute(
                    select(NotificationDelivery).where(
                        NotificationDelivery.organization_id == organization_id,
                        NotificationDelivery.created_at >= since,
                    )
                )
            ).scalars().all()
        )

        # --- Delivery queue counts, by honest state ---
        # The stored statuses are pending|sent|failed|suppressed|skipped. A
        # failed delivery still scheduled for retry is RETRYING; a failed one
        # with no retry left is terminal FAILED. There is no DELIVERED state —
        # no provider receipt is recorded — so it is reported as unavailable.
        queue = {"queued": 0, "sent": 0, "retrying": 0, "failed": 0, "suppressed": 0, "skipped": 0}
        retry_by_channel: dict[uuid.UUID, int] = {}
        for d in deliveries:
            if d.status == "pending":
                queue["queued"] += 1
            elif d.status == "sent":
                queue["sent"] += 1
            elif d.status == "suppressed":
                queue["suppressed"] += 1
            elif d.status == "skipped":
                queue["skipped"] += 1
            elif d.status == "failed":
                nxt = _aware(d.next_retry_at)
                if nxt is not None and nxt > now:
                    queue["retrying"] += 1
                    retry_by_channel[d.channel_id] = retry_by_channel.get(d.channel_id, 0) + 1
                else:
                    queue["failed"] += 1

        # A channel disabled after repeated failures is the dead-letter case:
        # its backlog is not being retried until a human re-enables it.
        dead_letter_channels = [c for c in channels if c.disabled_after_failures_at is not None]

        # --- Per-channel diagnostics ---
        channel_diagnostics = [
            self._describe_channel(c, retry_by_channel.get(c.id, 0)) for c in channels
        ]

        # --- Channel-type coverage (CONNECTED vs NOT CONFIGURED per provider) ---
        configured_types = {c.channel_type for c in channels if c.is_enabled}
        coverage = [
            {
                "channel_type": t["channel_type"],
                "status": "CONNECTED" if t["channel_type"] in configured_types else "NOT_CONFIGURED",
                "requires_credential": t["requires_credential"],
            }
            for t in available_channels()
        ]

        # --- Notification volume today ---
        start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        today = list(
            (
                await self._db.execute(
                    select(Notification).where(
                        Notification.organization_id == organization_id,
                        Notification.created_at >= start_of_day,
                    )
                )
            ).scalars().all()
        )
        suppressed_active = sum(
            1 for n in today if (_aware(n.suppressed_until) or now) > now
        )

        return {
            "organization_id": str(organization_id),
            "window_days": days,
            "dashboard": {
                "notifications_today": len(today),
                "queued": queue["queued"],
                "sent": queue["sent"],
                "retrying": queue["retrying"],
                "failed": queue["failed"],
                "suppressed": queue["suppressed"],
                "skipped": queue["skipped"],
                "dead_letter_channels": len(dead_letter_channels),
                "suppressed_active": suppressed_active,
                # Reported honestly rather than fabricated: no provider receipt
                # or read-status is recorded, and escalation/quiet-hours/digests
                # are not implemented.
                "delivered": None,
                "read": None,
                "escalated": None,
            },
            "unavailable_metrics": ["delivered", "read", "escalated"],
            "not_available_features": [
                "delivery_receipts",
                "escalation_engine",
                "quiet_hours",
                "digests",
                "notification_templates",
                "backend_user_preferences",
            ],
            "channels": channel_diagnostics,
            "channel_type_coverage": coverage,
            "dead_letter_channels": [
                {
                    "name": c.name,
                    "channel_type": c.channel_type,
                    "disabled_at": c.disabled_after_failures_at.isoformat() if c.disabled_after_failures_at else None,
                    "last_error": c.last_error,
                    "consecutive_failures": c.consecutive_failures,
                }
                for c in dead_letter_channels
            ],
            "note": (
                "All counts are real delivery rows. 'Sent' means the provider "
                "accepted the message, not that it was delivered or read — those "
                "receipts are not recorded, so they are shown as unavailable."
            ),
        }

    @staticmethod
    def _describe_channel(c: NotificationChannel, retry_queue_depth: int) -> dict[str, Any]:
        if c.disabled_after_failures_at is not None:
            status = "DEAD_LETTER"
        elif not c.is_enabled:
            status = "DISABLED"
        elif c.consecutive_failures > 0:
            status = "ERROR"
        else:
            status = "CONNECTED"
        return {
            "id": str(c.id),
            "name": c.name,
            "provider": c.channel_type,
            "status": status,
            # Whether a credential is wired, never the credential itself.
            "credential_configured": bool(c.credential_secret_name),
            "minimum_severity": c.minimum_severity,
            "consecutive_failures": c.consecutive_failures,
            "last_success_at": c.last_success_at.isoformat() if c.last_success_at else None,
            "last_error": c.last_error,
            "retry_queue_depth": retry_queue_depth,
        }

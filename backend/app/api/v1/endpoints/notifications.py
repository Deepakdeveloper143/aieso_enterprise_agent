from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from datetime import datetime, timezone

from app.agents.notification.channels import available_channels
from app.agents.notification.service import NotificationError, NotificationService
from app.api.deps import (
    CurrentUser,
    get_current_user,
    require_permission,
    resolve_organization_id,
)
from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.core.supervisor import Supervisor, get_supervisor
from app.models.notification import (
    Notification,
    NotificationChannel,
    NotificationDelivery,
)
from app.models.push_registration import PushRegistration
from app.services.alert_intelligence import AlertIntelligenceService
from app.services.notification_diagnostics import NotificationDiagnosticsService

_settings = get_settings()

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/notifications", tags=["notifications"])


class ChannelRequest(BaseModel):
    """
    A delivery route to register.

    `config` carries addresses and endpoints only. Credentials belong in the
    vault and are referenced by name — the service refuses credential-shaped
    keys here outright, because channel configuration is not encrypted and this
    is the moment to say no rather than after it is in every backup.
    """

    name: str = Field(min_length=1, max_length=120)
    channel_type: str = Field(min_length=1, max_length=30)
    config: dict[str, Any] = Field(default_factory=dict)
    credential_secret_name: Optional[str] = Field(default=None, max_length=255)
    minimum_severity: str = Field(default="high", max_length=20)


class ChannelUpdate(BaseModel):
    """Fields a channel can be changed to after creation."""

    is_enabled: Optional[bool] = None
    minimum_severity: Optional[str] = Field(default=None, max_length=20)
    credential_secret_name: Optional[str] = Field(default=None, max_length=255)


class TestRequest(BaseModel):
    """A deliberately unremarkable message, to prove a route works."""

    title: str = Field(default="AI-ESO test notification", max_length=200)


async def _get_channel(
    db: AsyncSession, organization_id: uuid.UUID, channel_id: uuid.UUID
) -> NotificationChannel:
    channel = (
        await db.execute(
            select(NotificationChannel).where(
                NotificationChannel.id == channel_id,
                # Scoped in the query rather than checked afterwards, so a
                # cross-tenant id is indistinguishable from one that does not
                # exist. Loading it first and comparing would confirm to a
                # caller that some other organization holds that id.
                NotificationChannel.organization_id == organization_id,
            )
        )
    ).scalar_one_or_none()
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No such notification channel."
        )
    return channel


@router.get("")
async def list_notifications(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    unacknowledged_only: bool = False,
    severity: Optional[str] = Query(default=None, max_length=20),
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    The alert feed.

    Readable at `finding:read` rather than a management permission: an alert is
    something everyone who works the queue needs to see, and gating it behind
    channel administration would mean the people responding to incidents cannot
    read the notice that one occurred.
    """
    org_id = resolve_organization_id(user, organization_id)

    query = select(Notification).where(Notification.organization_id == org_id)
    if unacknowledged_only:
        query = query.where(Notification.acknowledged_at.is_(None))
    if severity is not None:
        query = query.where(Notification.severity == severity.lower())

    rows = (
        await db.execute(query.order_by(Notification.last_seen_at.desc()).limit(limit))
    ).scalars().all()

    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "notifications": [
            {
                "id": str(row.id),
                "severity": row.severity,
                "category": row.category,
                "title": row.title,
                "body": row.body,
                "link_path": row.link_path,
                "occurrence_count": row.occurrence_count,
                "first_seen_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
                "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
                "acknowledged_at": (
                    row.acknowledged_at.isoformat() if row.acknowledged_at else None
                ),
                "acknowledged_by": (
                    str(row.acknowledged_by) if row.acknowledged_by else None
                ),
                "finding_id": str(row.finding_id) if row.finding_id else None,
                "device_id": str(row.device_id) if row.device_id else None,
                "correlation_id": row.correlation_id,
            }
            for row in rows
        ],
    }


@router.post("/{notification_id}/acknowledge")
async def acknowledge(
    notification_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Record that a person has seen this alert.

    Deliberately available to any authenticated user rather than gated on a
    management permission. Acknowledgement is how the queue stays honest about
    what has been looked at, and a gate here produces a feed where everything
    stays unread and the signal is lost.
    """
    org_id = resolve_organization_id(user, organization_id)
    acknowledged = await NotificationService(db).acknowledge(
        org_id, notification_id=notification_id, user_id=user.id
    )
    if not acknowledged:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No such notification."
        )
    await db.commit()
    return {"notification_id": str(notification_id), "acknowledged": True}


@router.get("/{notification_id}/deliveries")
async def notification_deliveries(
    notification_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    What happened to this alert on each channel.

    Recorded per channel because an alert going to four channels can succeed on
    three, and a single status would have to pick one story. "Did the on-call
    engineer actually get paged" is answerable only at this granularity.
    """
    org_id = resolve_organization_id(user, organization_id)
    rows = (
        await db.execute(
            select(NotificationDelivery)
            .where(
                NotificationDelivery.notification_id == notification_id,
                NotificationDelivery.organization_id == org_id,
            )
            .order_by(NotificationDelivery.created_at)
        )
    ).scalars().all()

    return {
        "notification_id": str(notification_id),
        "count": len(rows),
        "deliveries": [
            {
                "id": str(row.id),
                "channel_id": str(row.channel_id),
                "status": row.status,
                "attempt": row.attempt,
                "error": row.error,
                "sent_at": row.sent_at.isoformat() if row.sent_at else None,
                "next_retry_at": (
                    row.next_retry_at.isoformat() if row.next_retry_at else None
                ),
                "latency_ms": row.latency_ms,
            }
            for row in rows
        ],
    }


@router.get("/channels")
async def list_channels(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Every delivery route, with its health.

    `config` is returned because it holds no secrets by construction — creation
    refuses credential-shaped keys, so there is nothing here to withhold.
    """
    org_id = resolve_organization_id(user, organization_id)
    return {
        "organization_id": str(org_id),
        "channels": await NotificationService(db).list_channels(org_id),
        "available_types": available_channels(),
    }


@router.post("/channels", status_code=status.HTTP_201_CREATED)
async def create_channel(
    payload: ChannelRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Register a delivery route.

    The configuration is validated now rather than at first use, so a
    misconfigured channel is refused while someone is looking at it instead of
    failing silently during the incident it was created for.
    """
    org_id = resolve_organization_id(user, organization_id)
    channel = await NotificationService(db).create_channel(
        org_id,
        name=payload.name,
        channel_type=payload.channel_type,
        config=payload.config,
        credential_secret_name=payload.credential_secret_name,
        minimum_severity=payload.minimum_severity,
        created_by=user.id,
    )

    await AuditEngine(db).log(
        action="notification.channel.create",
        description=f"Notification channel {channel.name!r} ({channel.channel_type}) created.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="notification_channel",
        resource_id=str(channel.id),
        metadata={
            "channel_id": str(channel.id),
            "name": channel.name,
            "channel_type": channel.channel_type,
            "credential_secret_name": channel.credential_secret_name,
        },
    )
    await db.commit()
    return {
        "id": str(channel.id),
        "name": channel.name,
        "channel_type": channel.channel_type,
        "minimum_severity": channel.minimum_severity,
        "credential_secret_name": channel.credential_secret_name,
        "is_enabled": channel.is_enabled,
    }


@router.patch("/channels/{channel_id}")
async def update_channel(
    channel_id: uuid.UUID,
    payload: ChannelUpdate,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Enable, disable, or retune a channel.

    Re-enabling clears the consecutive-failure count and the auto-disable
    marker. That is the point of the action: a channel disabled after ten
    failures has been fixed by the time someone turns it back on, and leaving
    the counter at ten would disable it again on the next transient error.
    """
    org_id = resolve_organization_id(user, organization_id)
    channel = await _get_channel(db, org_id, channel_id)

    changes: dict[str, Any] = {}
    if payload.minimum_severity is not None:
        channel.minimum_severity = payload.minimum_severity.lower()
        changes["minimum_severity"] = channel.minimum_severity
    if payload.credential_secret_name is not None:
        channel.credential_secret_name = payload.credential_secret_name
        changes["credential_secret_name"] = payload.credential_secret_name
    if payload.is_enabled is not None:
        channel.is_enabled = payload.is_enabled
        changes["is_enabled"] = payload.is_enabled
        if payload.is_enabled:
            channel.consecutive_failures = 0
            channel.disabled_after_failures_at = None
            channel.last_error = None

    await db.flush()
    await AuditEngine(db).log(
        action="notification.channel.update",
        description=f"Notification channel {channel.name!r} updated.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="notification_channel",
        resource_id=str(channel_id),
        metadata={"channel_id": str(channel_id), "changes": changes},
    )
    await db.commit()
    return {
        "id": str(channel.id),
        "name": channel.name,
        "is_enabled": channel.is_enabled,
        "minimum_severity": channel.minimum_severity,
        "consecutive_failures": channel.consecutive_failures,
        "credential_secret_name": channel.credential_secret_name,
    }


@router.delete(
    "/channels/{channel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_channel(
    channel_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """
    Remove a delivery route.

    The delivery history survives — those rows reference the channel id but are
    not cascaded — so "was anyone actually notified during that incident" stays
    answerable after someone tidies up the channel list.
    """
    org_id = resolve_organization_id(user, organization_id)
    channel = await _get_channel(db, org_id, channel_id)
    name = channel.name

    await db.delete(channel)
    await db.flush()
    await AuditEngine(db).log(
        action="notification.channel.delete",
        description=f"Notification channel {name!r} deleted.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="notification_channel",
        resource_id=str(channel_id),
        severity="warning",
        metadata={"channel_id": str(channel_id), "name": name},
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/channels/{channel_id}/test")
async def test_channel(
    channel_id: uuid.UUID,
    payload: TestRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Send one real message through this channel.

    A real send, not a simulation. The failures worth catching — a rejected
    credential, a webhook that resolves but 404s, an SMTP server that refuses
    STARTTLS — are precisely the ones a dry run cannot see, and finding them
    during an incident is the outcome this exists to prevent.

    Dispatched at `critical` so a channel configured for high-severity alerts
    only does not silently skip its own test, which would report success while
    proving nothing.
    """
    org_id = resolve_organization_id(user, organization_id)
    channel = await _get_channel(db, org_id, channel_id)
    if not channel.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This channel is disabled. Enable it first — testing a disabled "
                "channel would report a skip rather than whether it works."
            ),
        )

    service = NotificationService(db)
    result = await service.notify(
        org_id,
        severity="critical",
        category="platform",
        title=payload.title,
        body=(
            f"Test message requested by {user.email}. If you are reading this, "
            f"the channel {channel.name!r} is delivering."
        ),
        # No dedupe key: a test must send every time it is asked, and folding a
        # second test into the first would report success for a message that
        # was never sent.
        dedupe_key=None,
        link_path="/settings/notifications",
    )
    await db.commit()

    # Re-read the channel's health rather than reporting only the dispatch
    # counts: `notify` fans out to every eligible channel, so the interesting
    # answer is what happened on *this* one.
    await db.refresh(channel)
    return {
        "channel_id": str(channel_id),
        "channel_name": channel.name,
        "dispatch": result.to_dict(),
        "channel_last_error": channel.last_error,
        "channel_consecutive_failures": channel.consecutive_failures,
        "channel_last_success_at": (
            channel.last_success_at.isoformat() if channel.last_success_at else None
        ),
    }


@router.post("/retry")
async def retry_pending(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Re-attempt this organization's deliveries whose backoff has elapsed.

    Normally driven by a background sweep — a retry scheduled in fifteen
    minutes has to survive a restart, so it lives in the table rather than in
    an in-process timer. Exposed here so an operator who has just fixed a
    webhook does not have to wait for the next sweep.

    Scoped to the caller's organization. The background job sweeps the whole
    queue because it acts for the platform; a person triggering a retry by hand
    must not be able to make another tenant's system send.
    """
    org_id = resolve_organization_id(user, organization_id)
    retried = await NotificationService(db).retry_pending(
        limit=limit, organization_id=org_id
    )
    await db.commit()
    return {"organization_id": str(org_id), "retried": retried}


@router.get("/stats")
async def notification_stats(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Channel health, and whether anything would actually reach a person.

    `covers_critical` is the one worth watching: an organization with four
    channels all set to `critical`-only minimums and all auto-disabled looks
    configured and notifies nobody.
    """
    org_id = resolve_organization_id(user, organization_id)
    return {
        "organization_id": str(org_id),
        **await NotificationService(db).stats(org_id),
    }


# ----------------------------------------------------------------------
# Organization-wide delivery history
# ----------------------------------------------------------------------


@router.get("/deliveries")
async def delivery_history(
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    status_filter: Optional[str] = Query(default=None, alias="status", max_length=20),
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Every delivery attempt across the organization, newest first.

    Joined to its notification and channel so the row answers what a delivery
    log is for: which event, how severe, which channel, what status, the
    provider's message id for tracing, and the correlation id that ties it back
    to the run that raised it. No message body or secret is included — the
    provider id is an opaque handle, and the alert content lives behind auth.
    """
    org_id = resolve_organization_id(user, organization_id)
    query = (
        select(NotificationDelivery, Notification, NotificationChannel)
        .join(Notification, Notification.id == NotificationDelivery.notification_id)
        .join(
            NotificationChannel,
            NotificationChannel.id == NotificationDelivery.channel_id,
            isouter=True,
        )
        .where(NotificationDelivery.organization_id == org_id)
    )
    if status_filter:
        query = query.where(NotificationDelivery.status == status_filter.lower())

    rows = (
        await db.execute(query.order_by(NotificationDelivery.created_at.desc()).limit(limit))
    ).all()

    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "deliveries": [
            {
                "id": str(delivery.id),
                "timestamp": delivery.created_at.isoformat() if delivery.created_at else None,
                "event": notification.title,
                "category": notification.category,
                "severity": notification.severity,
                "channel_id": str(delivery.channel_id),
                "channel_name": channel.name if channel else None,
                "channel_type": channel.channel_type if channel else None,
                "status": delivery.status,
                "provider_message_id": delivery.provider_message_id,
                "correlation_id": notification.correlation_id,
                "retry_count": delivery.attempt,
                "error": delivery.error,
                "sent_at": delivery.sent_at.isoformat() if delivery.sent_at else None,
                "next_retry_at": (
                    delivery.next_retry_at.isoformat() if delivery.next_retry_at else None
                ),
                "latency_ms": delivery.latency_ms,
            }
            for delivery, notification, channel in rows
        ],
    }


# ----------------------------------------------------------------------
# Alert intelligence — correlation, triage, metrics, health
#
# A read/analysis layer over the same notification rows. It adds no alert
# facts and correlates only on real shared identifiers. Readable at
# finding:read, like the alert feed itself — the people who work the queue.
# ----------------------------------------------------------------------


@router.get("/correlated")
async def correlated_alerts(
    days: Annotated[int, Query(ge=1, le=90)] = 7,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Alerts grouped into correlated events by a shared identifier.

    Only real links are used — a correlation id from one detection run, a shared
    finding, or a shared asset. A group needs two or more members; a lone alert
    is never dressed up as a correlated event.
    """
    org_id = resolve_organization_id(user, organization_id)
    return await AlertIntelligenceService(db).correlate(org_id, days=days)


@router.get("/metrics")
async def alert_metrics(
    days: Annotated[int, Query(ge=1, le=90)] = 7,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Alert-quality metrics from real data. Untracked metrics (MTTA, false-positive
    rate) are reported as unavailable rather than fabricated.
    """
    org_id = resolve_organization_id(user, organization_id)
    return await AlertIntelligenceService(db).metrics(org_id, days=days)


@router.get("/health")
async def alert_health(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict[str, Any]:
    """
    Alert-pipeline health: event ingestion (the bus), delivery, and dead
    letters. Every figure is a real counter — nothing is simulated.
    """
    org_id = resolve_organization_id(user, organization_id)
    delivery = await NotificationService(db).stats(org_id)
    event_stats = supervisor.stats.get("event_bus_stats", {})
    return {
        "organization_id": str(org_id),
        "event_ingestion": {
            "published": event_stats.get("published"),
            "failed": event_stats.get("failed"),
            "dead_letters": event_stats.get("dead_letters"),
            "topics": event_stats.get("topics"),
            "source": "event_bus",
        },
        "delivery": {
            "channels": delivery.get("channels"),
            "enabled_channels": delivery.get("enabled_channels"),
            "auto_disabled_channels": delivery.get("auto_disabled_channels"),
            "failed_deliveries": delivery.get("failed_deliveries"),
            "covers_critical": delivery.get("covers_critical"),
        },
        "unacknowledged": delivery.get("unacknowledged"),
    }


@router.get("/diagnostics")
async def notification_diagnostics(
    days: Annotated[int, Query(ge=1, le=90)] = 7,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Delivery diagnostics: honest queue counts, per-channel connectivity, retry
    queue depth, and dead-lettered channels — all from real rows. States the
    backend does not track (provider DELIVERED/READ receipts, escalation, quiet
    hours, digests) are reported as unavailable, never fabricated.
    """
    org_id = resolve_organization_id(user, organization_id)
    return await NotificationDiagnosticsService(db).diagnostics(org_id, days=days)


@router.get("/{notification_id}/triage")
async def alert_triage(
    notification_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.FINDING_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Structured triage for one alert: why it triggered, the affected asset, the
    evidence, related alerts, and the next *safe* action (a read or an
    acknowledgement — never a privileged operation).
    """
    org_id = resolve_organization_id(user, organization_id)
    result = await AlertIntelligenceService(db).triage(org_id, notification_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such alert.")
    return result


# ----------------------------------------------------------------------
# Push (Firebase Cloud Messaging) — device registration and web config
# ----------------------------------------------------------------------


class PushRegisterRequest(BaseModel):
    """A device asking to receive push alerts. The token is an address, not a secret."""

    token: str = Field(min_length=8, max_length=512)
    platform: str = Field(default="web", max_length=20)
    label: Optional[str] = Field(default=None, max_length=120)


@router.get("/push/config")
async def push_config(
    user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """
    The publishable Firebase web configuration, and whether push is configured.

    These values are the ones Firebase ships in every client bundle — an api
    key that identifies the project, not one that authorises anything. The FCM
    *server key* is never here; it stays in the vault behind the push channel.
    When the project is not configured, `configured` is false and the UI shows
    NOT CONFIGURED rather than pretending push works.
    """
    configured = bool(
        _settings.fcm_project_id and _settings.fcm_web_api_key and _settings.fcm_sender_id
    )
    return {
        "configured": configured,
        "web_config": {
            "projectId": _settings.fcm_project_id,
            "apiKey": _settings.fcm_web_api_key,
            "messagingSenderId": _settings.fcm_sender_id,
            "appId": _settings.fcm_app_id,
            "vapidKey": _settings.fcm_vapid_key,
        }
        if configured
        else None,
    }


@router.get("/push/devices")
async def list_push_devices(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Registered push devices for the organization. Tokens are masked."""
    org_id = resolve_organization_id(user, organization_id)
    rows = (
        await db.execute(
            select(PushRegistration)
            .where(PushRegistration.organization_id == org_id)
            .order_by(PushRegistration.created_at.desc())
        )
    ).scalars().all()
    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "devices": [
            {
                "id": str(row.id),
                "platform": row.platform,
                "label": row.label,
                "is_enabled": row.is_enabled,
                # The token is a routing address, but there is no reason to
                # surface it in full — a suffix is enough to tell devices apart.
                "token_suffix": row.token[-6:] if row.token else "",
                "last_active_at": row.last_active_at.isoformat() if row.last_active_at else None,
                "registered_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ],
    }


@router.post("/push/register", status_code=status.HTTP_201_CREATED)
async def register_push_device(
    payload: PushRegisterRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Register (or refresh) this user's device for push alerts.

    Available to any authenticated user: enrolling your own device to receive
    alerts is not an administrative act. Re-registering the same token updates
    its liveness rather than creating a duplicate.
    """
    org_id = resolve_organization_id(user, organization_id)
    now = datetime.now(timezone.utc)
    existing = (
        await db.execute(
            select(PushRegistration).where(
                PushRegistration.organization_id == org_id,
                PushRegistration.token == payload.token,
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.is_enabled = True
        existing.last_active_at = now
        existing.user_id = user.id
        existing.platform = payload.platform
        if payload.label:
            existing.label = payload.label
        registration = existing
    else:
        registration = PushRegistration(
            organization_id=org_id,
            user_id=user.id,
            token=payload.token,
            platform=payload.platform,
            label=payload.label,
            is_enabled=True,
            last_active_at=now,
        )
        db.add(registration)
    await db.flush()
    await db.commit()
    return {"id": str(registration.id), "platform": registration.platform, "is_enabled": True}


@router.delete(
    "/push/devices/{device_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_push_device(
    device_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.NOTIFICATION_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Remove a push device so it stops receiving on the next send."""
    org_id = resolve_organization_id(user, organization_id)
    registration = (
        await db.execute(
            select(PushRegistration).where(
                PushRegistration.id == device_id,
                PushRegistration.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if registration is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such device.")
    await db.delete(registration)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router", "NotificationError"]

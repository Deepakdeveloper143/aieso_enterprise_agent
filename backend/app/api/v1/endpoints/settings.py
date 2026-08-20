from __future__ import annotations

import logging
import platform
import sys
import time
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.quantum.pqc import capability_report
from app.api.deps import CurrentUser, get_current_user, require_permission
from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.llm import get_llm_client, probe_groq
from app.core.permissions import Permission
from app.core.supervisor import Supervisor, get_supervisor
from app.database import get_db
from app.models.audit import AuditLog
from app.services.settings_service import (
    AI_RUNTIME_KEYS,
    SettingValidationError,
    apply_ai_settings,
    describe_database,
    effective_ai_config,
    effective_groq_api_key,
    groq_key_metadata,
    mask_secret,
    store_groq_api_key,
    validate_api_key_format,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/settings", tags=["settings"])
settings = get_settings()

# The audit action namespace for every configuration change made here. The
# history view filters on this prefix, and nothing outside the settings surface
# writes it.
_AUDIT_PREFIX = "settings."

# Keys whose value must never appear in a history payload even by accident.
_SECRET_TOKENS = ("key", "secret", "password", "token", "credential", "private")


def _redact(state: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """
    A defensive pass over an audit before/after payload.

    The settings writer never stores a secret in the first place, but the
    history endpoint reads arbitrary `settings.*` audit rows, so any field whose
    name looks like a secret is collapsed to a marker before it leaves the
    server — a second line of defence, not the primary one.
    """
    if not state:
        return state
    cleaned: dict[str, Any] = {}
    for key, value in state.items():
        if any(token in key.lower() for token in _SECRET_TOKENS):
            cleaned[key] = "«redacted»"
        else:
            cleaned[key] = value
    return cleaned


async def _read_migration_revision(db: AsyncSession) -> Optional[str]:
    """
    The Alembic revision the connected database is stamped at.

    Absent in a schema created directly from the models (the test database is
    built that way), so a missing table is reported as unknown rather than
    raised.
    """
    try:
        result = await db.execute(text("SELECT version_num FROM alembic_version"))
        row = result.first()
        return row[0] if row else None
    except Exception:  # noqa: BLE001 — any failure here means "not stamped"
        return None


def _environment_name() -> str:
    return "development" if settings.debug else "production"


# ---------------------------------------------------------------------------
# General
# ---------------------------------------------------------------------------


@router.get("")
async def general_settings(
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """
    Application identity and read-only runtime facts.

    Available to any authenticated user: it exposes nothing an operator should
    not see, and the About/General panel is the one screen every role can open.
    """
    return {
        "application": {
            "name": settings.app_name,
            "version": settings.app_version,
            "environment": _environment_name(),
            "debug": settings.debug,
            "api_prefix": settings.api_v1_prefix,
        },
        "current_user": {"email": user.email, "role": user.role},
        "runtime": {
            "python_version": sys.version.split()[0],
            "python_full": sys.version,
            "platform": platform.platform(),
            "system": platform.system(),
        },
    }


@router.get("/status")
async def settings_status(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """A compact operational summary for the General panel's status column."""
    checks: dict[str, str] = {}
    try:
        await db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:  # noqa: BLE001
        logger.error("Settings status: database check failed: %s", exc)
        checks["database"] = "unavailable"

    try:
        supervisor.stats  # noqa: B018 — property access is the check
        checks["supervisor"] = "ok"
        agent_count = len(supervisor.list_agents())
    except Exception as exc:  # noqa: BLE001
        logger.error("Settings status: supervisor check failed: %s", exc)
        checks["supervisor"] = "unavailable"
        agent_count = 0

    overall = "ok" if all(v == "ok" for v in checks.values()) else "degraded"
    return {
        "status": overall,
        "checks": checks,
        "agent_count": agent_count,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# AI / Groq
# ---------------------------------------------------------------------------


class AISettingsUpdate(BaseModel):
    """
    A typed patch for AI settings.

    The API key is handled on its own secure path — validated against the
    provider and sealed before storage — so it is excluded from the allowlisted
    plaintext updates that flow to `apply_ai_settings`.
    """

    groq_api_key: Optional[str] = None
    groq_model: Optional[str] = None
    groq_temperature: Optional[float] = None
    groq_max_tokens: Optional[int] = None

    def to_updates(self) -> dict[str, Any]:
        # The key is never part of the allowlisted plaintext settings.
        return {
            k: v
            for k, v in self.model_dump().items()
            if v is not None and k != "groq_api_key"
        }


class AITestRequest(BaseModel):
    """Optionally names a specific model to validate; otherwise tests the active one."""

    model: Optional[str] = None


async def _ai_payload(db: AsyncSession) -> dict:
    effective = await effective_ai_config(db)
    key = await effective_groq_api_key(db, settings)
    meta = await groq_key_metadata(db)
    return {
        "provider": "groq",
        "api_key": {
            "configured": bool(key),
            # Only ever a masked shape — the raw key is never returned.
            "masked": mask_secret(key),
            "source": "stored" if meta["stored"] else ("environment" if settings.groq_api_key else "none"),
            # Now editable: an admin can set a new key, validated against the
            # provider and sealed server-side before it is activated.
            "editable": True,
            "last_updated": meta["updated_at"],
        },
        "model": effective["groq_model"],
        "temperature": effective["groq_temperature"],
        "max_tokens": effective["groq_max_tokens"],
        # Every writable field is applied to the live client without a restart.
        "classification": {
            "groq_api_key": "runtime",
            **{name: "runtime" for name in AI_RUNTIME_KEYS},
        },
    }


@router.get("/ai")
async def get_ai_settings(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """AI provider configuration with the API key masked, never returned."""
    return await _ai_payload(db)


@router.put("/ai")
async def update_ai_settings(
    body: AISettingsUpdate,
    request: Request,
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Update AI settings: model, temperature, max tokens, and/or the API key.

    Model/temperature/max-tokens are allowlisted plaintext settings. The API key
    takes a separate, stricter path: it is format-checked, then **validated
    against the provider with the model that will be active**, and only sealed
    and activated if that succeeds — an invalid key is never stored or applied.
    The raw key is never logged, returned, or written to the audit trail.
    """
    engine = AuditEngine(db)
    new_key = body.groq_api_key.strip() if body.groq_api_key else None

    # 1) Plaintext, allowlisted settings first, so a validated key is tested
    #    against the model the caller is setting in the same request.
    updates = body.to_updates()
    try:
        before, after = await apply_ai_settings(db, updates, user.email) if updates else ({}, {})
    except SettingValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

    # 2) The API key, validated against the provider before activation.
    if new_key is not None:
        try:
            key = validate_api_key_format(new_key)
        except SettingValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

        effective = await effective_ai_config(db)
        model_to_test = after.get("groq_model") or effective["groq_model"]
        probe = await probe_groq(key, model_to_test)
        if not probe["ok"]:
            # Do not silently activate an invalid key: roll back and refuse.
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "error": "GROQ_KEY_VALIDATION_FAILED",
                    "reason": probe["reason"],
                    "message": probe["detail"],
                },
            )
        await store_groq_api_key(db, key, user.email)
        # Audited without the secret: the action is recorded, the value is not.
        await engine.log_user_action(
            user_id=user.id,
            user_email=user.email,
            action=f"{_AUDIT_PREFIX}ai.key.update",
            description="Groq API key updated.",
            organization_id=user.organization_id,
            resource_type="settings",
            resource_id="ai.groq_api_key",
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
        )

    if after:
        await engine.log_user_action(
            user_id=user.id,
            user_email=user.email,
            action=f"{_AUDIT_PREFIX}ai.update",
            description=f"Updated AI settings: {', '.join(sorted(after))}",
            organization_id=user.organization_id,
            resource_type="settings",
            resource_id="ai",
            before_state=before or None,
            after_state=after or None,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
        )

    await db.commit()

    # Apply to the running client only now that the writes are durable, so the
    # Copilot uses the new key/model immediately with no stale cache.
    if after or new_key is not None:
        get_llm_client().reload(
            model=after.get("groq_model") if after else None,
            temperature=after.get("groq_temperature") if after else None,
            max_tokens=after.get("groq_max_tokens") if after else None,
            api_key=new_key if new_key is not None else None,
        )
    return await _ai_payload(db)


@router.post("/ai/test")
async def test_ai_connection(
    body: AITestRequest,
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    A minimal, real round-trip to the provider using the *effective* key.

    Uses the runtime-stored key if one is set, else the environment's — so a
    just-saved key is what gets tested. An optional `model` validates a specific
    model (the "Validate Model" action) without saving it; omit it to test the
    active model. Never returns the API key; provider errors are classified, not
    echoed. A model is reported available only on a real provider success.
    """
    key = await effective_groq_api_key(db, settings)
    if not key:
        return {
            "status": "failed",
            "reason": "not_configured",
            "detail": "No Groq API key is configured.",
        }

    effective = await effective_ai_config(db)
    model = (body.model.strip() if body.model else None) or effective["groq_model"]

    result = await probe_groq(key, model)
    if not result["ok"]:
        return {"status": "failed", "reason": result["reason"], "detail": result["detail"], "model": model}
    return {
        "status": "connected",
        "model": result["model"],
        "latency_ms": result["latency_ms"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detail": result["detail"],
    }


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


@router.get("/database/status")
async def database_status(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Database configuration and live connectivity, with the password masked.

    Admin-only: the host, port and database name are operational detail. The
    URL is never returned in full — only a masked representation.
    """
    desc_db = describe_database(settings.database_url)

    connected = False
    latency_ms: Optional[int] = None
    t0 = time.monotonic()
    try:
        await db.execute(text("SELECT 1"))
        connected = True
        latency_ms = int((time.monotonic() - t0) * 1000)
    except Exception as exc:  # noqa: BLE001
        logger.error("Settings database status: connectivity check failed: %s", exc)

    return {
        "driver": desc_db.driver,
        "host": desc_db.host,
        "port": desc_db.port,
        "database": desc_db.database,
        "masked_url": desc_db.masked_url,
        "pool_size": settings.database_pool_size,
        "max_overflow": settings.database_max_overflow,
        "connect_timeout_seconds": settings.database_connect_timeout_seconds,
        "pool_timeout_seconds": settings.database_pool_timeout_seconds,
        "connected": connected,
        "latency_ms": latency_ms,
        "migration_revision": await _read_migration_revision(db),
        # Changing the database URL swaps the engine the process was built with.
        "change_requires_restart": True,
    }


@router.post("/database/test")
async def test_database_connection(
    user: CurrentUser = Depends(require_permission(Permission.ORG_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """A live connectivity probe: latency, server version, migration status."""
    t0 = time.monotonic()
    try:
        await db.execute(text("SELECT 1"))
        latency_ms = int((time.monotonic() - t0) * 1000)
    except Exception as exc:  # noqa: BLE001
        logger.error("Settings database test failed: %s", exc)
        return {"status": "failed", "reason": "unreachable", "detail": "The database could not be reached."}

    version: Optional[str] = None
    try:
        result = await db.execute(text("SELECT version()"))
        row = result.first()
        version = row[0] if row else None
    except Exception:  # noqa: BLE001 — SQLite and some pools lack version()
        version = None

    return {
        "status": "connected",
        "latency_ms": latency_ms,
        "server_version": version,
        "migration_revision": await _read_migration_revision(db),
    }


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------


@router.get("/security")
async def security_settings(
    user: CurrentUser = Depends(require_permission(Permission.POLICY_MANAGE)),
) -> dict:
    """
    The security posture as configured. Every value here is environment-owned
    and read-only from the API — an unguarded frontend toggle is exactly what a
    security control plane must not be. Auto-remediation is surfaced but flagged
    high-risk, and is not writable here.
    """
    return {
        "mfa": {
            "enabled": settings.mfa_enabled,
            "issuer": settings.mfa_issuer,
            "required_roles": sorted(settings.mfa_required_roles),
            "classification": "restart_required",
        },
        "session": {
            "access_token_expire_minutes": settings.access_token_expire_minutes,
            "refresh_token_expire_days": settings.refresh_token_expire_days,
            "classification": "restart_required",
        },
        "edge": {
            "enabled": settings.edge_security_enabled,
            "rate_limit_read_per_minute": settings.edge_rate_limit_read_per_minute,
            "rate_limit_mutation_per_minute": settings.edge_rate_limit_mutation_per_minute,
            "rate_limit_auth_per_minute": settings.edge_rate_limit_auth_per_minute,
            "trusted_hosts_count": len(settings.edge_trusted_host_entries),
            "ip_allowlist_count": len(settings.edge_ip_allowlist_entries),
            "ip_denylist_count": len(settings.edge_ip_denylist_entries),
            "max_body_bytes": settings.edge_max_body_bytes,
            "max_upload_bytes": settings.edge_max_upload_bytes,
            "hsts_enabled": settings.edge_enable_hsts,
            "classification": "restart_required",
        },
        "prompt_purify": {
            "enabled": settings.prompt_purify_enabled,
            "block_on_injection": settings.prompt_purify_block_on_injection,
            "use_llm_verification": settings.prompt_purify_use_llm_verification,
            "classification": "restart_required",
        },
        "approval": {
            "approval_timeout_hours": settings.workflow_approval_timeout_hours,
            "min_severity": settings.workflow_min_severity,
            "min_risk_score": settings.workflow_min_risk_score,
            "auto_remediate": settings.workflow_auto_remediate,
            "auto_remediate_is_high_risk": True,
            "classification": "restart_required",
        },
        "audit": {
            "retention_days": settings.audit_retention_days,
            "log_level": settings.audit_log_level,
            "classification": "restart_required",
        },
    }


# ---------------------------------------------------------------------------
# Agents / Realtime
# ---------------------------------------------------------------------------


@router.get("/agents")
async def agent_settings(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """The real registered agents, summarized for the Agents settings panel."""
    listing = supervisor.list_agents()
    agents = []
    for agent_type, instances in listing.items():
        healthy = sum(1 for i in instances if i.get("is_healthy"))
        agents.append(
            {
                "agent_type": agent_type,
                "instances": len(instances),
                "healthy": healthy,
                "status": instances[0]["status"] if instances else "unknown",
                "last_heartbeat_at": instances[0].get("last_heartbeat_at") if instances else None,
            }
        )
    agents.sort(key=lambda a: a["agent_type"])
    return {
        "agents": agents,
        "agent_count": len(agents),
        "supervisor": {
            "max_parallel": settings.supervisor_max_parallel_agents,
            "task_timeout_seconds": settings.supervisor_task_timeout_seconds,
            "health_check_interval": settings.supervisor_health_check_interval,
        },
    }


@router.get("/realtime")
async def realtime_settings(
    user: CurrentUser = Depends(require_permission(Permission.AGENT_READ)),
) -> dict:
    """WebSocket / live-monitoring parameters. Values are environment-owned."""
    return {
        "websocket": {
            "heartbeat_interval_seconds": settings.ws_heartbeat_interval,
            "classification": "restart_required",
        },
        "monitoring": {
            "enabled": settings.monitoring_enabled,
            "max_connection_seconds": settings.monitoring_max_connection_seconds,
            "classification": "restart_required",
        },
        "management": {
            "enabled": settings.management_enabled,
            "heartbeat_interval_seconds": settings.management_heartbeat_interval_seconds,
            "classification": "restart_required",
        },
    }


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


def _check(name: str, state: str, detail: str) -> dict:
    # state is one of: pass | warn | fail | not_configured
    return {"name": name, "state": state, "detail": detail}


@router.get("/diagnostics")
async def diagnostics(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    supervisor: Supervisor = Depends(get_supervisor),
) -> dict:
    """A subsystem-by-subsystem health board. Never exposes secrets."""
    checks: list[dict] = []

    checks.append(_check("application", "pass", f"{settings.app_name} {settings.app_version}"))

    try:
        await db.execute(text("SELECT 1"))
        checks.append(_check("database", "pass", "Reachable."))
    except Exception:  # noqa: BLE001
        checks.append(_check("database", "fail", "Unreachable."))

    try:
        supervisor.stats  # noqa: B018
        agent_types = supervisor.list_agents()
        checks.append(_check("supervisor", "pass", "Running."))
        if agent_types:
            checks.append(_check("agents", "pass", f"{len(agent_types)} agent type(s) registered."))
        else:
            checks.append(_check("agents", "warn", "No agents registered."))
    except Exception:  # noqa: BLE001
        checks.append(_check("supervisor", "fail", "Unavailable."))
        checks.append(_check("agents", "fail", "Supervisor unavailable."))

    if settings.groq_api_key:
        checks.append(_check("groq", "pass", "API key configured (not tested)."))
    else:
        checks.append(_check("groq", "not_configured", "No API key configured."))

    pqc = capability_report()
    if pqc["pqc_available"]:
        checks.append(_check("pqc", "pass", pqc.get("kem_algorithm") or "Available."))
    else:
        checks.append(_check("pqc", "warn", pqc.get("pqc_unavailable_reason") or "Unavailable."))

    checks.append(
        _check(
            "realtime",
            "pass" if settings.monitoring_enabled else "not_configured",
            f"Heartbeat {settings.ws_heartbeat_interval}s.",
        )
    )

    if settings.threat_feed_directory:
        checks.append(_check("threat_feeds", "pass", "Feed directory configured."))
    else:
        checks.append(_check("threat_feeds", "not_configured", "Running on the built-in baseline."))

    summary = {
        "pass": sum(1 for c in checks if c["state"] == "pass"),
        "warn": sum(1 for c in checks if c["state"] == "warn"),
        "fail": sum(1 for c in checks if c["state"] == "fail"),
        "not_configured": sum(1 for c in checks if c["state"] == "not_configured"),
    }
    overall = "fail" if summary["fail"] else "warn" if summary["warn"] else "pass"
    return {
        "overall": overall,
        "summary": summary,
        "checks": checks,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Configuration history
# ---------------------------------------------------------------------------


@router.get("/history")
async def settings_history(
    limit: int = 50,
    user: CurrentUser = Depends(require_permission(Permission.AUDIT_READ)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Recent configuration changes, drawn from the immutable audit log.

    Scoped to the caller's organization (a super admin sees all). Secret-shaped
    fields are redacted before leaving the server even though the writer never
    stored one.
    """
    capped = max(1, min(int(limit), 200))
    stmt = (
        select(AuditLog)
        .where(AuditLog.action.like(f"{_AUDIT_PREFIX}%"))
        .order_by(desc(AuditLog.created_at))
        .limit(capped)
    )
    if not user.is_super_admin:
        stmt = stmt.where(AuditLog.organization_id == user.organization_id)

    rows = (await db.execute(stmt)).scalars().all()
    return {
        "entries": [
            {
                "id": str(row.id),
                "action": row.action,
                "description": row.description,
                "changed_by": row.actor_name,
                "outcome": row.outcome,
                "before_state": _redact(row.before_state),
                "after_state": _redact(row.after_state),
                "correlation_id": row.request_id,
                "timestamp": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ],
        "count": len(rows),
    }

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog

logger = structlog.get_logger(__name__)


class AuditEngine:
    """
    Centralized, immutable audit trail for every system action.

    Writes AuditLog records to the database and emits structured
    log entries. Called by agents, the supervisor, middleware, and
    API handlers for every security-relevant action.
    """

    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def log(
        self,
        action: str,
        description: str,
        actor_type: str = "system",
        actor_id: Optional[str] = None,
        actor_name: Optional[str] = None,
        organization_id: Optional[uuid.UUID] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        outcome: str = "success",
        severity: str = "info",
        metadata: Optional[dict[str, Any]] = None,
        before_state: Optional[dict[str, Any]] = None,
        after_state: Optional[dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> AuditLog:
        entry = AuditLog(
            actor_type=actor_type,
            actor_id=actor_id,
            actor_name=actor_name,
            organization_id=organization_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            description=description,
            outcome=outcome,
            severity=severity,
            audit_metadata=metadata or {},
            before_state=before_state,
            after_state=after_state,
            ip_address=ip_address,
            request_id=request_id,
        )
        self._db.add(entry)
        await self._db.flush()

        log_fn = {
            "info": logger.info,
            "warning": logger.warning,
            "error": logger.error,
            "critical": logger.critical,
        }.get(severity, logger.info)

        log_fn(
            "audit",
            action=action,
            actor=f"{actor_type}:{actor_id}",
            resource=f"{resource_type}:{resource_id}",
            outcome=outcome,
            description=description,
        )
        return entry

    async def log_agent_action(
        self,
        agent_type: str,
        action: str,
        description: str,
        outcome: str = "success",
        severity: str = "info",
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        organization_id: Optional[uuid.UUID] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AuditLog:
        return await self.log(
            action=action,
            description=description,
            actor_type="agent",
            actor_id=agent_type,
            actor_name=agent_type,
            organization_id=organization_id,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            severity=severity,
            metadata=metadata,
        )

    async def log_user_action(
        self,
        user_id: uuid.UUID,
        user_email: str,
        action: str,
        description: str,
        organization_id: Optional[uuid.UUID] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        outcome: str = "success",
        severity: str = "info",
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        before_state: Optional[dict[str, Any]] = None,
        after_state: Optional[dict[str, Any]] = None,
    ) -> AuditLog:
        return await self.log(
            action=action,
            description=description,
            actor_type="user",
            actor_id=str(user_id),
            actor_name=user_email,
            organization_id=organization_id,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            outcome=outcome,
            severity=severity,
            ip_address=ip_address,
            request_id=request_id,
            metadata=metadata,
            before_state=before_state,
            after_state=after_state,
        )

    async def log_workflow_transition(
        self,
        workflow_id: uuid.UUID,
        finding_id: uuid.UUID,
        from_stage: str,
        to_stage: str,
        triggered_by: str,
        organization_id: uuid.UUID,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AuditLog:
        return await self.log(
            action="workflow.stage.transition",
            description=f"Workflow transitioned from {from_stage} to {to_stage}",
            actor_type="system",
            actor_id=triggered_by,
            organization_id=organization_id,
            resource_type="workflow",
            resource_id=str(workflow_id),
            outcome="success",
            severity="info",
            metadata={
                "from_stage": from_stage,
                "to_stage": to_stage,
                "finding_id": str(finding_id),
                **(metadata or {}),
            },
        )

    async def log_security_event(
        self,
        event_type: str,
        description: str,
        severity: str,
        organization_id: Optional[uuid.UUID] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AuditLog:
        return await self.log(
            action=f"security.{event_type}",
            description=description,
            actor_type="system",
            organization_id=organization_id,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome="blocked" if severity in ("critical", "error") else "success",
            severity=severity,
            metadata=metadata,
        )

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    CurrentUser,
    require_permission,
    resolve_organization_id,
)
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission, permissions_for
from app.core.security import hash_password
from app.database import get_db
from app.models.auth import RefreshToken
from app.models.user import User
from app.services.user_admin import (
    UserAdminError,
    assert_can_assign_role,
    assert_can_manage_user,
    assert_not_last_administrator,
    assert_not_self,
    assert_role_is_known,
    generate_temporary_password,
    validate_password_strength,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/users", tags=["users"])

_EMAIL_PATTERN = r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$"


class CreateUserRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, pattern=_EMAIL_PATTERN)
    role: str
    first_name: Optional[str] = Field(default=None, max_length=100)
    last_name: Optional[str] = Field(default=None, max_length=100)
    # Omit to have a temporary password generated and returned once.
    password: Optional[str] = Field(default=None, min_length=12, max_length=1024)


class UpdateUserRequest(BaseModel):
    first_name: Optional[str] = Field(default=None, max_length=100)
    last_name: Optional[str] = Field(default=None, max_length=100)
    role: Optional[str] = None


class ResetPasswordRequest(BaseModel):
    password: Optional[str] = Field(default=None, min_length=12, max_length=1024)


def _user_to_dict(u: User) -> dict:
    return {
        "id": str(u.id),
        "organization_id": str(u.organization_id),
        "email": u.email,
        "first_name": u.first_name,
        "last_name": u.last_name,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "is_mfa_enabled": u.is_mfa_enabled,
        "must_change_password": u.must_change_password,
        "is_locked": _is_locked(u),
        "failed_login_count": u.failed_login_count,
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "created_at": u.created_at.isoformat(),
        "updated_at": u.updated_at.isoformat(),
    }


def _is_locked(u: User) -> bool:
    if u.locked_until is None:
        return False
    locked_until = u.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > datetime.now(timezone.utc)


def _handle(exc: UserAdminError) -> HTTPException:
    """Map an invariant violation to a 4xx the client can act on."""
    status_code = (
        status.HTTP_403_FORBIDDEN
        if exc.code in ("PRIVILEGE_ESCALATION_BLOCKED", "SELF_ACTION_BLOCKED")
        else status.HTTP_422_UNPROCESSABLE_ENTITY
    )
    return HTTPException(status_code=status_code, detail=exc.message)


async def _load_target(db: AsyncSession, user_id: uuid.UUID, actor: CurrentUser) -> User:
    result = await db.execute(select(User).where(User.id == user_id))
    target = result.scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found")
    # 404 rather than 403 so the endpoint does not confirm that a user id
    # exists in another tenant.
    if not actor.is_super_admin and target.organization_id != actor.organization_id:
        logger.warning(
            "Cross-organization user access blocked: actor %s (org %s) targeted %s (org %s)",
            actor.id,
            actor.organization_id,
            target.id,
            target.organization_id,
        )
        raise HTTPException(status_code=404, detail=f"User {user_id} not found")
    return target


async def _persist(db: AsyncSession, user: User) -> User:
    """
    Flush a mutation and reload the row before serializing it.

    `updated_at` is maintained by the database, so flushing an UPDATE expires
    it. Reading it afterwards would trigger a lazy load from synchronous
    serialization code, which raises MissingGreenlet on an async session.
    """
    await db.flush()
    await db.refresh(user)
    return user


async def _revoke_sessions(db: AsyncSession, user_id: uuid.UUID, reason: str) -> int:
    result = await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
        .values(revoked=True, revoked_at=datetime.now(timezone.utc), revoked_reason=reason)
    )
    return result.rowcount or 0


# ----------------------------------------------------------------------

@router.get("")
async def list_users(
    organization_id: Optional[uuid.UUID] = Query(None),
    role: Optional[str] = Query(None),
    is_active: Optional[bool] = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0, ge=0),
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    org_id = resolve_organization_id(actor, organization_id)

    q = select(User).where(User.organization_id == org_id)
    if role:
        q = q.where(User.role == role)
    if is_active is not None:
        q = q.where(User.is_active.is_(is_active))
    q = q.order_by(User.email).limit(limit).offset(offset)

    users = (await db.execute(q)).scalars().all()
    return {"total": len(users), "users": [_user_to_dict(u) for u in users]}


@router.get("/{user_id}")
async def get_user(
    user_id: uuid.UUID,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    target = await _load_target(db, user_id, actor)
    return {
        **_user_to_dict(target),
        "permissions": sorted(p.value for p in permissions_for(target.role)),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: CreateUserRequest,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Provision a user in the caller's organization.

    When no password is supplied a temporary one is generated and returned
    exactly once. Either way the account must change its password before it
    can use the API, so the provisioning administrator never keeps working
    credentials for someone else's account.
    """
    email = body.email.lower().strip()

    try:
        assert_role_is_known(body.role)
        assert_can_assign_role(actor.role, body.role)
    except UserAdminError as exc:
        raise _handle(exc)

    existing = await db.execute(select(User).where(User.email == email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A user with the email '{email}' already exists.",
        )

    generated = body.password is None
    password = body.password or generate_temporary_password()

    if not generated:
        try:
            validate_password_strength(password, email)
        except UserAdminError as exc:
            raise _handle(exc)

    user = User(
        organization_id=actor.organization_id,
        email=email,
        hashed_password=hash_password(password),
        first_name=body.first_name,
        last_name=body.last_name,
        role=body.role,
        is_active=True,
        must_change_password=True,
    )
    db.add(user)
    await _persist(db, user)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.created",
        description=f"Created user {email} with role '{body.role}'",
        organization_id=actor.organization_id,
        resource_type="user",
        resource_id=str(user.id),
        severity="warning",
        after_state={"email": email, "role": body.role, "is_active": True},
        metadata={"actor_role": actor.role, "password_generated": generated},
    )

    payload = _user_to_dict(user)
    if generated:
        # Shown once and never stored in plaintext.
        payload["temporary_password"] = password
    return payload


@router.patch("/{user_id}")
async def update_user(
    user_id: uuid.UUID,
    body: UpdateUserRequest,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    target = await _load_target(db, user_id, actor)
    before = {"role": target.role, "first_name": target.first_name, "last_name": target.last_name}

    try:
        assert_can_manage_user(actor.role, actor.id, target)

        if body.role is not None and body.role != target.role:
            # Self-promotion is the most direct escalation path, so role
            # changes always require a second administrator.
            assert_not_self(actor.id, target.id, "change the role of")
            assert_can_assign_role(actor.role, body.role)
            await assert_not_last_administrator(
                db, target.organization_id, target, "change this user's role"
            )
    except UserAdminError as exc:
        raise _handle(exc)

    if body.first_name is not None:
        target.first_name = body.first_name
    if body.last_name is not None:
        target.last_name = body.last_name

    role_changed = body.role is not None and body.role != target.role
    if role_changed:
        target.role = body.role
        # Existing access tokens carry the old role. They are rejected by the
        # staleness check on the next request, and revoking refresh tokens
        # stops the session being silently renewed at the previous privilege.
        await _revoke_sessions(db, target.id, "role_changed")

    await _persist(db, target)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.updated",
        description=f"Updated user {target.email}",
        organization_id=target.organization_id,
        resource_type="user",
        resource_id=str(target.id),
        severity="warning" if role_changed else "info",
        before_state=before,
        after_state={
            "role": target.role,
            "first_name": target.first_name,
            "last_name": target.last_name,
        },
        metadata={"actor_role": actor.role, "role_changed": role_changed},
    )
    return _user_to_dict(target)


@router.post("/{user_id}/deactivate")
async def deactivate_user(
    user_id: uuid.UUID,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Disable an account and revoke its sessions.

    Accounts are deactivated rather than deleted so that findings, approvals,
    and audit entries keep pointing at a real user — an approval attributed to
    a deleted id is not an audit trail.
    """
    target = await _load_target(db, user_id, actor)

    try:
        assert_not_self(actor.id, target.id, "deactivate")
        assert_can_manage_user(actor.role, actor.id, target)
        await assert_not_last_administrator(
            db, target.organization_id, target, "deactivate this user"
        )
    except UserAdminError as exc:
        raise _handle(exc)

    if not target.is_active:
        return _user_to_dict(target)

    target.is_active = False
    revoked = await _revoke_sessions(db, target.id, "user_deactivated")
    await _persist(db, target)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.deactivated",
        description=f"Deactivated user {target.email}; {revoked} session(s) revoked",
        organization_id=target.organization_id,
        resource_type="user",
        resource_id=str(target.id),
        severity="warning",
        before_state={"is_active": True},
        after_state={"is_active": False},
        metadata={"sessions_revoked": revoked, "actor_role": actor.role},
    )
    return _user_to_dict(target)


@router.post("/{user_id}/activate")
async def activate_user(
    user_id: uuid.UUID,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    target = await _load_target(db, user_id, actor)

    try:
        assert_can_manage_user(actor.role, actor.id, target)
    except UserAdminError as exc:
        raise _handle(exc)

    target.is_active = True
    target.failed_login_count = 0
    target.locked_until = None
    await _persist(db, target)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.activated",
        description=f"Reactivated user {target.email}",
        organization_id=target.organization_id,
        resource_type="user",
        resource_id=str(target.id),
        severity="warning",
        after_state={"is_active": True},
    )
    return _user_to_dict(target)


@router.post("/{user_id}/unlock")
async def unlock_user(
    user_id: uuid.UUID,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Clear a brute-force lockout without changing the password."""
    target = await _load_target(db, user_id, actor)

    try:
        assert_can_manage_user(actor.role, actor.id, target)
    except UserAdminError as exc:
        raise _handle(exc)

    was_locked = _is_locked(target)
    target.failed_login_count = 0
    target.locked_until = None
    await _persist(db, target)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.unlocked",
        description=f"Cleared the sign-in lockout for {target.email}",
        organization_id=target.organization_id,
        resource_type="user",
        resource_id=str(target.id),
        severity="warning",
        metadata={"was_locked": was_locked},
    )
    return _user_to_dict(target)


@router.post("/{user_id}/reset-password")
async def reset_password(
    user_id: uuid.UUID,
    body: ResetPasswordRequest,
    actor: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Reset another user's password.

    The account is flagged to require a change at next sign-in, so the
    administrator performing the reset does not retain usable credentials for
    it. All existing sessions are revoked, since a reset is usually prompted
    by a suspected compromise.
    """
    target = await _load_target(db, user_id, actor)

    try:
        assert_not_self(actor.id, target.id, "reset the password of")
        assert_can_manage_user(actor.role, actor.id, target)
    except UserAdminError as exc:
        raise _handle(exc)

    generated = body.password is None
    password = body.password or generate_temporary_password()

    if not generated:
        try:
            validate_password_strength(password, target.email)
        except UserAdminError as exc:
            raise _handle(exc)

    target.hashed_password = hash_password(password)
    target.password_changed_at = datetime.now(timezone.utc)
    target.must_change_password = True
    target.failed_login_count = 0
    target.locked_until = None
    revoked = await _revoke_sessions(db, target.id, "password_reset_by_admin")
    await _persist(db, target)

    await AuditEngine(db).log_user_action(
        user_id=actor.id,
        user_email=actor.email,
        action="user.password_reset",
        description=(
            f"Reset the password for {target.email}; {revoked} session(s) revoked"
        ),
        organization_id=target.organization_id,
        resource_type="user",
        resource_id=str(target.id),
        severity="warning",
        metadata={
            "sessions_revoked": revoked,
            "password_generated": generated,
            "actor_role": actor.role,
        },
    )

    result: dict = {"id": str(target.id), "must_change_password": True, "sessions_revoked": revoked}
    if generated:
        result["temporary_password"] = password
    return result

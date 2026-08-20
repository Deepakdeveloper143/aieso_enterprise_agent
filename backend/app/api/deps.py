from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta, timezone
from typing import Callable, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import (
    Permission,
    Role,
    can_approve_risk,
    has_permission,
    permissions_for,
    required_role_for_risk,
    role_rank,
)
from app.core.security import TokenError, TokenType, decode_token
from app.database import get_db
from app.models.user import User
from app.observability.middleware import bind_authenticated_context

logger = logging.getLogger(__name__)

# auto_error=False so a missing header produces our own 401 with a consistent
# body, rather than FastAPI's default 403.
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class CurrentUser:
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    role: str
    must_change_password: bool = False

    @property
    def permissions(self) -> set[Permission]:
        return permissions_for(self.role)

    def has(self, permission: Permission) -> bool:
        return has_permission(self.role, permission)

    @property
    def is_super_admin(self) -> bool:
        return self.role == Role.SUPER_ADMIN.value


def _password_changed_after(changed_at, token_issued_at) -> bool:
    """
    Whether the password changed after this token was issued.

    Tokens carry a sub-second `iat`, so this is an exact comparison. An earlier
    version allowed a one-second tolerance to absorb `iat` truncation, which
    left a window where a password change silently failed to invalidate a live
    token depending on millisecond alignment.
    """
    if changed_at is None:
        return False
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=timezone.utc)
    return changed_at > token_issued_at


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    """
    Resolve the caller from a bearer token.

    The user record is re-read on every request rather than trusted from the
    token alone. A deactivated account or a demotion must take effect
    immediately, not whenever the access token happens to expire.
    """
    if credentials is None or not credentials.credentials:
        raise _unauthorized("Authentication required.")

    try:
        claims = decode_token(credentials.credentials, TokenType.ACCESS)
    except TokenError as exc:
        raise _unauthorized(exc.message)

    result = await db.execute(select(User).where(User.id == claims.user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise _unauthorized("The account for this token no longer exists.")
    if not user.is_active:
        raise _unauthorized("This account has been deactivated.")

    # The token carries a role and org, but the database is authoritative. A
    # token minted before a demotion must not retain the old privileges.
    if user.role != claims.role or user.organization_id != claims.organization_id:
        logger.warning(
            "Token claims are stale for user %s (token role=%s org=%s, actual role=%s org=%s)",
            user.id,
            claims.role,
            claims.organization_id,
            user.role,
            user.organization_id,
        )
        raise _unauthorized("Account details have changed; please sign in again.")

    # A password change or administrator reset invalidates tokens issued before
    # it. Revoking refresh tokens alone would leave a stolen access token usable
    # until it expired, and a reset is usually a response to that exact scenario.
    if _password_changed_after(user.password_changed_at, claims.issued_at):
        raise _unauthorized("Your password has changed; please sign in again.")

    current = CurrentUser(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        role=user.role,
        must_change_password=user.must_change_password,
    )
    request.state.current_user = current

    # Identity joins the correlation context here rather than in the
    # middleware, which runs before any token has been decoded. Once bound it
    # reaches every log record, and the cost meter reads the organization from
    # it — which is what attributes an LLM call made deep inside an agent to
    # the tenant that caused it, without threading the id through every layer.
    bind_authenticated_context(
        organization_id=user.organization_id,
        user_id=user.id,
        actor_role=user.role,
    )
    return current


def require_permission(permission: Permission) -> Callable:
    """
    Dependency factory enforcing a single permission.

    Also the enforcement point for a pending forced password change. Every
    protected endpoint depends on this, while `/auth/me` and
    `/auth/change-password` depend on `get_current_user` directly — so a user
    with a temporary password can do exactly the one thing they need to and
    nothing else.
    """

    async def _check(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.must_change_password:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "You must change your temporary password before using the API. "
                    "POST /api/v1/auth/change-password to continue."
                ),
                headers={"X-Password-Change-Required": "true"},
            )

        if not user.has(permission):
            logger.warning(
                "Permission denied: user %s (role=%s) lacks %s",
                user.id,
                user.role,
                permission.value,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Your role '{user.role}' does not grant '{permission.value}'."
                ),
            )
        return user

    return _check


def require_role(minimum: Role) -> Callable:
    """Dependency factory enforcing a minimum role rank."""

    async def _check(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        from app.core.permissions import ROLE_RANK

        if role_rank(user.role) < ROLE_RANK[minimum]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This action requires the '{minimum.value}' role or higher.",
            )
        return user

    return _check


def assert_can_approve(user: CurrentUser, risk_level: Optional[str]) -> None:
    """
    Enforce risk-tiered approval authority.

    Raises 403 when the caller may decide approvals in general but not one at
    this risk level, so authorizing a high-blast-radius change needs seniority.
    """
    if can_approve_risk(user.role, risk_level):
        return
    required = required_role_for_risk(risk_level)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            f"Approving a '{risk_level}' risk action requires the "
            f"'{required.value}' role or higher; your role is '{user.role}'."
        ),
    )


def resolve_organization_id(
    user: CurrentUser, requested: Optional[uuid.UUID] = None
) -> uuid.UUID:
    """
    Determine which organization a request operates on.

    Scope always comes from the authenticated token. A client-supplied
    organization id is honored only for super admins, and only to select a
    different tenant deliberately — for everyone else, supplying another
    tenant's id is rejected rather than silently ignored, so the attempt is
    visible instead of looking like a successful empty query.
    """
    if requested is None or requested == user.organization_id:
        return user.organization_id

    if user.is_super_admin:
        return requested

    logger.warning(
        "Cross-organization access attempt: user %s (org %s) requested org %s",
        user.id,
        user.organization_id,
        requested,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have access to that organization.",
    )


def assert_same_organization(user: CurrentUser, resource_org_id: uuid.UUID, resource: str) -> None:
    """
    Guard a resource fetched by primary key.

    Filtering by organization in the query is preferred, but where a record is
    loaded by id first, this prevents returning another tenant's data. Answers
    404 rather than 403 so the endpoint does not confirm that the id exists.
    """
    if user.is_super_admin or resource_org_id == user.organization_id:
        return
    logger.warning(
        "Cross-organization %s access blocked for user %s (org %s vs %s)",
        resource,
        user.id,
        user.organization_id,
        resource_org_id,
    )
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{resource} not found")

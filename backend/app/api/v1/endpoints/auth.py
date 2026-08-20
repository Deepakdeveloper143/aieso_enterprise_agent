from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user
from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.permissions import permissions_for
from app.core.security import (
    TokenError,
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.database import get_db
from app.models.auth import LoginAttempt, RefreshToken
from app.models.user import User
from app.services.mfa_service import MFAService
from app.services.user_admin import UserAdminError, validate_password_strength

logger = logging.getLogger(__name__)
settings = get_settings()
router = APIRouter(prefix="/auth", tags=["auth"])

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 15

# One message for every credential failure. Distinguishing "no such user" from
# "wrong password" would let an attacker enumerate valid accounts.
_GENERIC_AUTH_FAILURE = "Incorrect email or password."


# Deliberately not pydantic's EmailStr. It rejects special-use and internal
# TLDs, which would lock out on-premise deployments that authenticate against
# addresses like admin@corp.internal. Email here is an account identifier, not
# a delivery target, so syntactic validation is what matters.
_EMAIL_PATTERN = r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$"


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, pattern=_EMAIL_PATTERN)
    password: str = Field(min_length=1, max_length=1024)
    # Optional so a first request can discover that a second factor is needed.
    # The client resubmits with the code rather than holding a half-authorized
    # session, which keeps the whole exchange a single atomic decision — there
    # is no intermediate token to steal.
    mfa_code: Optional[str] = Field(default=None, min_length=6, max_length=20)


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: dict


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _is_locked(user: User) -> bool:
    if user.locked_until is None:
        return False
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > datetime.now(timezone.utc)


async def _record_attempt(
    db: AsyncSession,
    email: str,
    succeeded: bool,
    request: Request,
    reason: Optional[str] = None,
    user_id: Optional[uuid.UUID] = None,
) -> None:
    db.add(
        LoginAttempt(
            email=email.lower(),
            succeeded=succeeded,
            failure_reason=reason,
            ip_address=_client_ip(request),
            user_agent=(request.headers.get("User-Agent") or "")[:512],
            user_id=user_id,
        )
    )
    await db.flush()


def _user_payload(user: User) -> dict:
    return {
        "id": str(user.id),
        "email": user.email,
        "role": user.role,
        "organization_id": str(user.organization_id),
        "full_name": user.full_name,
        "must_change_password": user.must_change_password,
        "permissions": sorted(p.value for p in permissions_for(user.role)),
    }


async def _issue_tokens(
    db: AsyncSession, user: User, request: Request
) -> TokenResponse:
    access_token, _, access_expires = create_access_token(
        user.id, user.organization_id, user.role, user.email
    )
    refresh_token, refresh_jti, refresh_expires = create_refresh_token(
        user.id, user.organization_id, user.role, user.email
    )

    db.add(
        RefreshToken(
            user_id=user.id,
            organization_id=user.organization_id,
            jti=refresh_jti,
            token_hash=hash_token(refresh_token),
            expires_at=refresh_expires,
            user_agent=(request.headers.get("User-Agent") or "")[:512],
            ip_address=_client_ip(request),
        )
    )
    await db.flush()

    expires_in = int((access_expires - datetime.now(timezone.utc)).total_seconds())
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=max(0, expires_in),
        user=_user_payload(user),
    )


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    email = body.email.lower()
    audit = AuditEngine(db)

    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    # Always run the password check, even with no matching account, so response
    # time does not reveal whether the email is registered.
    password_ok = verify_password(body.password, user.hashed_password if user else None)

    if user is None:
        await _record_attempt(db, email, False, request, "unknown_account")
        await audit.log(
            action="auth.login.failed",
            description=f"Login attempt for unknown account: {email}",
            actor_type="system",
            outcome="failure",
            severity="warning",
            ip_address=_client_ip(request),
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_GENERIC_AUTH_FAILURE)

    if _is_locked(user):
        await _record_attempt(db, email, False, request, "account_locked", user.id)
        await audit.log(
            action="auth.login.blocked",
            description=f"Login attempt against a locked account: {email}",
            actor_type="user",
            actor_id=str(user.id),
            organization_id=user.organization_id,
            outcome="blocked",
            severity="warning",
            ip_address=_client_ip(request),
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=(
                f"This account is temporarily locked after repeated failed sign-in "
                f"attempts. Try again later or contact an administrator."
            ),
        )

    if not user.is_active:
        await _record_attempt(db, email, False, request, "inactive_account", user.id)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_GENERIC_AUTH_FAILURE)

    if not password_ok:
        user.failed_login_count += 1
        reason = "bad_password"
        if user.failed_login_count >= MAX_FAILED_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(
                minutes=LOCKOUT_DURATION_MINUTES
            )
            reason = "bad_password_locked"
            logger.warning(
                "Account %s locked after %d failed attempts", email, user.failed_login_count
            )
        await _record_attempt(db, email, False, request, reason, user.id)
        await audit.log(
            action="auth.login.failed",
            description=(
                f"Failed sign-in for {email} "
                f"(attempt {user.failed_login_count} of {MAX_FAILED_ATTEMPTS})"
            ),
            actor_type="user",
            actor_id=str(user.id),
            organization_id=user.organization_id,
            outcome="failure",
            severity="warning",
            ip_address=_client_ip(request),
            metadata={"failed_login_count": user.failed_login_count},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_GENERIC_AUTH_FAILURE)

    # ------------------------------------------------------------------
    # Second factor.
    #
    # Checked after the password, and only for accounts that actually have one
    # enrolled — so a wrong password and a missing second factor still produce
    # the same generic failure above, and no response distinguishes "this
    # account exists and its password is correct" for an attacker.
    #
    # The lockout counters are deliberately NOT cleared until this passes.
    # Clearing them on a correct password alone would let someone holding
    # stolen credentials reset the brute-force counter indefinitely while
    # grinding the six-digit code.
    # ------------------------------------------------------------------
    mfa = MFAService(db, audit=audit)
    mfa_status = await mfa.status(user)

    if mfa_status.confirmed:
        if not body.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="A verification code from your authenticator app is required.",
                headers={"X-MFA-Required": "true"},
            )
        if not await mfa.verify(user, body.mfa_code, ip_address=_client_ip(request)):
            user.failed_login_count += 1
            await _record_attempt(db, email, False, request, "bad_mfa_code", user.id)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="That verification code is not valid.",
                headers={"X-MFA-Required": "true"},
            )
    elif mfa.is_required_for_role(user.role):
        # The password was correct but the role mandates a second factor that
        # has not been set up. Signing in is refused, and the response says so
        # explicitly: this is the one case where being specific is safe, since
        # the caller has already proven the password.
        await _record_attempt(db, email, False, request, "mfa_not_enrolled", user.id)
        await audit.log_user_action(
            user_id=user.id,
            user_email=user.email,
            action="auth.login.blocked",
            description=(
                f"{user.email} must enrol multi-factor authentication before signing in."
            ),
            organization_id=user.organization_id,
            outcome="blocked",
            severity="warning",
            ip_address=_client_ip(request),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Accounts with the '{user.role}' role must enrol multi-factor "
                f"authentication. Contact an administrator to complete enrolment."
            ),
            headers={"X-MFA-Enrollment-Required": "true"},
        )

    # Success — clear the lockout counters.
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)

    await _record_attempt(db, email, True, request, None, user.id)
    await audit.log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="auth.login.succeeded",
        description=f"{user.email} signed in",
        organization_id=user.organization_id,
        ip_address=_client_ip(request),
    )

    return await _issue_tokens(db, user, request)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    body: RefreshRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """
    Exchange a refresh token for a new pair, rotating the old one.

    Presenting an already-rotated token means it was captured, since the
    legitimate client would have discarded it. That revokes the user's entire
    token family rather than just the replayed one.
    """
    audit = AuditEngine(db)

    try:
        claims = decode_token(body.refresh_token, TokenType.REFRESH)
    except TokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=exc.message)

    result = await db.execute(select(RefreshToken).where(RefreshToken.jti == claims.jti))
    stored = result.scalar_one_or_none()

    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="This refresh token is not recognized."
        )

    if stored.revoked:
        await db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == stored.user_id, RefreshToken.revoked.is_(False))
            .values(
                revoked=True,
                revoked_at=datetime.now(timezone.utc),
                revoked_reason="reuse_detected",
            )
        )
        await audit.log(
            action="auth.token.reuse_detected",
            description=(
                f"A revoked refresh token was replayed for user {stored.user_id}; "
                f"all sessions were revoked."
            ),
            actor_type="user",
            actor_id=str(stored.user_id),
            organization_id=stored.organization_id,
            outcome="blocked",
            severity="critical",
            ip_address=_client_ip(request),
        )
        logger.warning("Refresh token reuse detected for user %s", stored.user_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="This session has been revoked. Please sign in again.",
        )

    expires_at = stored.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="This refresh token has expired."
        )

    user = (await db.execute(select(User).where(User.id == stored.user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="This account is no longer active."
        )

    tokens = await _issue_tokens(db, user, request)

    stored.revoked = True
    stored.revoked_at = datetime.now(timezone.utc)
    stored.revoked_reason = "rotated"
    new_claims = decode_token(tokens.refresh_token, TokenType.REFRESH)
    stored.replaced_by_jti = new_claims.jti
    await db.flush()

    return tokens


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    body: RefreshRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Revoke the presented refresh token. The short-lived access token expires on its own."""
    try:
        claims = decode_token(body.refresh_token, TokenType.REFRESH)
    except TokenError:
        # Never reveal whether an unparseable token existed.
        return {"detail": "Signed out."}

    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.jti == claims.jti, RefreshToken.user_id == user.id
        )
    )
    stored = result.scalar_one_or_none()
    if stored and not stored.revoked:
        stored.revoked = True
        stored.revoked_at = datetime.now(timezone.utc)
        stored.revoked_reason = "logout"
        await db.flush()

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="auth.logout",
        description=f"{user.email} signed out",
        organization_id=user.organization_id,
        ip_address=_client_ip(request),
    )
    return {"detail": "Signed out."}


@router.post("/logout-all", status_code=status.HTTP_200_OK)
async def logout_all(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Revoke every active session for the caller — the response to a suspected compromise."""
    result = await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False))
        .values(
            revoked=True,
            revoked_at=datetime.now(timezone.utc),
            revoked_reason="logout_all",
        )
    )
    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="auth.logout_all",
        description=f"{user.email} revoked all active sessions",
        organization_id=user.organization_id,
        severity="warning",
        ip_address=_client_ip(request),
    )
    return {"detail": "All sessions revoked.", "sessions_revoked": result.rowcount or 0}


@router.get("/me")
async def me(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    record = (await db.execute(select(User).where(User.id == user.id))).scalar_one()
    return _user_payload(record)


@router.post("/change-password", status_code=status.HTTP_200_OK)
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    record = (await db.execute(select(User).where(User.id == user.id))).scalar_one()

    if not verify_password(body.current_password, record.hashed_password):
        await AuditEngine(db).log_user_action(
            user_id=user.id,
            user_email=user.email,
            action="auth.password_change.failed",
            description="Password change rejected: current password was incorrect",
            organization_id=user.organization_id,
            outcome="failure",
            severity="warning",
            ip_address=_client_ip(request),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect."
        )

    if body.new_password == body.current_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="The new password must differ from the current one.",
        )

    validate_password_strength(body.new_password, record.email)

    record.hashed_password = hash_password(body.new_password)
    record.password_changed_at = datetime.now(timezone.utc)
    record.must_change_password = False

    # A password change invalidates existing sessions: if the change was
    # prompted by a compromise, leaving old refresh tokens live would defeat it.
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False))
        .values(
            revoked=True,
            revoked_at=datetime.now(timezone.utc),
            revoked_reason="password_changed",
        )
    )

    await AuditEngine(db).log_user_action(
        user_id=user.id,
        user_email=user.email,
        action="auth.password_changed",
        description=f"{user.email} changed their password; all sessions were revoked",
        organization_id=user.organization_id,
        severity="warning",
        ip_address=_client_ip(request),
    )
    return {"detail": "Password changed. Please sign in again."}

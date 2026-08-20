from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user, require_permission
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.models.user import User
from app.services.mfa_service import MFAService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth/mfa", tags=["authentication"])


class CodeRequest(BaseModel):
    # Long enough for a formatted backup code ("ABCD-EFGH"), short enough that
    # nothing else fits.
    code: str = Field(min_length=6, max_length=20)


async def _load_user(db: AsyncSession, user_id: uuid.UUID) -> User:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account not found."
        )
    return user


@router.get("/status")
async def mfa_status(
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Whether this account has a second factor, and whether it needs one.

    Depends on `get_current_user` rather than `require_permission` so a user
    with a forced password change can still see their MFA state — they may
    need to enrol before anything else becomes available to them.
    """
    user = await _load_user(db, current.id)
    return (await MFAService(db).status(user)).to_dict()


@router.post("/enroll")
async def begin_enrollment(
    request: Request,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Start enrolment and return the provisioning material.

    The secret is returned here and never again. From this point only its
    encrypted form exists, because an endpoint that can re-read an enrolled
    secret is a way to clone the second factor using nothing but a session.
    """
    user = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    challenge = await service.begin_enrollment(user)

    return {
        "secret": challenge.secret,
        "provisioning_uri": challenge.provisioning_uri,
        "issuer": challenge.issuer,
        "account_name": challenge.account_name,
        "digits": challenge.digits,
        "period_seconds": challenge.period_seconds,
        "next_step": (
            "Add the secret to an authenticator app, then POST the current "
            "6-digit code to /auth/mfa/confirm to finish enrolment."
        ),
    }


@router.post("/confirm")
async def confirm_enrollment(
    payload: CodeRequest,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Prove possession of the secret and activate the credential.

    Returns the backup codes. They are shown once and cannot be retrieved
    afterwards — only their hashes are stored, for the same reason passwords
    are hashed: these codes bypass the authenticator entirely.
    """
    user = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    codes = await service.confirm_enrollment(user, payload.code)

    return {
        "enrolled": True,
        "backup_codes": codes,
        "warning": (
            "Store these codes somewhere safe. They are shown only once and "
            "each can be used exactly once if you lose your authenticator."
        ),
    }


@router.post("/verify")
async def verify_code(
    payload: CodeRequest,
    request: Request,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Check a code for an already-authenticated session.

    Used for step-up verification — confirming the person at the keyboard
    before a high-impact action — rather than for login, where the check
    belongs alongside the password so that a wrong second factor and a wrong
    password are indistinguishable to an attacker.
    """
    user = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    verified = await service.verify(
        user, payload.code, ip_address=getattr(request.state, "client_ip", None)
    )
    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That verification code is not valid.",
        )
    return {"verified": True}


@router.post("/backup-codes/regenerate")
async def regenerate_backup_codes(
    payload: CodeRequest,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Issue a new set of backup codes, invalidating the previous ones.

    Requires a current code. Regenerating is what someone does when they think
    the old list leaked, so the previous codes must stop working — and proving
    the live factor is what stops a stolen session doing this.
    """
    user = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    codes = await service.regenerate_backup_codes(user, payload.code)
    return {"backup_codes": codes, "previous_codes_invalidated": True}


@router.post("/disable")
async def disable_mfa(
    payload: CodeRequest,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Turn off multi-factor authentication for this account.

    Requires a valid current code. Without that requirement a stolen session
    could strip the second factor, which would leave MFA protecting only the
    login it had already passed.
    """
    user = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    await service.disable(user, payload.code)
    return {"enrolled": False}


@router.post("/reset/{user_id}")
async def admin_reset(
    user_id: uuid.UUID,
    current: CurrentUser = Depends(require_permission(Permission.USER_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Clear another user's enrolment administratively.

    The recovery path for a lost authenticator with no remaining backup codes.
    It bypasses the code check by definition, which makes it the most sensitive
    operation here — so it is restricted to user administrators, confined to
    the caller's own organization, and audited with both identities.
    """
    target = await _load_user(db, user_id)
    if target.organization_id != current.organization_id and not current.is_super_admin:
        # 404 rather than 403: confirming that a user id exists in another
        # tenant is itself a disclosure.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    performer = await _load_user(db, current.id)
    service = MFAService(db, audit=AuditEngine(db))
    await service.admin_reset(target, performer)

    return {
        "user_id": str(target.id),
        "enrolled": False,
        "note": "The user must enrol a new authenticator before signing in again.",
    }

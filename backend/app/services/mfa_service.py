from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.mfa import (
    EncryptedSecret,
    decrypt_secret,
    encrypt_secret,
    generate_backup_codes,
    generate_totp_secret,
    hash_backup_code,
    provisioning_uri,
    verify_backup_code,
    verify_totp,
)
from app.exceptions import (
    InvalidMFACodeError,
    MFAError,
    MFANotEnrolledError,
)
from app.models.mfa import MFABackupCode, MFACredential
from app.models.user import User
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Verification is cheap for an attacker who already has the password, so a
# six-digit code needs its own attempt limit. Five is well above what a person
# fumbling a code needs and far below what brute force requires: at one attempt
# per fifteen minutes the expected time to guess a six-digit code exceeds a
# decade.
_MAX_FAILED_ATTEMPTS = 5
_LOCKOUT_MINUTES = 15


@dataclass(frozen=True)
class EnrollmentChallenge:
    """
    What the user needs to complete enrolment.

    The secret appears here and is never returned again. It is delivered once,
    at the moment the authenticator needs it, and thereafter only the encrypted
    copy exists — an endpoint that can re-read an enrolled secret is a way to
    clone the second factor using nothing but a session.
    """

    secret: str
    provisioning_uri: str
    issuer: str
    account_name: str
    digits: int
    period_seconds: int


@dataclass(frozen=True)
class MFAStatus:
    enrolled: bool
    confirmed: bool
    required: bool
    method: Optional[str]
    enrolled_at: Optional[datetime]
    last_used_at: Optional[datetime]
    backup_codes_remaining: int
    locked_until: Optional[datetime]

    def to_dict(self) -> dict[str, object]:
        return {
            "enrolled": self.enrolled,
            "confirmed": self.confirmed,
            "required": self.required,
            "method": self.method,
            "enrolled_at": self.enrolled_at.isoformat() if self.enrolled_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "backup_codes_remaining": self.backup_codes_remaining,
            "locked_until": self.locked_until.isoformat() if self.locked_until else None,
        }


class MFAService:
    """
    Enrolment and verification of second authentication factors.

    Sits alongside the password check in the login flow rather than replacing
    any part of it: MFA is an additional gate, and an implementation that lets
    a valid code substitute for a password has removed a factor rather than
    added one.
    """

    def __init__(self, db: AsyncSession, audit: Optional[AuditEngine] = None) -> None:
        self._db = db
        self._audit = audit
        self._settings = get_settings()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Enrolment
    # ------------------------------------------------------------------

    async def begin_enrollment(self, user: User) -> EnrollmentChallenge:
        """
        Generate a secret and return the provisioning material.

        Re-enrolling replaces any unconfirmed credential outright. A confirmed
        one is not replaced — disabling MFA is a separate, audited operation
        that requires proving the existing factor, so enrolment must not become
        a way around it.
        """
        if not self._settings.mfa_enabled:
            raise MFAError(
                "Multi-factor authentication is disabled for this deployment.",
                code="MFA_DISABLED",
            )

        existing = await self._get_credential(user.id)
        if existing is not None and existing.is_confirmed:
            raise MFAError(
                "This account already has multi-factor authentication enabled. "
                "Disable it first to enrol a new authenticator.",
                code="MFA_ALREADY_ENROLLED",
            )

        secret = generate_totp_secret()
        encrypted = encrypt_secret(secret)

        if existing is None:
            existing = MFACredential(
                user_id=user.id,
                organization_id=user.organization_id,
                method="totp",
                secret_ciphertext=encrypted.ciphertext,
                secret_nonce=encrypted.nonce,
                key_version=encrypted.key_version,
            )
            self._db.add(existing)
        else:
            existing.secret_ciphertext = encrypted.ciphertext
            existing.secret_nonce = encrypted.nonce
            existing.key_version = encrypted.key_version
            existing.failed_attempts = 0
            existing.locked_until = None
            existing.last_used_step = None

        await self._db.flush()

        await self._log(
            user,
            "auth.mfa.enrollment_started",
            "Multi-factor enrolment started.",
        )

        return EnrollmentChallenge(
            secret=secret,
            provisioning_uri=provisioning_uri(secret, user.email),
            issuer=self._settings.mfa_issuer,
            account_name=user.email,
            digits=self._settings.mfa_totp_digits,
            period_seconds=self._settings.mfa_totp_period_seconds,
        )

    async def confirm_enrollment(self, user: User, code: str) -> list[str]:
        """
        Prove possession of the secret and activate the credential.

        Returns the backup codes, which are shown once and never retrievable
        again. Generating them here rather than at `begin_enrollment` means a
        user who abandons enrolment midway is not left holding recovery codes
        for a factor that was never activated.
        """
        credential = await self._require_credential(user.id)
        self._assert_not_locked(credential)

        secret = decrypt_secret(
            EncryptedSecret(
                ciphertext=credential.secret_ciphertext,
                nonce=credential.secret_nonce,
                key_version=credential.key_version,
            )
        )

        result = verify_totp(secret, code, last_used_step=credential.last_used_step)
        if not result.valid:
            await self._record_failure(user, credential, "enrollment_confirmation")
            raise InvalidMFACodeError()

        now = datetime.now(timezone.utc)
        credential.confirmed_at = credential.confirmed_at or now
        credential.last_used_step = result.step
        credential.last_used_at = now
        credential.failed_attempts = 0
        credential.locked_until = None

        codes = await self._issue_backup_codes(user, credential)

        user.is_mfa_enabled = True
        await self._db.flush()

        self._instruments.auth_attempts.inc(outcome="mfa_enrolled")
        await self._log(
            user,
            "auth.mfa.enrolled",
            "Multi-factor authentication enabled.",
        )
        logger.info("MFA enrolment confirmed for user %s.", user.id)
        return codes

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    async def verify(
        self,
        user: User,
        code: str,
        ip_address: Optional[str] = None,
    ) -> bool:
        """
        Check a submitted code, accepting either a TOTP or a backup code.

        Returns False rather than raising for an incorrect code, so the caller
        can fold it into the same generic "those credentials are not valid"
        response the password check produces. Distinguishing "wrong password"
        from "wrong second factor" confirms to an attacker that the password
        they hold is correct.
        """
        credential = await self._get_credential(user.id)
        if credential is None or not credential.is_confirmed:
            raise MFANotEnrolledError()

        self._assert_not_locked(credential)

        secret = decrypt_secret(
            EncryptedSecret(
                ciphertext=credential.secret_ciphertext,
                nonce=credential.secret_nonce,
                key_version=credential.key_version,
            )
        )
        result = verify_totp(secret, code, last_used_step=credential.last_used_step)

        now = datetime.now(timezone.utc)
        if result.valid:
            credential.last_used_step = result.step
            credential.last_used_at = now
            credential.failed_attempts = 0
            credential.locked_until = None
            await self._db.flush()
            self._instruments.auth_attempts.inc(outcome="mfa_success")
            await self._log(user, "auth.mfa.verified", "Second factor verified.")
            return True

        # Only after the TOTP fails, because a backup code is single-use and
        # checking it first would consume one every time a user simply mistyped
        # their authenticator code.
        if await self._consume_backup_code(user, credential, code, ip_address):
            credential.last_used_at = now
            credential.failed_attempts = 0
            credential.locked_until = None
            await self._db.flush()
            self._instruments.auth_attempts.inc(outcome="mfa_backup_code")
            await self._log(
                user,
                "auth.mfa.backup_code_used",
                "A single-use backup code was consumed.",
                severity="warning",
            )
            return True

        await self._record_failure(user, credential, "verification", ip_address)
        return False

    # ------------------------------------------------------------------
    # Management
    # ------------------------------------------------------------------

    async def disable(self, user: User, code: str) -> None:
        """
        Turn off MFA, requiring the current factor to do so.

        Demanding a valid code here is the point: without it, a stolen session
        is enough to strip the second factor, which makes MFA protect only the
        login it was already past.
        """
        credential = await self._require_credential(user.id)
        if credential.is_confirmed and not await self.verify(user, code):
            raise InvalidMFACodeError()

        await self._db.delete(credential)
        user.is_mfa_enabled = False
        user.mfa_secret = None
        await self._db.flush()

        await self._log(
            user,
            "auth.mfa.disabled",
            "Multi-factor authentication disabled.",
            severity="warning",
        )
        logger.warning("MFA disabled for user %s.", user.id)

    async def regenerate_backup_codes(self, user: User, code: str) -> list[str]:
        """Replace the backup code set, proving the current factor first."""
        credential = await self._require_credential(user.id)
        if not await self.verify(user, code):
            raise InvalidMFACodeError()
        codes = await self._issue_backup_codes(user, credential)
        await self._log(
            user,
            "auth.mfa.backup_codes_regenerated",
            "Backup codes regenerated; previous codes invalidated.",
            severity="warning",
        )
        return codes

    async def admin_reset(self, target: User, performed_by: User) -> None:
        """
        Remove a user's MFA enrolment administratively.

        The recovery path for a lost authenticator. It bypasses the code check
        by design, which makes it the most sensitive operation here — so it is
        audited with both identities, and the caller is responsible for
        enforcing that only an administrator reaches it.
        """
        credential = await self._get_credential(target.id)
        if credential is not None:
            await self._db.delete(credential)
        target.is_mfa_enabled = False
        target.mfa_secret = None
        await self._db.flush()

        if self._audit:
            await self._audit.log_user_action(
                user_id=performed_by.id,
                user_email=performed_by.email,
                action="auth.mfa.admin_reset",
                description=(
                    f"Administrator reset multi-factor authentication for {target.email}."
                ),
                organization_id=target.organization_id,
                resource_type="user",
                resource_id=str(target.id),
                severity="warning",
            )
        logger.warning(
            "MFA administratively reset for %s by %s.", target.email, performed_by.email
        )

    async def status(self, user: User) -> MFAStatus:
        credential = await self._get_credential(user.id)
        remaining = 0
        if credential is not None:
            remaining = int(
                (
                    await self._db.execute(
                        select(func.count(MFABackupCode.id)).where(
                            MFABackupCode.credential_id == credential.id,
                            MFABackupCode.used.is_(False),
                        )
                    )
                ).scalar_one()
                or 0
            )

        return MFAStatus(
            enrolled=credential is not None,
            confirmed=bool(credential and credential.is_confirmed),
            required=self.is_required_for_role(user.role),
            method=credential.method if credential else None,
            enrolled_at=credential.confirmed_at if credential else None,
            last_used_at=credential.last_used_at if credential else None,
            backup_codes_remaining=remaining,
            locked_until=credential.locked_until if credential else None,
        )

    def is_required_for_role(self, role: str) -> bool:
        """
        Whether MFA is mandatory for `role`.

        Configured by role rather than globally, because the roles that can
        authorize remediation on production endpoints are the ones where a
        stolen password has real blast radius — and mandating it for a
        read-only executive dashboard user mostly generates support tickets.
        """
        if not self._settings.mfa_enabled:
            return False
        return (role or "").lower() in self._settings.mfa_required_roles

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    async def _get_credential(self, user_id: uuid.UUID) -> Optional[MFACredential]:
        return (
            await self._db.execute(
                select(MFACredential).where(MFACredential.user_id == user_id)
            )
        ).scalar_one_or_none()

    async def _require_credential(self, user_id: uuid.UUID) -> MFACredential:
        credential = await self._get_credential(user_id)
        if credential is None:
            raise MFANotEnrolledError()
        return credential

    @staticmethod
    def _assert_not_locked(credential: MFACredential) -> None:
        locked_until = credential.locked_until
        if locked_until is None:
            return
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > datetime.now(timezone.utc):
            raise MFAError(
                "Too many incorrect verification codes. Try again shortly.",
                code="MFA_LOCKED",
            )

    async def _record_failure(
        self,
        user: User,
        credential: MFACredential,
        stage: str,
        ip_address: Optional[str] = None,
    ) -> None:
        credential.failed_attempts = (credential.failed_attempts or 0) + 1
        if credential.failed_attempts >= _MAX_FAILED_ATTEMPTS:
            credential.locked_until = datetime.now(timezone.utc) + timedelta(
                minutes=_LOCKOUT_MINUTES
            )
            credential.failed_attempts = 0
            logger.warning(
                "MFA locked for user %s after %d failed attempts.",
                user.id,
                _MAX_FAILED_ATTEMPTS,
            )
        await self._db.flush()

        self._instruments.auth_attempts.inc(outcome="mfa_failure")
        await self._log(
            user,
            "auth.mfa.failed",
            f"Incorrect verification code during {stage}.",
            severity="warning",
            outcome="failure",
            ip_address=ip_address,
        )

    async def _issue_backup_codes(
        self, user: User, credential: MFACredential
    ) -> list[str]:
        """
        Replace the backup code set.

        Existing codes are removed rather than kept alongside the new ones:
        regenerating is what someone does when they believe the old list was
        exposed, and leaving those codes valid would defeat the reason for
        regenerating.
        """
        existing = (
            await self._db.execute(
                select(MFABackupCode).where(MFABackupCode.credential_id == credential.id)
            )
        ).scalars().all()
        for old in existing:
            await self._db.delete(old)

        codes = generate_backup_codes()
        for code in codes:
            self._db.add(
                MFABackupCode(
                    credential_id=credential.id,
                    user_id=user.id,
                    code_hash=hash_backup_code(code),
                )
            )
        await self._db.flush()
        return codes

    async def _consume_backup_code(
        self,
        user: User,
        credential: MFACredential,
        code: str,
        ip_address: Optional[str],
    ) -> bool:
        candidates = (
            await self._db.execute(
                select(MFABackupCode).where(
                    MFABackupCode.credential_id == credential.id,
                    MFABackupCode.used.is_(False),
                )
            )
        ).scalars().all()

        for candidate in candidates:
            if verify_backup_code(code, candidate.code_hash):
                candidate.used = True
                candidate.used_at = datetime.now(timezone.utc)
                candidate.used_ip = ip_address
                await self._db.flush()
                return True
        return False

    async def _log(
        self,
        user: User,
        action: str,
        description: str,
        severity: str = "info",
        outcome: str = "success",
        ip_address: Optional[str] = None,
    ) -> None:
        if self._audit is None:
            return
        await self._audit.log_user_action(
            user_id=user.id,
            user_email=user.email,
            action=action,
            description=description,
            organization_id=user.organization_id,
            resource_type="user",
            resource_id=str(user.id),
            outcome=outcome,
            severity=severity,
            ip_address=ip_address,
        )

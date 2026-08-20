from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import UUIDType


class MFACredential(AuditableMixin, Base):
    """
    A user's second authentication factor.

    Held in its own table rather than as columns on `users` for two reasons.
    The shared secret is a credential in its own right — anyone holding it can
    generate valid codes indefinitely — so it belongs somewhere that can be
    queried, exported, and backed up separately from ordinary profile data.
    And enrolment has states that a single nullable column cannot express:
    a secret that has been generated but not yet proven by the user must not
    satisfy an MFA requirement, or a failed enrolment would lock the account
    out of its own recovery.

    The secret is stored encrypted, never in plaintext. A database disclosure
    that yields TOTP secrets defeats the entire second factor, and the password
    hashes sitting in the same dump are already assumed compromised in that
    scenario — so the second factor has to survive it.
    """

    __tablename__ = "mfa_credentials"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    method: Mapped[str] = mapped_column(String(20), nullable=False, default="totp")

    # AES-256-GCM ciphertext and nonce, base64-encoded for portability across
    # database backends. `key_version` records which derivation of the
    # application key produced it, so the signing key can be rotated without
    # invalidating every enrolment at once.
    secret_ciphertext: Mapped[str] = mapped_column(String(512), nullable=False)
    secret_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Null until the user has proven possession by submitting a valid code.
    # An unconfirmed credential never satisfies an MFA requirement.
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # The last TOTP time step accepted for this credential. A code stays valid
    # for its whole window, so without this an attacker who observes one — over
    # the shoulder, or in a phishing proxy — can replay it within the same
    # window. Refusing any step at or below the last one accepted closes that.
    last_used_step: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Verification is cheap, so an attacker holding a password can brute-force
    # a six-digit code given enough attempts. Counted per credential, and
    # separately from the password lockout so exhausting one does not reveal
    # anything about the other.
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    label: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    backup_codes: Mapped[list["MFABackupCode"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan"
    )

    __table_args__ = (
        # One credential per user. Multiple authenticators is a reasonable
        # feature, but it changes what "MFA is enrolled" means and how removal
        # works, so it is a deliberate future change rather than an accident of
        # a missing constraint.
        UniqueConstraint("user_id", name="uq_mfa_credential_user"),
    )

    @property
    def is_confirmed(self) -> bool:
        return self.confirmed_at is not None

    def __repr__(self) -> str:
        return (
            f"<MFACredential user={self.user_id} method={self.method!r} "
            f"confirmed={self.is_confirmed}>"
        )


class MFABackupCode(AuditableMixin, Base):
    """
    A single-use recovery code.

    Stored as a hash for the same reason passwords are: these codes bypass the
    authenticator entirely, so a readable copy in the database is a standing
    backdoor into every MFA-protected account.

    Single-use is enforced by recording consumption rather than deleting the
    row — a used code that reappears is evidence the code list leaked, and
    deleting it would discard exactly the record needed to notice.
    """

    __tablename__ = "mfa_backup_codes"

    credential_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("mfa_credentials.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    used_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    credential: Mapped[MFACredential] = relationship(back_populates="backup_codes")

    def __repr__(self) -> str:
        return f"<MFABackupCode user={self.user_id} used={self.used}>"

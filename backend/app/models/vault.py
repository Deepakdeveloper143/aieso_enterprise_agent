from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class VaultKey(AuditableMixin, Base):
    """
    A key-encryption key for one organization.

    Envelope encryption: each secret gets its own data key, and that data key is
    wrapped by this KEK. Rotating a KEK then means rewrapping data keys rather
    than re-encrypting every secret — which is the difference between a rotation
    that takes seconds and one nobody ever performs.

    The KEK's own secret material is itself encrypted, by a key derived from the
    application signing key. The vault is therefore only as strong as
    `SECRET_KEY`, which is stated plainly rather than implied: a deployment that
    wants a stronger boundary puts the KEK in an HSM and implements the
    `KeyProvider` interface instead.
    """

    __tablename__ = "vault_keys"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Monotonic per organization. A secret records which version wrapped it, so
    # rotation can proceed lazily without a flag day.
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(60), nullable=False)

    # ML-KEM public key, and the secret key sealed with the derived application
    # key. Public material is stored in the clear because it is public.
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    sealed_secret_key: Mapped[str] = mapped_column(Text, nullable=False)
    sealed_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    # Which derivation of the application key sealed it, so the signing key can
    # be rotated without invalidating every vault at once.
    seal_key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    # Retired keys are kept, not deleted: secrets wrapped under an old version
    # remain readable until they are rewrapped, and deleting the key would
    # destroy the data rather than rotate it.
    retired_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    rotated_from_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    __table_args__ = (
        UniqueConstraint("organization_id", "version", name="uq_vault_key_version"),
    )

    def __repr__(self) -> str:
        return f"<VaultKey org={self.organization_id} v{self.version} primary={self.is_primary}>"


class VaultSecret(AuditableMixin, Base):
    """
    One protected value.

    The plaintext is never stored and never returned by a listing — only a
    deliberate, audited read produces it. Everything else about the secret
    (name, type, rotation age, who last read it) is queryable, because those are
    the questions asked far more often than "what is the value", and answering
    them should not require decrypting anything.
    """

    __tablename__ = "vault_secrets"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Stable, human-meaningful identity — "smtp/password", "twilio/auth_token".
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # api_key | password | certificate | private_key | token | connection_string
    # | document_key | generic
    secret_type: Mapped[str] = mapped_column(
        String(40), nullable=False, default="generic", index=True
    )
    description: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    # The sealed value: an ML-KEM envelope whose data key is wrapped by the KEK
    # named in `key_version`.
    envelope: Mapped[dict] = mapped_column(JSONBType, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)

    # Size of the plaintext, recorded at write time. Lets the console show
    # something useful about a secret without opening it.
    plaintext_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Digest of the plaintext, so a caller can confirm a value is unchanged —
    # or that a rotation actually changed it — without decrypting.
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    # Rotation posture. `rotate_after_days` is per secret because an API key and
    # a TLS private key have very different reasonable lifetimes.
    rotate_after_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    last_accessed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    access_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # Roles permitted to read this secret. Empty means the vault's default,
    # which is deliberately restrictive — see VaultService.
    allowed_roles: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    tags: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_vault_secret_name"),
        Index("ix_vault_secrets_org_type", "organization_id", "secret_type"),
    )

    def __repr__(self) -> str:
        # Deliberately says nothing about the value. A repr lands in tracebacks
        # and debugger output, which is exactly where a secret must not appear.
        return f"<VaultSecret name={self.name!r} type={self.secret_type!r} v{self.version}>"


class VaultAccessLog(AuditableMixin, Base):
    """
    Every attempt to read or write a secret, successful or not.

    Separate from the general audit log so vault access can be queried and
    retained on its own terms — it is the record an auditor asks for first, and
    scanning the whole audit trail to reconstruct it is both slow and easy to
    get subtly wrong.

    Refusals are recorded as prominently as successes. A denied read is the more
    interesting event: it means someone asked for something they were not
    entitled to.
    """

    __tablename__ = "vault_access_logs"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    secret_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("vault_secrets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Retained even when the secret row is gone, so a deletion cannot erase the
    # history of who read it.
    secret_name: Mapped[str] = mapped_column(String(255), nullable=False)

    action: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    # read | write | rotate | delete | rewrap
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success", index=True)
    # success | denied | not_found | error
    denial_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    actor_type: Mapped[str] = mapped_column(String(20), nullable=False, default="user")
    actor_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    actor_role: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    # What asked for it — 'notification', 'plugin:slack', 'api'. A secret read
    # by a component that has no business with it is the signal worth catching.
    purpose: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)

    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    __table_args__ = (
        Index("ix_vault_access_org_created", "organization_id", "created_at"),
        Index("ix_vault_access_outcome", "organization_id", "outcome"),
    )

    def __repr__(self) -> str:
        return (
            f"<VaultAccessLog {self.action} {self.secret_name!r} "
            f"outcome={self.outcome!r}>"
        )


class ProtectedDocument(AuditableMixin, Base):
    """
    A document sealed by the vault, retrievable with a recovery identifier.

    The recovery identifier is a *lookup token*, not a key. Only its digest is
    stored, and the material that actually opens the document is the wrapped
    data key held here — so possessing a recovery id is necessary but not
    sufficient: the caller must also authenticate and be authorized.

    Making the recovery id the key itself would be simpler and considerably
    worse: it would travel in URLs and support tickets, and anyone who saw one
    would hold decryption authority forever.
    """

    __tablename__ = "protected_documents"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    classification: Mapped[str] = mapped_column(
        String(30), nullable=False, default="confidential", index=True
    )
    # public | internal | confidential | restricted | secret

    envelope: Mapped[dict] = mapped_column(JSONBType, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)

    recovery_id_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    # SHA-256 of the original bytes, checked after decryption. Detects both
    # tampering the AEAD would already catch and corruption introduced after
    # decryption, which it would not.
    document_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    # What the sensitive-data classifier found, so a reviewer can see why the
    # document was classified as it was without opening it.
    detected_categories: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)

    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    recovered_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_recovered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    def __repr__(self) -> str:
        return f"<ProtectedDocument filename={self.filename!r} class={self.classification!r}>"

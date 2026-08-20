from __future__ import annotations

"""
Quantum-Safe Secure Share — domain entities.

The foundation for sharing a file with quantum-safe encryption, reusing the
platform's existing crypto (`app.agents.quantum.pqc`), vault, auth, RBAC, and
audit. These models hold **metadata and protected references only**: never a
plaintext encryption key, never a private key, never the raw share secret.

- `SecureFile`        — one uploaded, encrypted file and where its key material lives.
- `FileCryptoMetadata`— the algorithm identifiers and non-secret crypto parameters.
- `SecureShare`       — one grant of access to a file: to whom, until when, how often.
- `SecureShareEvent`  — the domain event log for a file/share, alongside the org audit trail.
"""

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import AuditableMixin
from app.models.types import JSONBType, UUIDType


class SecureFile(AuditableMixin, Base):
    """
    An uploaded file held encrypted at rest.

    `storage_reference` is an opaque internal handle (e.g. a protected-document
    id or an object key in a private bucket) — never a public URL. The actual
    AES key is never here: `crypto_key_reference` names the vault entry that
    protects the per-file KEM secret key, and the key is recovered through the
    vault at decrypt time under an audited access.
    """

    __tablename__ = "secure_files"

    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Opaque, internal. Not a public URL and not a path that reveals content.
    storage_reference: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(400), nullable=False)
    content_type: Mapped[str] = mapped_column(String(160), nullable=False, default="application/octet-stream")
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    # public | internal | confidential | restricted
    classification: Mapped[str] = mapped_column(String(20), nullable=False, default="internal")
    # uploading | scanning | classifying | encrypting | stored | failed |
    # blocked | malware_detected  (the lifecycle states the sender UI shows)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="uploading", index=True)

    # Algorithm identifiers and protected key material references. The key
    # itself is never stored here; only the vault reference and version.
    crypto_algorithm: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    crypto_key_reference: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    crypto_key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    def __repr__(self) -> str:
        return f"<SecureFile id={self.id} status={self.status!r} class={self.classification!r}>"


class FileCryptoMetadata(AuditableMixin, Base):
    """
    Non-secret cryptographic parameters for one encrypted file.

    Records *which* algorithms produced the ciphertext and the public,
    integrity-checked parameters needed to decrypt it later (the KEM ciphertext
    and AES-GCM nonce are not secrets). No plaintext key ever lands here.
    """

    __tablename__ = "file_crypto_metadata"

    secure_file_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("secure_files.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kem_algorithm: Mapped[str] = mapped_column(String(40), nullable=False, default="ML-KEM-768")
    kdf_algorithm: Mapped[str] = mapped_column(String(40), nullable=False, default="HKDF-SHA-256")
    symmetric_algorithm: Mapped[str] = mapped_column(String(40), nullable=False, default="AES-256-GCM")
    signature_algorithm: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    crypto_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    # Reference to the vault-held KEM secret key. Never the key.
    key_reference: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # Public, non-secret envelope parameters (KEM ciphertext, nonce, tag length)
    # — populated by the encryption phase. Nonces and KEM ciphertext are not
    # secrets; the AES key derived from the shared secret is what stays hidden.
    envelope_metadata: Mapped[Optional[dict]] = mapped_column(JSONBType, nullable=True, default=dict)
    signature_present: Mapped[bool] = mapped_column(nullable=False, default=False)

    __table_args__ = (
        UniqueConstraint("secure_file_id", name="uq_file_crypto_metadata_file"),
    )

    def __repr__(self) -> str:
        return f"<FileCryptoMetadata file={self.secure_file_id} kem={self.kem_algorithm!r}>"


class SecureShare(AuditableMixin, Base):
    """
    One grant of access to a `SecureFile`.

    The redemption secret is **not** stored — only `token_hash`, a hash of it,
    so a database read cannot redeem a share. `share_reference` is a separate
    human-friendly label (e.g. A7K9-X2MP-Q4RT) that is *not* sufficient to
    decrypt: it identifies the share, the secret authorizes it, and neither is
    the encryption key.
    """

    __tablename__ = "secure_shares"

    secure_file_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("secure_files.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The intended recipient. Resolved to a user where one exists; the email is
    # kept so a share can be addressed before the recipient has signed in.
    recipient_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    recipient_email: Mapped[str] = mapped_column(String(320), nullable=False)

    # Human-friendly, non-secret reference. Unique per organization.
    share_reference: Mapped[str] = mapped_column(String(40), nullable=False)
    # Hash of the redemption secret. The raw secret is shown once and never stored.
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    # active | revoked | expired | exhausted
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active", index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    max_downloads: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    downloads_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Failed redemption attempts, for brute-force detection and rate limiting.
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    revoked_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    __table_args__ = (
        UniqueConstraint("organization_id", "share_reference", name="uq_secure_share_reference"),
        Index("ix_secure_shares_recipient_status", "recipient_user_id", "status"),
    )

    def __repr__(self) -> str:
        return f"<SecureShare id={self.id} status={self.status!r} ref={self.share_reference!r}>"


class SecureShareEvent(AuditableMixin, Base):
    """
    The domain event log for secure files and shares.

    Kept alongside the org-wide immutable `audit_logs` (which the sensitive
    actions also write to) because "show the history of *this* share" is a
    per-resource query the generic audit trail is not shaped for. Never stores
    plaintext, keys, or the raw token.
    """

    __tablename__ = "secure_share_events"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    secure_file_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("secure_files.id", ondelete="SET NULL"), nullable=True, index=True
    )
    secure_share_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("secure_shares.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # upload | scan | classification | encryption | share_created |
    # redeem_attempt | authorized | denied | decrypt | download | revoked |
    # expired | integrity_failure | malware_detected
    event_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success")
    # success | failure | blocked
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    correlation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)

    def __repr__(self) -> str:
        return f"<SecureShareEvent {self.event_type!r} outcome={self.outcome!r}>"

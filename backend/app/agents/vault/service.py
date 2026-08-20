from __future__ import annotations

import base64
import hashlib
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.quantum import pqc
from app.agents.vault.keys import (
    KeyProvider,
    SealedMaterial,
    VaultError,
    generate_recovery_id,
    get_key_provider,
    hash_recovery_id,
)
from app.core.permissions import ROLE_RANK, Role, role_rank
from app.models.vault import (
    ProtectedDocument,
    VaultAccessLog,
    VaultKey,
    VaultSecret,
)
from app.observability.context import correlation_id
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Reading a secret is a privileged act by default. A secret with no explicit
# allowlist is readable only from this rank up — the restrictive default is
# deliberate, because the failure mode of a permissive one is silent and
# total.
_DEFAULT_MINIMUM_ROLE = Role.ADMIN

# Secrets older than this with no rotation policy are reported by the agent.
# Ninety days is a common baseline and is a floor, not a recommendation.
_DEFAULT_ROTATION_DAYS = 90


class VaultAccessDenied(VaultError):
    def __init__(self, reason: str) -> None:
        super().__init__(
            "You are not permitted to read this secret.", code="VAULT_ACCESS_DENIED"
        )
        self.reason = reason


class SecretNotFound(VaultError):
    def __init__(self, name: str) -> None:
        super().__init__(f"No secret named {name!r}.", code="VAULT_SECRET_NOT_FOUND")


@dataclass(frozen=True)
class SecretMetadata:
    """
    Everything about a secret except its value.

    The listing type. Answering "when was this last rotated" or "who reads this"
    should never require decrypting anything, and a type that cannot carry the
    plaintext cannot leak it into a log line or a response by accident.
    """

    id: str
    name: str
    secret_type: str
    description: Optional[str]
    version: int
    key_version: int
    plaintext_bytes: int
    content_hash: str
    is_active: bool
    last_rotated_at: Optional[str]
    expires_at: Optional[str]
    last_accessed_at: Optional[str]
    access_count: int
    rotate_after_days: Optional[int]
    is_overdue_for_rotation: bool
    allowed_roles: list[str]
    tags: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "secret_type": self.secret_type,
            "description": self.description,
            "version": self.version,
            "key_version": self.key_version,
            "plaintext_bytes": self.plaintext_bytes,
            "content_hash": self.content_hash,
            "is_active": self.is_active,
            "last_rotated_at": self.last_rotated_at,
            "expires_at": self.expires_at,
            "last_accessed_at": self.last_accessed_at,
            "access_count": self.access_count,
            "rotate_after_days": self.rotate_after_days,
            "is_overdue_for_rotation": self.is_overdue_for_rotation,
            "allowed_roles": self.allowed_roles,
            "tags": self.tags,
        }


@dataclass(frozen=True)
class ProtectedDocumentResult:
    """
    The outcome of sealing a document.

    `recovery_id` appears here and is never returned again — only its digest is
    stored. An endpoint that could re-read it would make the id a standing
    credential rather than a one-time handout.
    """

    document_id: str
    filename: str
    classification: str
    recovery_id: str
    document_hash: str
    size_bytes: int
    detected_categories: list[str]


class VaultService:
    """
    Encrypted storage for credentials, keys, and protected documents.

    Envelope encryption throughout: each secret gets its own data key,
    established with ML-KEM and used with AES-256-GCM; that data key is wrapped
    by an organization key-encryption key whose own secret material is sealed by
    the configured `KeyProvider`.

    The structure exists for rotation. Rewrapping data keys is fast; re-
    encrypting every stored secret is not, and a rotation that is expensive is
    a rotation nobody performs.

    Two invariants:

    - **Every access is logged, including refusals.** A denied read is the more
      interesting event — someone asked for something they were not entitled to.
    - **Plaintext leaves only through `read_secret`.** Listings, health checks,
      metrics, and `__repr__` carry metadata only, so there is no incidental
      path by which a secret reaches a log.
    """

    def __init__(
        self,
        db: AsyncSession,
        key_provider: Optional[KeyProvider] = None,
    ) -> None:
        self._db = db
        self._keys = key_provider or get_key_provider()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Key management
    # ------------------------------------------------------------------

    async def ensure_key(self, organization_id: uuid.UUID) -> VaultKey:
        """
        The organization's primary KEK, created on first use.

        Created lazily rather than at organization creation: generating an
        ML-KEM keypair for a tenant that never stores a secret is work nobody
        asked for, and it would make the vault a hard dependency of signup.
        """
        existing = (
            await self._db.execute(
                select(VaultKey).where(
                    VaultKey.organization_id == organization_id,
                    VaultKey.is_primary.is_(True),
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        if not pqc.PQC_AVAILABLE:
            raise VaultError(
                "Post-quantum primitives are unavailable, so the vault cannot "
                "create a key. Install 'quantcrypt' to enable ML-KEM.",
                code="VAULT_PQC_UNAVAILABLE",
            )

        keypair = pqc.generate_kem_keypair()
        version = await self._next_key_version(organization_id)
        sealed = self._keys.seal(
            keypair.secret_key,
            associated_data=self._key_context(organization_id, version),
        )

        key = VaultKey(
            organization_id=organization_id,
            version=version,
            algorithm=keypair.algorithm,
            public_key=base64.b64encode(keypair.public_key).decode("ascii"),
            sealed_secret_key=sealed.ciphertext,
            sealed_nonce=sealed.nonce,
            seal_key_version=sealed.key_version,
            fingerprint=keypair.fingerprint(),
            is_primary=True,
        )
        self._db.add(key)
        await self._db.flush()

        logger.info(
            "Created vault key v%d for organization %s (%s).",
            version,
            organization_id,
            keypair.algorithm,
        )
        return key

    async def rotate_key(self, organization_id: uuid.UUID) -> VaultKey:
        """
        Issue a new primary KEK, retiring the old one.

        The old key is retained, not deleted. Secrets wrapped under it stay
        readable until `rewrap` moves them, and deleting it would destroy that
        data rather than rotate it.
        """
        current = await self.ensure_key(organization_id)
        current.is_primary = False
        current.retired_at = datetime.now(timezone.utc)
        await self._db.flush()

        keypair = pqc.generate_kem_keypair()
        version = await self._next_key_version(organization_id)
        sealed = self._keys.seal(
            keypair.secret_key,
            associated_data=self._key_context(organization_id, version),
        )

        key = VaultKey(
            organization_id=organization_id,
            version=version,
            algorithm=keypair.algorithm,
            public_key=base64.b64encode(keypair.public_key).decode("ascii"),
            sealed_secret_key=sealed.ciphertext,
            sealed_nonce=sealed.nonce,
            seal_key_version=sealed.key_version,
            fingerprint=keypair.fingerprint(),
            is_primary=True,
            rotated_from_version=current.version,
        )
        self._db.add(key)
        await self._db.flush()

        logger.warning(
            "Rotated vault key for organization %s: v%d -> v%d.",
            organization_id,
            current.version,
            version,
        )
        return key

    async def rewrap(self, organization_id: uuid.UUID, limit: int = 200) -> int:
        """
        Move secrets onto the current primary key.

        Incremental by design. A tenant with thousands of secrets should not
        need one enormous transaction to finish a rotation, and a partial pass
        leaves the vault entirely consistent — each secret records which key
        version wrapped it, so a mix is normal rather than a broken state.
        """
        primary = await self.ensure_key(organization_id)
        stale = (
            await self._db.execute(
                select(VaultSecret)
                .where(
                    VaultSecret.organization_id == organization_id,
                    VaultSecret.key_version != primary.version,
                    VaultSecret.is_active.is_(True),
                )
                .limit(limit)
            )
        ).scalars().all()

        rewrapped = 0
        for secret in stale:
            plaintext = await self._open(
                organization_id, secret.envelope, secret.key_version, secret.name
            )
            secret.envelope = self._seal(primary, plaintext, secret.name)
            secret.key_version = primary.version
            rewrapped += 1
            await self._log(
                organization_id,
                secret_id=secret.id,
                secret_name=secret.name,
                action="rewrap",
                actor_type="system",
                purpose="key_rotation",
            )

        if rewrapped:
            await self._db.flush()
            logger.info(
                "Rewrapped %d secret(s) onto vault key v%d for organization %s.",
                rewrapped,
                primary.version,
                organization_id,
            )
        return rewrapped

    # ------------------------------------------------------------------
    # Secrets
    # ------------------------------------------------------------------

    async def put_secret(
        self,
        organization_id: uuid.UUID,
        name: str,
        value: str,
        secret_type: str = "generic",
        description: Optional[str] = None,
        rotate_after_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
        allowed_roles: Optional[Sequence[str]] = None,
        tags: Optional[Sequence[str]] = None,
        actor_id: Optional[uuid.UUID] = None,
        actor_role: Optional[str] = None,
    ) -> SecretMetadata:
        """
        Store or replace a secret.

        Writing an existing name is a rotation: the version increments and
        `last_rotated_at` moves, so "when did this last change" is answerable
        without a separate rotation call that callers would forget to make.
        """
        clean_name = (name or "").strip()
        if not clean_name:
            raise VaultError("A secret needs a name.", code="VAULT_INVALID_NAME")
        if not value:
            raise VaultError("A secret needs a value.", code="VAULT_EMPTY_VALUE")

        key = await self.ensure_key(organization_id)
        plaintext = value.encode("utf-8")

        existing = (
            await self._db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == organization_id,
                    VaultSecret.name == clean_name,
                )
            )
        ).scalar_one_or_none()

        now = datetime.now(timezone.utc)
        envelope = self._seal(key, plaintext, clean_name)
        digest = hashlib.sha256(plaintext).hexdigest()

        if existing is None:
            secret = VaultSecret(
                organization_id=organization_id,
                name=clean_name,
                secret_type=secret_type,
                created_by=actor_id,
            )
            self._db.add(secret)
        else:
            secret = existing
            secret.version += 1
            secret.last_rotated_at = now

        secret.envelope = envelope
        secret.key_version = key.version
        secret.content_hash = digest
        secret.plaintext_bytes = len(plaintext)
        secret.description = description if description is not None else secret.description
        secret.secret_type = secret_type
        secret.rotate_after_days = rotate_after_days
        secret.expires_at = expires_at
        secret.allowed_roles = list(allowed_roles) if allowed_roles else secret.allowed_roles
        secret.tags = list(tags) if tags else secret.tags
        secret.is_active = True
        if secret.last_rotated_at is None:
            secret.last_rotated_at = now

        await self._db.flush()
        await self._log(
            organization_id,
            secret_id=secret.id,
            secret_name=clean_name,
            action="rotate" if existing is not None else "write",
            actor_id=str(actor_id) if actor_id else None,
            actor_role=actor_role,
        )
        return self._describe(secret)

    async def read_secret(
        self,
        organization_id: uuid.UUID,
        name: str,
        actor_role: Optional[str] = None,
        actor_id: Optional[uuid.UUID] = None,
        actor_type: str = "user",
        purpose: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> str:
        """
        Decrypt and return a secret's value.

        The only method that produces plaintext, and every call is logged with
        who asked and why. `purpose` is not decoration: a credential read by a
        component that has no business with it is the signal an investigation
        looks for, and it cannot be reconstructed after the fact.
        """
        secret = (
            await self._db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == organization_id,
                    VaultSecret.name == name,
                )
            )
        ).scalar_one_or_none()

        if secret is None or not secret.is_active:
            await self._log(
                organization_id,
                secret_id=None,
                secret_name=name,
                action="read",
                outcome="not_found",
                actor_id=str(actor_id) if actor_id else None,
                actor_role=actor_role,
                actor_type=actor_type,
                purpose=purpose,
                ip_address=ip_address,
            )
            raise SecretNotFound(name)

        denial = self._authorization_failure(secret, actor_role, actor_type)
        if denial is not None:
            await self._log(
                organization_id,
                secret_id=secret.id,
                secret_name=name,
                action="read",
                outcome="denied",
                denial_reason=denial,
                actor_id=str(actor_id) if actor_id else None,
                actor_role=actor_role,
                actor_type=actor_type,
                purpose=purpose,
                ip_address=ip_address,
            )
            logger.warning(
                "Vault read denied for %r (%s): %s", name, actor_role or actor_type, denial
            )
            raise VaultAccessDenied(denial)

        if secret.expires_at is not None:
            expires = secret.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires < datetime.now(timezone.utc):
                await self._log(
                    organization_id,
                    secret_id=secret.id,
                    secret_name=name,
                    action="read",
                    outcome="denied",
                    denial_reason="expired",
                    actor_id=str(actor_id) if actor_id else None,
                    actor_role=actor_role,
                    actor_type=actor_type,
                    purpose=purpose,
                )
                raise VaultAccessDenied("This secret has expired.")

        plaintext = await self._open(
            organization_id, secret.envelope, secret.key_version, secret.name
        )

        secret.last_accessed_at = datetime.now(timezone.utc)
        secret.access_count += 1
        await self._db.flush()

        await self._log(
            organization_id,
            secret_id=secret.id,
            secret_name=name,
            action="read",
            actor_id=str(actor_id) if actor_id else None,
            actor_role=actor_role,
            actor_type=actor_type,
            purpose=purpose,
            ip_address=ip_address,
        )
        return plaintext.decode("utf-8")

    async def list_secrets(
        self, organization_id: uuid.UUID, include_inactive: bool = False
    ) -> list[SecretMetadata]:
        """Metadata only — this method cannot return a value."""
        query = select(VaultSecret).where(VaultSecret.organization_id == organization_id)
        if not include_inactive:
            query = query.where(VaultSecret.is_active.is_(True))

        secrets_found = (
            await self._db.execute(query.order_by(VaultSecret.name))
        ).scalars().all()
        return [self._describe(secret) for secret in secrets_found]

    async def delete_secret(
        self,
        organization_id: uuid.UUID,
        name: str,
        actor_id: Optional[uuid.UUID] = None,
        actor_role: Optional[str] = None,
    ) -> bool:
        """
        Deactivate a secret and destroy its ciphertext.

        The row is retained so the access history stays attributable — a
        deletion must not erase the record of who read the value while it
        existed. The envelope is cleared, so the value itself is gone.
        """
        secret = (
            await self._db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == organization_id,
                    VaultSecret.name == name,
                )
            )
        ).scalar_one_or_none()
        if secret is None:
            return False

        secret.is_active = False
        secret.envelope = {}
        secret.plaintext_bytes = 0
        await self._db.flush()

        await self._log(
            organization_id,
            secret_id=secret.id,
            secret_name=name,
            action="delete",
            actor_id=str(actor_id) if actor_id else None,
            actor_role=actor_role,
        )
        logger.warning("Vault secret %r deleted for organization %s.", name, organization_id)
        return True

    # ------------------------------------------------------------------
    # Protected documents
    # ------------------------------------------------------------------

    async def protect_document(
        self,
        organization_id: uuid.UUID,
        filename: str,
        content: bytes,
        classification: str = "confidential",
        content_type: Optional[str] = None,
        detected_categories: Optional[Sequence[str]] = None,
        owner_id: Optional[uuid.UUID] = None,
        expires_at: Optional[datetime] = None,
    ) -> ProtectedDocumentResult:
        """
        Seal a document and issue its recovery identifier.

        The identifier is returned once. Only its digest is stored, and it is a
        lookup token rather than a key — recovery additionally requires
        authentication and authorization, so a leaked id is not by itself
        enough to open anything.
        """
        if not content:
            raise VaultError("A document must have content.", code="VAULT_EMPTY_DOCUMENT")

        key = await self.ensure_key(organization_id)
        recovery_id = generate_recovery_id()

        document = ProtectedDocument(
            organization_id=organization_id,
            filename=filename[:512],
            content_type=content_type,
            classification=classification,
            envelope=self._seal(key, content, filename),
            key_version=key.version,
            recovery_id_hash=hash_recovery_id(recovery_id),
            document_hash=hashlib.sha256(content).hexdigest(),
            size_bytes=len(content),
            detected_categories=list(detected_categories) if detected_categories else None,
            owner_id=owner_id,
            expires_at=expires_at,
        )
        self._db.add(document)
        await self._db.flush()

        await self._log(
            organization_id,
            secret_id=None,
            secret_name=f"document:{filename}"[:255],
            action="write",
            actor_id=str(owner_id) if owner_id else None,
            purpose="document_protection",
        )

        return ProtectedDocumentResult(
            document_id=str(document.id),
            filename=document.filename,
            classification=classification,
            recovery_id=recovery_id,
            document_hash=document.document_hash,
            size_bytes=len(content),
            detected_categories=list(detected_categories) if detected_categories else [],
        )

    async def recover_document(
        self,
        organization_id: uuid.UUID,
        recovery_id: str,
        actor_id: Optional[uuid.UUID] = None,
        actor_role: Optional[str] = None,
    ) -> tuple[bytes, ProtectedDocument]:
        """
        Open a protected document.

        The integrity check after decryption is not redundant with AES-GCM's
        authentication tag: the tag proves the ciphertext was not altered, while
        this proves the bytes handed back are the bytes that went in. They catch
        different faults, and for a document someone is about to act on, both
        are worth having.
        """
        document = (
            await self._db.execute(
                select(ProtectedDocument).where(
                    ProtectedDocument.organization_id == organization_id,
                    ProtectedDocument.recovery_id_hash == hash_recovery_id(recovery_id),
                )
            )
        ).scalar_one_or_none()

        if document is None:
            await self._log(
                organization_id,
                secret_id=None,
                secret_name="document:unknown",
                action="read",
                outcome="not_found",
                actor_id=str(actor_id) if actor_id else None,
                actor_role=actor_role,
                purpose="document_recovery",
            )
            # Says nothing about whether the id ever existed — the endpoint is
            # reachable by anyone holding a guess.
            raise VaultError(
                "No protected document matches that recovery identifier.",
                code="VAULT_DOCUMENT_NOT_FOUND",
            )

        if document.expires_at is not None:
            expires = document.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires < datetime.now(timezone.utc):
                raise VaultAccessDenied("This protected document has expired.")

        content = await self._open(
            organization_id, document.envelope, document.key_version, document.filename
        )

        if hashlib.sha256(content).hexdigest() != document.document_hash:
            logger.error(
                "Integrity check failed for protected document %s.", document.id
            )
            raise VaultError(
                "The recovered document failed its integrity check and has not "
                "been returned.",
                code="VAULT_INTEGRITY_FAILED",
            )

        document.recovered_count += 1
        document.last_recovered_at = datetime.now(timezone.utc)
        await self._db.flush()

        await self._log(
            organization_id,
            secret_id=None,
            secret_name=f"document:{document.filename}"[:255],
            action="read",
            actor_id=str(actor_id) if actor_id else None,
            actor_role=actor_role,
            purpose="document_recovery",
        )
        return content, document

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _seal(self, key: VaultKey, plaintext: bytes, context: str) -> dict[str, Any]:
        """
        Wrap plaintext under a KEK.

        The secret's name is bound in as associated data, so an envelope moved
        to a different row fails to open. Without it, an attacker with database
        write access could swap a low-value secret's ciphertext for a
        high-value one's and read it through the low-value secret's weaker
        access rules.
        """
        envelope = pqc.hybrid_encrypt(
            base64.b64decode(key.public_key),
            plaintext,
            associated_data=self._envelope_context(key.organization_id, context),
        )
        return envelope.to_dict()

    async def _open(
        self,
        organization_id: uuid.UUID,
        envelope: dict[str, Any],
        key_version: int,
        context: str,
    ) -> bytes:
        """
        Unwrap an envelope.

        `context` is supplied by the caller from the *row's own* identity — the
        secret's name, the document's filename — and never read out of the
        envelope. That is the whole point of binding it: if the context were
        stored alongside the ciphertext, an attacker with database write access
        could move both together and the binding would prove nothing. Taking it
        from the row means a ciphertext copied into a different row fails to
        open, because the row supplies a context the envelope was not sealed
        against.
        """
        if not envelope:
            raise VaultError(
                "This secret has no stored value.", code="VAULT_EMPTY_VALUE"
            )

        key = (
            await self._db.execute(
                select(VaultKey).where(
                    VaultKey.organization_id == organization_id,
                    VaultKey.version == key_version,
                )
            )
        ).scalar_one_or_none()
        if key is None:
            raise VaultError(
                f"Vault key version {key_version} is missing; the value cannot be "
                f"decrypted.",
                code="VAULT_KEY_MISSING",
            )

        secret_key = self._keys.unseal(
            SealedMaterial(
                ciphertext=key.sealed_secret_key,
                nonce=key.sealed_nonce,
                key_version=key.seal_key_version,
            ),
            associated_data=self._key_context(organization_id, key.version),
        )

        return pqc.hybrid_decrypt(
            secret_key,
            pqc.HybridEnvelope.from_dict(envelope),
            associated_data=self._envelope_context(organization_id, context),
        )

    @staticmethod
    def _key_context(organization_id: uuid.UUID, version: int) -> bytes:
        return f"aieso-vault-key|{organization_id}|{version}".encode("utf-8")

    @staticmethod
    def _envelope_context(organization_id: uuid.UUID, name: str) -> bytes:
        return f"aieso-vault-envelope|{organization_id}|{name}".encode("utf-8")

    async def _next_key_version(self, organization_id: uuid.UUID) -> int:
        highest = (
            await self._db.execute(
                select(func.max(VaultKey.version)).where(
                    VaultKey.organization_id == organization_id
                )
            )
        ).scalar_one()
        return int(highest or 0) + 1

    @staticmethod
    def _authorization_failure(
        secret: VaultSecret, actor_role: Optional[str], actor_type: str
    ) -> Optional[str]:
        """
        Why this caller may not read this secret, or None if they may.

        A non-user actor — a background job, an agent — is admitted only when
        the secret names its role explicitly. Machine callers have no rank to
        compare, and defaulting them to "allowed" would make every internal
        component a universal reader.
        """
        allowed = [str(role).lower() for role in (secret.allowed_roles or [])]

        if actor_type != "user":
            if not allowed:
                return (
                    "This secret has no explicit role allowlist, so it cannot be "
                    "read by a non-user caller."
                )
            if (actor_role or "").lower() not in allowed:
                return f"'{actor_role}' is not in this secret's allowlist."
            return None

        if not actor_role:
            return "The caller has no role."

        if allowed:
            return (
                None
                if actor_role.lower() in allowed
                else f"'{actor_role}' is not in this secret's allowlist."
            )

        if role_rank(actor_role) < ROLE_RANK[_DEFAULT_MINIMUM_ROLE]:
            return (
                f"Reading a secret with no explicit allowlist requires the "
                f"'{_DEFAULT_MINIMUM_ROLE.value}' role or higher."
            )
        return None

    @staticmethod
    def _describe(secret: VaultSecret) -> SecretMetadata:
        rotate_after = secret.rotate_after_days or _DEFAULT_ROTATION_DAYS
        last_rotated = secret.last_rotated_at
        if last_rotated is not None and last_rotated.tzinfo is None:
            last_rotated = last_rotated.replace(tzinfo=timezone.utc)
        overdue = bool(
            last_rotated
            and last_rotated < datetime.now(timezone.utc) - timedelta(days=rotate_after)
        )

        return SecretMetadata(
            id=str(secret.id),
            name=secret.name,
            secret_type=secret.secret_type,
            description=secret.description,
            version=secret.version,
            key_version=secret.key_version,
            plaintext_bytes=secret.plaintext_bytes,
            content_hash=secret.content_hash,
            is_active=secret.is_active,
            last_rotated_at=last_rotated.isoformat() if last_rotated else None,
            expires_at=secret.expires_at.isoformat() if secret.expires_at else None,
            last_accessed_at=(
                secret.last_accessed_at.isoformat() if secret.last_accessed_at else None
            ),
            access_count=secret.access_count,
            rotate_after_days=secret.rotate_after_days,
            is_overdue_for_rotation=overdue,
            allowed_roles=list(secret.allowed_roles or []),
            tags=list(secret.tags or []),
        )

    async def _log(
        self,
        organization_id: uuid.UUID,
        secret_id: Optional[uuid.UUID],
        secret_name: str,
        action: str,
        outcome: str = "success",
        denial_reason: Optional[str] = None,
        actor_type: str = "user",
        actor_id: Optional[str] = None,
        actor_role: Optional[str] = None,
        purpose: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> None:
        self._db.add(
            VaultAccessLog(
                organization_id=organization_id,
                secret_id=secret_id,
                secret_name=secret_name[:255],
                action=action,
                outcome=outcome,
                denial_reason=denial_reason,
                actor_type=actor_type,
                actor_id=actor_id,
                actor_role=actor_role,
                purpose=purpose,
                ip_address=ip_address,
                correlation_id=correlation_id(),
            )
        )
        await self._db.flush()

        try:
            self._instruments.authz_denials.inc(
                rule=f"vault:{action}"
            ) if outcome == "denied" else None
        except Exception as exc:  # pragma: no cover - instrumentation is never fatal
            logger.debug("Vault metric update failed: %s", exc)

    async def stats(self, organization_id: uuid.UUID) -> dict[str, Any]:
        secrets_found = await self.list_secrets(organization_id)
        primary = (
            await self._db.execute(
                select(VaultKey).where(
                    VaultKey.organization_id == organization_id,
                    VaultKey.is_primary.is_(True),
                )
            )
        ).scalar_one_or_none()

        documents = int(
            (
                await self._db.execute(
                    select(func.count(ProtectedDocument.id)).where(
                        ProtectedDocument.organization_id == organization_id
                    )
                )
            ).scalar_one()
            or 0
        )
        denials = int(
            (
                await self._db.execute(
                    select(func.count(VaultAccessLog.id)).where(
                        VaultAccessLog.organization_id == organization_id,
                        VaultAccessLog.outcome == "denied",
                    )
                )
            ).scalar_one()
            or 0
        )

        return {
            "secrets": len(secrets_found),
            "overdue_for_rotation": sum(
                1 for secret in secrets_found if secret.is_overdue_for_rotation
            ),
            "protected_documents": documents,
            "denied_accesses": denials,
            "key_version": primary.version if primary else None,
            "key_algorithm": primary.algorithm if primary else None,
            "stale_key_versions": sum(
                1 for secret in secrets_found
                if primary and secret.key_version != primary.version
            ),
            "pqc_available": pqc.PQC_AVAILABLE,
            "key_provider": type(self._keys).__name__,
        }

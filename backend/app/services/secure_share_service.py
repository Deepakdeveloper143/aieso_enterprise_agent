from __future__ import annotations

"""
Secure Share — orchestration: encrypt, store, share, redeem, decrypt, download.

Reuses the platform's real infrastructure and invents nothing:

- **Crypto** is `app.agents.quantum.pqc`: ML-KEM-768 key establishment → HKDF →
  AES-256-GCM (`hybrid_encrypt`/`hybrid_decrypt`). The AES-GCM authentication
  tag is the integrity check — a tampered ciphertext fails to open rather than
  yielding plaintext.
- **Key protection** is the Secure Vault: the per-file ML-KEM *secret* key is
  sealed with `VaultService.put_secret` and read back only for an authorized
  decrypt. It never touches the database in the clear and never leaves the
  backend.
- **Encrypted storage** is the Vault's protected-document store (private,
  DB-backed, encrypted at rest). Supabase Storage is **not configured**, so no
  public object URL is ever produced.
- **Malware scanning** of uploads is **not configured** (no ClamAV upload
  scanner exists); the pipeline reports NOT_CONFIGURED and never claims "clean".

Authorization always precedes decryption. The share code is not the encryption
key, and no key or plaintext is ever logged, returned, or put in a span.
"""

import base64
import json
import re
import uuid
from dataclasses import dataclass
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.quantum import pqc
from app.agents.vault.service import VaultError, VaultService
from app.config import get_settings
from app.models.secure_share import FileCryptoMetadata, SecureFile, SecureShare
from app.models.user import User
from app.services import secure_share as domain

# Bounded by the vault document store (which the encrypted blob is written to)
# and by the "do not load huge files into memory" rule. Reported honestly to
# the client rather than silently truncating.
MAX_UPLOAD_BYTES = min(get_settings().vault_max_document_bytes, 8 * 1024 * 1024)

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class SecureShareServiceError(ValueError):
    def __init__(self, message: str, code: str = "SECURE_SHARE_ERROR") -> None:
        super().__init__(message)
        self.code = code


def safe_filename(name: str) -> str:
    """
    A filename safe to store and echo, derived from the client's.

    Only the basename is kept (no directory components), traversal sequences are
    stripped, and the result is constrained to a conservative character set —
    the client's path is never trusted or used to address storage.
    """
    base = (name or "file").replace("\\", "/").split("/")[-1]
    base = base.replace("..", "")
    cleaned = _SAFE_NAME.sub("_", base).strip("._") or "file"
    return cleaned[:200]


async def scan_upload(data: bytes) -> "MalwareScanResult":
    """
    The malware-scan boundary — a real ClamAV scan when enabled.

    Returns the scanner's normalized result. When scanning is disabled it is
    NOT_CONFIGURED (honest, never "clean"); when enabled it is a real verdict,
    and a daemon that is unreachable or times out returns a blocking status so
    the caller fails closed rather than assuming the file is clean.
    """
    from app.services.malware import get_malware_scanner

    return await get_malware_scanner().scan_bytes(data)


class SecureShareService:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db
        self._vault = VaultService(db)

    # ------------------------------------------------------------------
    # Upload + encrypt + store
    # ------------------------------------------------------------------

    async def upload(
        self,
        *,
        organization_id: uuid.UUID,
        owner: User,
        filename: str,
        content_type: str,
        data: bytes,
        classification: str,
        correlation_id: Optional[str] = None,
    ) -> tuple[SecureFile, ScanResult]:
        """
        Validate, scan, classify, encrypt, and store one file.

        The file becomes shareable only if it reaches `stored`. A malware
        detection ends at `blocked`; a scanner that is not configured does not
        block (there is nothing to block on) but is recorded honestly so the UI
        can surface NOT_CONFIGURED.
        """
        if not data:
            raise SecureShareServiceError("The uploaded file is empty.", code="EMPTY_FILE")
        if len(data) > MAX_UPLOAD_BYTES:
            raise SecureShareServiceError(
                f"The file is {len(data)} bytes; the limit is {MAX_UPLOAD_BYTES}.",
                code="FILE_TOO_LARGE",
            )
        classification = domain.validate_classification(classification)
        if not pqc.PQC_AVAILABLE:
            raise SecureShareServiceError(
                "Quantum-safe encryption is unavailable in this deployment; the file "
                "was not stored.",
                code="PQC_UNAVAILABLE",
            )

        clean_name = safe_filename(filename)
        record = SecureFile(
            owner_user_id=owner.id,
            organization_id=organization_id,
            original_filename=clean_name,
            content_type=(content_type or "application/octet-stream")[:160],
            size_bytes=len(data),
            classification=classification,
            status="scanning",
        )
        self._db.add(record)
        await self._db.flush()

        await domain.record_event(
            self._db, organization_id=organization_id, event_type="upload",
            secure_file_id=record.id, actor_user_id=owner.id,
            detail=f"{clean_name} ({len(data)} bytes)", correlation_id=correlation_id,
        )

        scan = await scan_upload(data)
        await domain.record_event(
            self._db, organization_id=organization_id, event_type="scan",
            secure_file_id=record.id, actor_user_id=owner.id,
            outcome="blocked" if scan.should_block else "success",
            detail=scan.status, correlation_id=correlation_id,
        )
        # Fail-closed: malware, an unreachable scanner, or a timeout all block —
        # the file is never encrypted or shared. NOT_CONFIGURED and a real pass
        # are the only outcomes that continue.
        if scan.should_block:
            record.status = "malware_detected" if scan.status == "malware_detected" else "blocked"
            if scan.status == "malware_detected":
                await domain.record_event(
                    self._db, organization_id=organization_id, event_type="malware_detected",
                    secure_file_id=record.id, outcome="blocked",
                    detail=scan.detection_name or "detected", correlation_id=correlation_id,
                )
            await self._db.flush()
            return record, scan

        # Classification is user-supplied here (no automatic classifier exists),
        # recorded as such rather than implying an AI decision was made.
        record.status = "classifying"
        await domain.record_event(
            self._db, organization_id=organization_id, event_type="classification",
            secure_file_id=record.id, detail=f"user_classified:{classification}",
            correlation_id=correlation_id,
        )

        record.status = "encrypting"
        await self._encrypt_and_store(record, data, correlation_id)
        record.status = "stored"
        await self._db.flush()
        return record, scan

    async def _encrypt_and_store(
        self, record: SecureFile, data: bytes, correlation_id: Optional[str]
    ) -> None:
        # Per-file ML-KEM keypair. The file is encrypted to the public key; the
        # secret key is what any decrypt requires, and it goes to the vault.
        keypair = pqc.generate_kem_keypair()
        aad = f"secure_file:{record.id}".encode("utf-8")
        envelope = pqc.hybrid_encrypt(keypair.public_key, data, associated_data=aad)

        key_reference = f"secureshare/{record.id}/kem"
        await self._vault.put_secret(
            organization_id=record.organization_id,
            name=key_reference,
            value=base64.b64encode(keypair.secret_key).decode("ascii"),
            secret_type="pqc_kem_secret_key",
            description=f"ML-KEM secret key for secure file {record.id}",
            # Only this backend service may read the key back, and only to
            # decrypt for an authorized recipient — no human role can reveal it.
            allowed_roles=["secure_share"],
            actor_id=record.owner_user_id,
        )

        # The encrypted envelope (KEM ciphertext + nonce + AES-GCM ciphertext) is
        # sealed again by the vault document store — the private, encrypted
        # storage this deployment actually has. No public URL is produced.
        blob = json.dumps(envelope.to_dict()).encode("utf-8")
        stored = await self._vault.protect_document(
            organization_id=record.organization_id,
            filename=f"{record.original_filename}.qsenc",
            content=blob,
            classification=record.classification,
            content_type="application/octet-stream",
            owner_id=record.owner_user_id,
        )

        record.storage_reference = stored.recovery_id
        record.crypto_algorithm = "ML-KEM-768+HKDF-SHA-256+AES-256-GCM"
        record.crypto_key_reference = key_reference
        record.crypto_key_version = 1

        meta = FileCryptoMetadata(
            secure_file_id=record.id,
            kem_algorithm="ML-KEM-768",
            kdf_algorithm="HKDF-SHA-256",
            symmetric_algorithm="AES-256-GCM",
            crypto_version=1,
            key_reference=key_reference,
            # Non-secret envelope parameters only. The AES key is never here.
            envelope_metadata={
                "nonce_b64": base64.b64encode(envelope.nonce).decode("ascii"),
                "kem_ciphertext_len": len(envelope.kem_ciphertext),
                "aad": aad.decode("utf-8"),
                "integrity": "AES-256-GCM authentication tag",
            },
            signature_present=False,
        )
        self._db.add(meta)
        await domain.record_event(
            self._db, organization_id=record.organization_id, event_type="encryption",
            secure_file_id=record.id, detail=record.crypto_algorithm,
            correlation_id=correlation_id,
        )

    # ------------------------------------------------------------------
    # Decrypt (authorized callers only)
    # ------------------------------------------------------------------

    async def decrypt(self, record: SecureFile, actor_id: uuid.UUID) -> bytes:
        """
        Recover the plaintext for an already-authorized download.

        Callers must have verified recipient authorization and share validity
        *before* calling this — decryption never gates authorization. Raises
        `SecureShareServiceError('INTEGRITY_FAILURE')` if the ciphertext or its
        key cannot be opened, and never returns partial or unverified data.
        """
        if not record.crypto_key_reference or not record.storage_reference:
            raise SecureShareServiceError("This file has no recoverable ciphertext.", code="NOT_ENCRYPTED")
        try:
            secret_b64 = await self._vault.read_secret(
                organization_id=record.organization_id,
                name=record.crypto_key_reference,
                actor_type="service",
                actor_role="secure_share",
                purpose=f"secure_share:decrypt:{record.id}",
            )
            secret_key = base64.b64decode(secret_b64)
            content_bytes, _document = await self._vault.recover_document(
                organization_id=record.organization_id,
                recovery_id=record.storage_reference,
                actor_id=actor_id,
            )
            envelope = pqc.HybridEnvelope.from_dict(json.loads(content_bytes))
            aad = f"secure_file:{record.id}".encode("utf-8")
            return pqc.hybrid_decrypt(secret_key, envelope, associated_data=aad)
        except SecureShareServiceError:
            raise
        except Exception as exc:  # noqa: BLE001
            # By this point authorization has passed, so any vault, crypto, or
            # parse failure means the protected material could not be opened
            # intact — an integrity failure, never a partial or 500.
            raise SecureShareServiceError(
                "Integrity verification failed; the file was not returned.",
                code="INTEGRITY_FAILURE",
            ) from exc

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------

    async def get_file(self, organization_id: uuid.UUID, file_id: uuid.UUID) -> Optional[SecureFile]:
        return (
            await self._db.execute(
                select(SecureFile).where(
                    SecureFile.id == file_id,
                    SecureFile.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()

    async def get_share_by_reference(
        self, organization_id: uuid.UUID, reference: str
    ) -> Optional[SecureShare]:
        return (
            await self._db.execute(
                select(SecureShare).where(
                    SecureShare.organization_id == organization_id,
                    SecureShare.share_reference == reference,
                )
            )
        ).scalar_one_or_none()

    async def get_share(self, organization_id: uuid.UUID, share_id: uuid.UUID) -> Optional[SecureShare]:
        return (
            await self._db.execute(
                select(SecureShare).where(
                    SecureShare.id == share_id,
                    SecureShare.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()

    async def resolve_recipient(
        self, organization_id: uuid.UUID, email: str
    ) -> Optional[User]:
        return (
            await self._db.execute(
                select(User).where(
                    User.organization_id == organization_id,
                    User.email == email.strip().lower(),
                )
            )
        ).scalar_one_or_none()


async def secure_share_metrics(db: AsyncSession, organization_id: uuid.UUID) -> dict:
    """
    Organization-wide Secure Share metrics from real rows.

    Share status is computed from live state (expiry/revocation/limits) rather
    than a possibly-stale column, so "active" means genuinely redeemable now.
    No secrets or keys are involved.
    """
    from sqlalchemy import func

    from app.models.secure_share import SecureFile, SecureShare, SecureShareEvent

    files_shared = int(
        (await db.execute(
            select(func.count(SecureFile.id)).where(SecureFile.organization_id == organization_id)
        )).scalar_one() or 0
    )
    shares = list(
        (await db.execute(
            select(SecureShare).where(SecureShare.organization_id == organization_id)
        )).scalars().all()
    )
    by_status = {"active": 0, "expired": 0, "revoked": 0, "exhausted": 0}
    for s in shares:
        by_status[domain.effective_status(s)] = by_status.get(domain.effective_status(s), 0) + 1

    async def _events(event_type: str) -> int:
        return int(
            (await db.execute(
                select(func.count(SecureShareEvent.id)).where(
                    SecureShareEvent.organization_id == organization_id,
                    SecureShareEvent.event_type == event_type,
                )
            )).scalar_one() or 0
        )

    return {
        "files_shared": files_shared,
        "total_shares": len(shares),
        "active_shares": by_status["active"],
        "expired_shares": by_status["expired"],
        "revoked_shares": by_status["revoked"],
        "exhausted_shares": by_status["exhausted"],
        "blocked_attempts": await _events("denied"),
        "integrity_failures": await _events("integrity_failure"),
        "downloads": await _events("download"),
        "malware_detected": await _events("malware_detected"),
        "pqc_ready": pqc.PQC_AVAILABLE,
        "kem_algorithm": "ML-KEM-768" if pqc.PQC_AVAILABLE else None,
    }

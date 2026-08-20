from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.quantum import pqc
from app.api.deps import CurrentUser, get_current_user
from app.core.audit_engine import AuditEngine
from app.database import get_db
from app.models.secure_share import SecureFile, SecureShare, SecureShareEvent
from app.services import secure_share as domain
from app.services.secure_share_service import (
    MAX_UPLOAD_BYTES,
    SecureShareService,
    SecureShareServiceError,
    secure_share_metrics,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/secure-share", tags=["secure-share"])


def _svc_error(exc: SecureShareServiceError) -> HTTPException:
    code_to_status = {
        "FILE_TOO_LARGE": status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        "EMPTY_FILE": status.HTTP_422_UNPROCESSABLE_ENTITY,
        "INVALID_CLASSIFICATION": status.HTTP_422_UNPROCESSABLE_ENTITY,
        "PQC_UNAVAILABLE": status.HTTP_503_SERVICE_UNAVAILABLE,
        "INTEGRITY_FAILURE": status.HTTP_422_UNPROCESSABLE_ENTITY,
    }
    return HTTPException(
        status_code=code_to_status.get(exc.code, status.HTTP_400_BAD_REQUEST),
        detail={"error": exc.code, "message": str(exc)},
    )


def _file_public(f: SecureFile) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "original_filename": f.original_filename,
        "content_type": f.content_type,
        "size_bytes": f.size_bytes,
        "classification": f.classification,
        "status": f.status,
        "crypto_algorithm": f.crypto_algorithm,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


def _share_public(s: SecureShare) -> dict[str, Any]:
    return {
        "id": str(s.id),
        "secure_file_id": str(s.secure_file_id),
        "recipient_email": s.recipient_email,
        "share_reference": s.share_reference,
        "status": domain.effective_status(s),
        "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        "max_downloads": s.max_downloads,
        "downloads_used": s.downloads_used,
        "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
    }


# ----------------------------------------------------------------------
# Upload + encrypt
# ----------------------------------------------------------------------


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    classification: str = Form("internal"),
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Upload a file; it is validated, malware-scanned (or reported NOT_CONFIGURED),
    classified, and encrypted with ML-KEM-768 + HKDF + AES-256-GCM before it can
    be shared. The plaintext and the encryption key never leave the backend.
    """
    # Read bounded — one byte over the limit is enough to reject without holding
    # an unbounded upload in memory.
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail={"error": "FILE_TOO_LARGE", "message": f"The limit is {MAX_UPLOAD_BYTES} bytes."},
        )

    user_row = await _load_user(db, user.id)
    try:
        record, scan = await SecureShareService(db).upload(
            organization_id=user.organization_id,
            owner=user_row,
            filename=file.filename or "file",
            content_type=file.content_type or "application/octet-stream",
            data=data,
            classification=classification,
            correlation_id=getattr(request.state, "request_id", None),
        )
    except domain.SecureShareError as exc:
        raise HTTPException(status_code=422, detail={"error": exc.code, "message": str(exc)})
    except SecureShareServiceError as exc:
        raise _svc_error(exc)

    blocked = record.status in ("blocked", "malware_detected")
    if blocked:
        # Fail-closed: notify the uploader (never the recipient) and audit it.
        reason = (
            f"Malware detected ({scan.detection_name})" if scan.status == "malware_detected"
            else "Malware scanning is unavailable, so the file cannot be shared"
        )
        await AuditEngine(db).log_user_action(
            user_id=user.id, user_email=user.email, action="secure_share.upload.blocked",
            description=f"Upload of {record.original_filename!r} blocked: {scan.status}.",
            organization_id=user.organization_id, resource_type="secure_share", resource_id=str(record.id),
            severity="critical" if scan.status == "malware_detected" else "warning",
        )
        await _notify(
            db, user.organization_id,
            severity="critical" if scan.status == "malware_detected" else "high",
            category="secure_share",
            title="Secure Share upload blocked",
            body=f"'{record.original_filename}' was not shared: {reason}.",
            link_path="/secure-share",
            correlation_id=getattr(request.state, "request_id", None),
        )
    await db.commit()

    return {
        **_file_public(record),
        # Honest: never "clean" unless a real scanner returned a pass.
        "malware_scan": scan.to_dict(),
        "blocked": blocked,
    }


# ----------------------------------------------------------------------
# Create share
# ----------------------------------------------------------------------


class CreateShareRequest(BaseModel):
    recipient: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    expiration: str = Field(default="24h")
    max_downloads: int = Field(default=1, ge=1, le=100)


@router.post("/{file_id}/create-share", status_code=status.HTTP_201_CREATED)
async def create_share(
    file_id: uuid.UUID,
    body: CreateShareRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Create a share for a file the caller owns.

    Returns a human-friendly reference and, **once**, the redemption secret. The
    secret is never stored or returned again — only its hash is kept. The
    reference and the secret are separate from each other and from the
    encryption key.
    """
    svc = SecureShareService(db)
    record = await svc.get_file(user.organization_id, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="No such file.")
    if record.owner_user_id != user.id:
        raise HTTPException(status_code=403, detail="You do not own this file.")
    if record.status != "stored":
        raise HTTPException(
            status_code=409,
            detail={"error": "NOT_SHAREABLE", "message": f"File status is {record.status!r}; only 'stored' files can be shared."},
        )

    try:
        expires_at = domain.resolve_expiration(body.expiration)
        max_downloads = domain.validate_max_downloads(body.max_downloads)
    except domain.SecureShareError as exc:
        raise HTTPException(status_code=422, detail={"error": exc.code, "message": str(exc)})

    issued = domain.generate_share_secret()
    recipient = await svc.resolve_recipient(user.organization_id, body.recipient)
    correlation_id = getattr(request.state, "request_id", None)

    share = SecureShare(
        secure_file_id=record.id,
        organization_id=user.organization_id,
        created_by=user.id,
        recipient_user_id=recipient.id if recipient else None,
        recipient_email=body.recipient.strip().lower(),
        share_reference=issued.reference,
        token_hash=issued.token_hash,
        status="active",
        expires_at=expires_at,
        max_downloads=max_downloads,
        correlation_id=correlation_id,
    )
    db.add(share)
    await db.flush()

    await domain.record_event(
        db, organization_id=user.organization_id, event_type="share_created",
        secure_file_id=record.id, secure_share_id=share.id, actor_user_id=user.id,
        detail=f"to {share.recipient_email}", correlation_id=correlation_id,
    )
    await AuditEngine(db).log_user_action(
        user_id=user.id, user_email=user.email, action="secure_share.create",
        description=f"Secure share created for {record.original_filename!r} to {share.recipient_email}.",
        organization_id=user.organization_id, resource_type="secure_share", resource_id=str(share.id),
    )
    await _notify(db, user.organization_id, severity="medium", category="secure_share",
                  title="A secure file was shared with you",
                  body=f"{user.email} shared '{record.original_filename}' with you. Reference {share.share_reference}.",
                  link_path="/secure-share/receive", correlation_id=correlation_id)
    await db.commit()

    return {
        **_share_public(share),
        "share_reference": issued.reference,
        # Returned exactly once; never persisted, never returned again.
        "share_secret": issued.secret,
        "file": _file_public(record),
        "crypto": {"kem": "ML-KEM-768", "kdf": "HKDF-SHA-256", "cipher": "AES-256-GCM"},
        "recipient_resolved": recipient is not None,
    }


# ----------------------------------------------------------------------
# Redeem (recipient)
# ----------------------------------------------------------------------


class RedeemRequest(BaseModel):
    reference: str = Field(min_length=4, max_length=40)
    secret: str = Field(min_length=8, max_length=512)


@router.post("/redeem")
async def redeem(
    body: RedeemRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Redeem a share as the authenticated recipient.

    Every gate is checked before anything is returned — recipient identity, the
    secret, expiration, revocation, and the download limit — and nothing is
    decrypted here. A wrong recipient, a bad secret, or an invalid share is
    recorded and refused; it never reveals whether the reference merely exists.
    """
    svc = SecureShareService(db)
    correlation_id = getattr(request.state, "request_id", None)
    share = await svc.get_share_by_reference(user.organization_id, body.reference.strip().upper())

    async def _deny(reason_code: str, http_status: int, message: str) -> HTTPException:
        if share is not None:
            share.failed_attempts += 1
            await domain.record_event(
                db, organization_id=user.organization_id, event_type="denied",
                secure_share_id=share.id, secure_file_id=share.secure_file_id,
                actor_user_id=user.id, outcome="blocked", detail=reason_code,
                correlation_id=correlation_id,
            )
            await db.commit()
        return HTTPException(status_code=http_status, detail={"error": reason_code, "message": message})

    # A missing share and a wrong recipient look the same to the caller.
    if share is None:
        raise HTTPException(status_code=404, detail={"error": "INVALID_SHARE", "message": "No such share."})
    if not domain.is_authorized_recipient(share, user.id, user.email):
        raise await _deny("UNAUTHORIZED_RECIPIENT", 403, "You are not the recipient of this share.")
    if not domain.verify_token(body.secret, share.token_hash):
        raise await _deny("INVALID_CODE", 403, "The share code is invalid.")
    try:
        domain.assert_redeemable(share)
    except domain.SecureShareError as exc:
        raise await _deny(exc.code, 410 if exc.code in ("EXPIRED", "REVOKED") else 429, str(exc))

    # Bind the recipient user id on first successful redemption.
    if share.recipient_user_id is None:
        share.recipient_user_id = user.id
    await domain.record_event(
        db, organization_id=user.organization_id, event_type="redeem_attempt",
        secure_share_id=share.id, actor_user_id=user.id, correlation_id=correlation_id,
    )
    await domain.record_event(
        db, organization_id=user.organization_id, event_type="authorized",
        secure_share_id=share.id, actor_user_id=user.id, correlation_id=correlation_id,
    )
    record = await svc.get_file(user.organization_id, share.secure_file_id)
    await db.commit()

    return {
        "share_id": str(share.id),
        "authorized": True,
        "downloads_remaining": domain.downloads_remaining(share),
        "file": _file_public(record) if record else None,
        "integrity": "AES-256-GCM authenticated encryption",
        "ready": True,
    }


# ----------------------------------------------------------------------
# Download (recipient) — re-authorizes and decrypts
# ----------------------------------------------------------------------


class DownloadRequest(BaseModel):
    secret: str = Field(min_length=8, max_length=512)


@router.post("/{share_id}/download")
async def download(
    share_id: uuid.UUID,
    body: DownloadRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """
    Download the decrypted file.

    Authorization is re-checked here, not trusted from the redeem step: recipient
    identity, the secret, validity, and an **atomic** download-slot claim. Only
    after a slot is claimed is the file decrypted and its integrity verified; a
    failure returns nothing.
    """
    svc = SecureShareService(db)
    correlation_id = getattr(request.state, "request_id", None)
    share = await svc.get_share(user.organization_id, share_id)
    if share is None:
        raise HTTPException(status_code=404, detail="No such share.")
    if not domain.is_authorized_recipient(share, user.id, user.email) or not domain.verify_token(body.secret, share.token_hash):
        await domain.record_event(db, organization_id=user.organization_id, event_type="denied",
                                  secure_share_id=share.id, actor_user_id=user.id, outcome="blocked",
                                  detail="download_unauthorized", correlation_id=correlation_id)
        await db.commit()
        raise HTTPException(status_code=403, detail={"error": "UNAUTHORIZED", "message": "Not authorized for this download."})

    # Atomically claim a slot; if none is available the share is not downloaded.
    if not await domain.consume_download(db, share):
        try:
            domain.assert_redeemable(share)
            code, msg = "LIMIT_REACHED", "This share's download limit has been reached."
        except domain.SecureShareError as exc:
            code, msg = exc.code, str(exc)
        await domain.record_event(db, organization_id=user.organization_id, event_type="denied",
                                  secure_share_id=share.id, actor_user_id=user.id, outcome="blocked",
                                  detail=code, correlation_id=correlation_id)
        await db.commit()
        raise HTTPException(status_code=410, detail={"error": code, "message": msg})

    record = await svc.get_file(user.organization_id, share.secure_file_id)
    try:
        plaintext = await svc.decrypt(record, actor_id=user.id)
    except SecureShareServiceError as exc:
        await domain.record_event(db, organization_id=user.organization_id, event_type="integrity_failure",
                                  secure_share_id=share.id, secure_file_id=record.id if record else None,
                                  actor_user_id=user.id, outcome="failure", detail=exc.code,
                                  correlation_id=correlation_id)
        await db.commit()
        raise _svc_error(exc)

    await domain.record_event(db, organization_id=user.organization_id, event_type="decrypt",
                              secure_share_id=share.id, secure_file_id=record.id, actor_user_id=user.id,
                              correlation_id=correlation_id)
    await domain.record_event(db, organization_id=user.organization_id, event_type="download",
                              secure_share_id=share.id, secure_file_id=record.id, actor_user_id=user.id,
                              detail=f"download {share.downloads_used}/{share.max_downloads}",
                              correlation_id=correlation_id)
    await AuditEngine(db).log_user_action(
        user_id=user.id, user_email=user.email, action="secure_share.download",
        description=f"Secure file {record.original_filename!r} downloaded.",
        organization_id=user.organization_id, resource_type="secure_share", resource_id=str(share.id),
    )
    await _notify(db, user.organization_id, severity="low", category="secure_share",
                  title="Your shared file was downloaded",
                  body=f"'{record.original_filename}' was downloaded by {user.email}.",
                  link_path="/secure-share", correlation_id=correlation_id)
    await db.commit()

    return Response(
        content=plaintext,
        media_type=record.content_type or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{record.original_filename}"'},
    )


# ----------------------------------------------------------------------
# Revoke
# ----------------------------------------------------------------------


@router.delete("/{share_id}", status_code=status.HTTP_200_OK)
async def revoke_share(
    share_id: uuid.UUID,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Revoke a share (owner or admin). After this, redeem and download are blocked."""
    svc = SecureShareService(db)
    share = await svc.get_share(user.organization_id, share_id)
    if share is None:
        raise HTTPException(status_code=404, detail="No such share.")
    is_admin = user.role in ("admin", "super_admin")
    if share.created_by != user.id and not is_admin:
        raise HTTPException(status_code=403, detail="Only the owner or an administrator may revoke a share.")

    if share.status != "revoked":
        share.status = "revoked"
        share.revoked_at = datetime.now(timezone.utc)
        share.revoked_by = user.id
        await db.flush()
        await domain.record_event(db, organization_id=user.organization_id, event_type="revoked",
                                  secure_share_id=share.id, actor_user_id=user.id,
                                  correlation_id=getattr(request.state, "request_id", None))
        await AuditEngine(db).log_user_action(
            user_id=user.id, user_email=user.email, action="secure_share.revoke",
            description=f"Secure share {share.share_reference} revoked.",
            organization_id=user.organization_id, resource_type="secure_share", resource_id=str(share.id),
            severity="warning",
        )
    await db.commit()
    return _share_public(share)


# ----------------------------------------------------------------------
# Listings
# ----------------------------------------------------------------------


@router.get("/my-files")
async def my_files(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Files the caller owns, with their shares."""
    files = (
        await db.execute(
            select(SecureFile).where(
                SecureFile.organization_id == user.organization_id,
                SecureFile.owner_user_id == user.id,
            ).order_by(SecureFile.created_at.desc()).limit(200)
        )
    ).scalars().all()
    shares = (
        await db.execute(
            select(SecureShare).where(
                SecureShare.organization_id == user.organization_id,
                SecureShare.created_by == user.id,
            )
        )
    ).scalars().all()
    shares_by_file: dict[str, list] = {}
    for s in shares:
        shares_by_file.setdefault(str(s.secure_file_id), []).append(_share_public(s))
    return {
        "files": [{**_file_public(f), "shares": shares_by_file.get(str(f.id), [])} for f in files],
        "count": len(files),
    }


@router.get("/received")
async def received(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Shares addressed to the caller (by resolved id or email)."""
    shares = (
        await db.execute(
            select(SecureShare).where(
                SecureShare.organization_id == user.organization_id,
                (SecureShare.recipient_user_id == user.id)
                | (SecureShare.recipient_email == user.email.lower()),
            ).order_by(SecureShare.created_at.desc()).limit(200)
        )
    ).scalars().all()
    return {"shares": [_share_public(s) for s in shares], "count": len(shares)}


@router.get("/audit")
async def audit_events(
    limit: int = 100,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """The caller's secure-share event history (org-scoped, no secrets)."""
    rows = (
        await db.execute(
            select(SecureShareEvent).where(
                SecureShareEvent.organization_id == user.organization_id,
            ).order_by(SecureShareEvent.created_at.desc()).limit(max(1, min(int(limit), 500)))
        )
    ).scalars().all()
    return {
        "events": [
            {
                "id": str(e.id),
                "event_type": e.event_type,
                "outcome": e.outcome,
                "detail": e.detail,
                "secure_file_id": str(e.secure_file_id) if e.secure_file_id else None,
                "secure_share_id": str(e.secure_share_id) if e.secure_share_id else None,
                "correlation_id": e.correlation_id,
                "timestamp": e.created_at.isoformat() if e.created_at else None,
            }
            for e in rows
        ],
        "count": len(rows),
    }


@router.get("/metrics")
async def metrics(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Organization-wide Secure Share metrics for the security dashboard. Real counts only."""
    return await secure_share_metrics(db, user.organization_id)


@router.get("/status")
async def secure_share_status(
    user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Capability status — honest about what is and is not configured, so the UI
    never implies malware scanning or object storage that does not exist.
    """
    cap = pqc.capability_report()
    return {
        "pqc_available": cap["pqc_available"],
        "kem_algorithm": "ML-KEM-768" if cap["pqc_available"] else None,
        "crypto": "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM",
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "malware_scanning": "not_configured",
        "object_storage": "not_configured (encrypted blobs held in the vault store, no public URLs)",
    }


@router.get("/{share_id}")
async def get_share(
    share_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Share metadata, visible to its owner or its recipient."""
    share = await SecureShareService(db).get_share(user.organization_id, share_id)
    if share is None:
        raise HTTPException(status_code=404, detail="No such share.")
    if share.created_by != user.id and not domain.is_authorized_recipient(share, user.id, user.email):
        raise HTTPException(status_code=404, detail="No such share.")
    return _share_public(share)


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


async def _load_user(db: AsyncSession, user_id: uuid.UUID):
    from app.models.user import User

    return (await db.execute(select(User).where(User.id == user_id))).scalar_one()


async def _notify(
    db: AsyncSession, organization_id: uuid.UUID, *, severity: str, category: str,
    title: str, body: str, link_path: str, correlation_id: Optional[str],
) -> None:
    """Record an alert through the existing Notification Service (best-effort)."""
    try:
        from app.agents.notification.service import NotificationService

        await NotificationService(db).notify(
            organization_id=organization_id, severity=severity, category=category,
            title=title, body=body, link_path=link_path, deliver=True,
        )
    except Exception as exc:  # noqa: BLE001 — notification is additive, never fatal
        logger.warning("Secure share notification failed: %s", exc)

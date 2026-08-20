from __future__ import annotations

import base64
import binascii
import logging
import uuid
from datetime import datetime
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.quantum.pqc import KEM_ALGORITHM, PQC_UNAVAILABLE_REASON, PQCUnavailableError
from app.agents.vault.keys import VaultError, looks_like_recovery_id
from app.agents.vault.service import VaultService
from app.api.deps import CurrentUser, require_permission, resolve_organization_id
from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.core.permissions import Permission
from app.database import get_db
from app.exceptions import MFANotEnrolledError
from app.models.user import User
from app.models.vault import VaultAccessLog
from app.observability.middleware import client_ip
from app.services.mfa_service import MFAService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/vault", tags=["vault"])


class SecretRequest(BaseModel):
    """A secret to store or rotate. Writing an existing name is a rotation."""

    value: str = Field(min_length=1, max_length=64_000)
    secret_type: str = Field(default="generic", max_length=40)
    description: Optional[str] = Field(default=None, max_length=500)
    rotate_after_days: Optional[int] = Field(default=None, ge=1, le=3650)
    expires_at: Optional[datetime] = None
    allowed_roles: Optional[list[str]] = Field(
        default=None,
        max_length=10,
        description=(
            "Roles permitted to read this secret. Omit to require administrator "
            "or above — the restrictive default is deliberate."
        ),
    )
    tags: Optional[list[str]] = Field(default=None, max_length=20)


class RevealRequest(BaseModel):
    """
    A request to decrypt one secret.

    Carries a purpose and a second factor. Both are what separate a legitimate
    retrieval from an exfiltration that looks identical in the access log.
    """

    purpose: str = Field(
        min_length=1,
        max_length=300,
        description="Why this credential is being read. Recorded permanently.",
    )
    mfa_code: Optional[str] = Field(default=None, min_length=6, max_length=20)


class DocumentRequest(BaseModel):
    """A document to seal. Content is base64 so arbitrary bytes survive JSON."""

    filename: str = Field(min_length=1, max_length=512)
    content_base64: str = Field(min_length=1)
    classification: str = Field(default="confidential", max_length=40)
    content_type: Optional[str] = Field(default=None, max_length=160)
    detected_categories: Optional[list[str]] = Field(default=None, max_length=30)
    expires_at: Optional[datetime] = None


class RecoveryRequest(BaseModel):
    """
    A recovery identifier, submitted in the body rather than the path.

    A path parameter reaches access logs, proxy logs, browser history, and
    referrer headers. The identifier is only a lookup token — recovery still
    requires authentication and authorization — but there is no reason to
    scatter it through infrastructure that keeps records longer than anyone
    remembers.
    """

    recovery_id: str = Field(min_length=8, max_length=80)


async def _load_user(db: AsyncSession, user_id: uuid.UUID) -> User:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account not found."
        )
    return user


async def _require_step_up(
    request: Request,
    db: AsyncSession,
    current: CurrentUser,
    code: Optional[str],
) -> bool:
    """
    Re-verify the second factor before releasing plaintext.

    A session token proves someone authenticated at some point in the last few
    hours; it does not prove the person holding it now is the account owner. A
    stolen token is the realistic path to a mass credential read, and asking
    for possession of the enrolled device at the moment of the read is what
    makes the stolen token insufficient on its own.

    Returns whether a factor was actually checked, so the access log can record
    which reads were re-verified and which were not.
    """
    settings = get_settings()
    if not settings.vault_require_mfa_for_reveal:
        return False

    if not code:
        # `X-MFA-Required` is load-bearing, not decoration. A bare 401 is
        # indistinguishable from an expired access token, and the console's API
        # client responds to that by clearing its tokens and returning the user
        # to the login screen — so asking for a step-up code would sign them
        # out instead. The header is what says "stay where you are and prompt".
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Revealing a stored secret requires your verification code.",
            headers={"X-MFA-Required": "true"},
        )

    user = await _load_user(db, current.id)
    try:
        verified = await MFAService(db).verify(user, code, ip_address=client_ip(request))
    except MFANotEnrolledError as exc:
        # Re-raised as an HTTP error rather than left to the generic auth
        # handler, for the same reason as above: the generic handler produces a
        # 403 with no header, and the client needs to tell "enrol a factor"
        # apart from "you are not allowed to do this at all".
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Reading a stored credential requires a second factor, and this "
                "account has not enrolled one."
            ),
            headers={"X-MFA-Enrollment-Required": "true"},
        ) from exc

    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="That verification code is not valid.",
            headers={"X-MFA-Required": "true"},
        )
    return True


@router.get("/secrets")
async def list_secrets(
    include_inactive: bool = False,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Every secret's metadata — never a value.

    `SecretMetadata` structurally cannot hold a plaintext, so there is no
    version of this endpoint that leaks one by accident.
    """
    org_id = resolve_organization_id(user, organization_id)
    secrets = await VaultService(db).list_secrets(org_id, include_inactive=include_inactive)
    return {
        "organization_id": str(org_id),
        "count": len(secrets),
        "secrets": [secret.to_dict() for secret in secrets],
    }


@router.put("/secrets/{name}")
async def put_secret(
    name: str,
    payload: SecretRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Store a secret, or rotate one that already exists.

    Returns metadata only. An endpoint that echoed the value back would put it
    in the response body of a request whose purpose was to get it out of one.
    """
    org_id = resolve_organization_id(user, organization_id)
    metadata = await VaultService(db).put_secret(
        org_id,
        name=name,
        value=payload.value,
        secret_type=payload.secret_type,
        description=payload.description,
        rotate_after_days=payload.rotate_after_days,
        expires_at=payload.expires_at,
        allowed_roles=payload.allowed_roles,
        tags=payload.tags,
        actor_id=user.id,
        actor_role=user.role,
    )

    await AuditEngine(db).log(
        action="vault.secret.write",
        description=f"Vault secret {metadata.name!r} stored at version {metadata.version}.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="vault_secret",
        resource_id=metadata.id,
        # The name only. The value is the thing this whole subsystem exists to
        # keep out of records like this one.
        metadata={"secret_name": metadata.name, "version": metadata.version},
    )
    await db.commit()
    return metadata.to_dict()


@router.post("/secrets/{name}/reveal")
async def reveal_secret(
    name: str,
    payload: RevealRequest,
    request: Request,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_REVEAL)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Decrypt and return one secret.

    A POST, not a GET, for reasons that are not stylistic. A GET carrying a
    secret's name lands in access logs, proxy logs, browser history, and
    referrer headers; it is cached by intermediaries and replayed by anyone who
    presses reload. The response body of a POST goes nowhere but the caller.

    Three gates, all required: the `secret:reveal` permission, which no role
    below super administrator holds; a re-verified second factor; and a stated
    purpose, which is recorded permanently and is the only thing that makes
    "this credential was read at 3am" answerable afterwards.
    """
    settings = get_settings()
    purpose = payload.purpose.strip()
    if len(purpose) < settings.vault_reveal_purpose_min_length:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Describe why this credential is needed, in at least "
                f"{settings.vault_reveal_purpose_min_length} characters. The "
                "reason is recorded in the vault access log."
            ),
        )

    org_id = resolve_organization_id(user, organization_id)
    stepped_up = await _require_step_up(request, db, user, payload.mfa_code)

    service = VaultService(db)
    value = await service.read_secret(
        org_id,
        name=name,
        actor_role=user.role,
        actor_id=user.id,
        actor_type="user",
        purpose=purpose,
        ip_address=client_ip(request),
    )

    await AuditEngine(db).log(
        action="vault.secret.reveal",
        description=f"Vault secret {name!r} revealed. Stated purpose: {purpose}",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="vault_secret",
        resource_id=name,
        severity="warning",
        ip_address=client_ip(request),
        metadata={
            "secret_name": name,
            "purpose": purpose,
            "mfa_verified": stepped_up,
        },
    )
    await db.commit()

    logger.warning(
        "Secret %r revealed to %s for organization %s.", name, user.email, org_id
    )
    return {
        "name": name,
        "value": value,
        # Restated in the response so a console can show it. Someone reading a
        # credential should be reminded that the read was recorded, not
        # discover it later.
        "access_logged": True,
        "mfa_verified": stepped_up,
    }


@router.delete(
    "/secrets/{name}",
    status_code=status.HTTP_204_NO_CONTENT,
    # FastAPI asserts that a 204 declares no body; without this it
    # infers JSON from the return annotation and refuses to build the
    # route at import time.
    response_class=Response,
)
async def delete_secret(
    name: str,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """
    Destroy a secret's ciphertext.

    The row survives so the history of who read the value while it existed
    stays attributable. A deletion that erased the access trail would make
    "delete the evidence" a feature.
    """
    org_id = resolve_organization_id(user, organization_id)
    deleted = await VaultService(db).delete_secret(
        org_id, name=name, actor_id=user.id, actor_role=user.role
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No secret named {name!r}."
        )

    await AuditEngine(db).log(
        action="vault.secret.delete",
        description=f"Vault secret {name!r} deleted; its ciphertext was destroyed.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="vault_secret",
        resource_id=name,
        severity="warning",
        metadata={"secret_name": name},
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/access-log")
async def access_log(
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    outcome: Optional[str] = Query(default=None, pattern="^(success|denied|not_found)$"),
    secret_name: Optional[str] = Query(default=None, max_length=255),
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Who read what, when, from where, and why.

    Kept separate from the general audit trail because it is the record an
    auditor asks for first, and reconstructing it by scanning everything is
    both slow and easy to get subtly wrong. Readable at `secret:manage` rather
    than `secret:reveal`: the people responsible for noticing a suspicious read
    are not the ones permitted to perform one.
    """
    org_id = resolve_organization_id(user, organization_id)
    settings = get_settings()
    capped = min(limit, settings.vault_access_log_page_size)

    query = select(VaultAccessLog).where(VaultAccessLog.organization_id == org_id)
    if outcome is not None:
        query = query.where(VaultAccessLog.outcome == outcome)
    if secret_name is not None:
        query = query.where(VaultAccessLog.secret_name == secret_name)

    rows = (
        await db.execute(query.order_by(VaultAccessLog.created_at.desc()).limit(capped))
    ).scalars().all()

    return {
        "organization_id": str(org_id),
        "count": len(rows),
        "entries": [
            {
                "id": str(row.id),
                "secret_name": row.secret_name,
                "action": row.action,
                "outcome": row.outcome,
                "denial_reason": row.denial_reason,
                "actor_id": row.actor_id,
                "actor_role": row.actor_role,
                "actor_type": row.actor_type,
                "purpose": row.purpose,
                "ip_address": row.ip_address,
                "correlation_id": row.correlation_id,
                "at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ],
    }


@router.post("/keys/rotate")
async def rotate_key(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Issue a new key-encryption key.

    Existing secrets keep working on the previous version until they are
    rewrapped — a partial rotation is a normal state, not a broken one, which
    is what makes rotating affordable for a tenant holding thousands of
    secrets.
    """
    org_id = resolve_organization_id(user, organization_id)
    try:
        key = await VaultService(db).rotate_key(org_id)
    except (PQCUnavailableError, VaultError) as exc:
        # The post-quantum primitives cannot run in this environment. quantcrypt
        # loads its native binaries on first use, so this surfaces here rather
        # than at import — and it must be a controlled answer, never a 500 with a
        # traceback and never a fabricated "rotation successful". No key was
        # created; nothing was changed.
        if isinstance(exc, VaultError) and getattr(exc, "code", None) != "VAULT_PQC_UNAVAILABLE":
            raise
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "PQC_KEY_ROTATION_UNAVAILABLE",
                "message": (
                    "Post-quantum key rotation is unavailable in this environment."
                ),
                "algorithm": KEM_ALGORITHM,
                "reason": PQC_UNAVAILABLE_REASON
                or "The ML-KEM native binaries could not be loaded.",
                "required": "A quantcrypt install whose PQClean binaries load on this platform.",
            },
        ) from exc

    await AuditEngine(db).log(
        action="vault.key.rotate",
        description=f"Vault key rotated to version {key.version}.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="vault_key",
        resource_id=str(key.id),
        severity="warning",
        metadata={"key_version": key.version, "algorithm": key.algorithm},
    )
    await db.commit()
    return {
        "organization_id": str(org_id),
        "key_version": key.version,
        "algorithm": key.algorithm,
        "note": (
            "Existing secrets still use earlier key versions. Call "
            "/vault/keys/rewrap until 'remaining' reaches zero."
        ),
    }


@router.post("/keys/rewrap")
async def rewrap(
    batch: Annotated[int, Query(ge=1, le=500)] = 200,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Move a batch of secrets onto the current key.

    Batched rather than exhaustive so a tenant with thousands of secrets does
    not need one enormous transaction, and so a caller can pace the work.
    """
    org_id = resolve_organization_id(user, organization_id)
    service = VaultService(db)
    rewrapped = await service.rewrap(org_id, limit=batch)
    stats = await service.stats(org_id)
    await db.commit()
    return {
        "organization_id": str(org_id),
        "rewrapped": rewrapped,
        "remaining": stats["stale_key_versions"],
        "key_version": stats["key_version"],
    }


@router.get("/stats")
async def vault_stats(
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org_id = resolve_organization_id(user, organization_id)
    return {"organization_id": str(org_id), **await VaultService(db).stats(org_id)}


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def protect_document(
    payload: DocumentRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Seal a document and issue its recovery identifier.

    The identifier is returned exactly once and only its digest is stored, so
    there is no endpoint that can hand it out again. That is what keeps it a
    one-time handout rather than a standing credential.
    """
    settings = get_settings()
    try:
        content = base64.b64decode(payload.content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"content_base64 is not valid base64: {exc}",
        ) from exc

    if not content:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="A document must have content.",
        )
    if len(content) > settings.vault_max_document_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(
                f"Document is {len(content)} bytes; the limit is "
                f"{settings.vault_max_document_bytes}."
            ),
        )

    org_id = resolve_organization_id(user, organization_id)
    result = await VaultService(db).protect_document(
        org_id,
        filename=payload.filename,
        content=content,
        classification=payload.classification,
        content_type=payload.content_type,
        detected_categories=payload.detected_categories,
        owner_id=user.id,
        expires_at=payload.expires_at,
    )

    await AuditEngine(db).log(
        action="vault.document.protect",
        description=f"Document {result.filename!r} sealed ({result.classification}).",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="protected_document",
        resource_id=result.document_id,
        # The recovery id is not logged. It is a lookup token handed to a
        # person, and an audit record is the wrong place for it to persist.
        metadata={
            "document_id": result.document_id,
            "filename": result.filename,
            "classification": result.classification,
            "size_bytes": result.size_bytes,
        },
    )
    await db.commit()
    return {
        "document_id": result.document_id,
        "filename": result.filename,
        "classification": result.classification,
        "recovery_id": result.recovery_id,
        "document_hash": result.document_hash,
        "size_bytes": result.size_bytes,
        "detected_categories": result.detected_categories,
        "warning": (
            "This recovery identifier is shown once and cannot be retrieved "
            "again. Store it somewhere you will still have it in an incident."
        ),
    }


@router.post("/documents/recover")
async def recover_document(
    payload: RecoveryRequest,
    organization_id: Optional[uuid.UUID] = None,
    user: CurrentUser = Depends(require_permission(Permission.SECRET_MANAGE)),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    Open a protected document.

    Holding the recovery identifier is not sufficient — this endpoint also
    requires an authenticated session with `secret:manage` in the owning
    organization. A leaked identifier therefore opens nothing on its own,
    which is the point of storing only its digest.
    """
    recovery_id = payload.recovery_id.strip()
    if not looks_like_recovery_id(recovery_id):
        # Rejected on shape before it reaches a database lookup, so a caller
        # cannot use malformed input to probe timing. Says nothing about
        # whether any particular id exists.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No protected document matches that recovery identifier.",
        )

    org_id = resolve_organization_id(user, organization_id)
    content, document = await VaultService(db).recover_document(
        org_id, recovery_id=recovery_id, actor_id=user.id, actor_role=user.role
    )

    await AuditEngine(db).log(
        action="vault.document.recover",
        description=f"Protected document {document.filename!r} recovered.",
        actor_type="user",
        actor_id=str(user.id),
        actor_name=user.email,
        organization_id=org_id,
        resource_type="protected_document",
        resource_id=str(document.id),
        severity="warning",
        metadata={"document_id": str(document.id), "filename": document.filename},
    )
    await db.commit()
    return {
        "document_id": str(document.id),
        "filename": document.filename,
        "content_type": document.content_type,
        "classification": document.classification,
        "content_base64": base64.b64encode(content).decode("ascii"),
        "size_bytes": document.size_bytes,
        "recovered_count": document.recovered_count,
    }

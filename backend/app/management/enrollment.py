from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.audit_engine import AuditEngine
from app.exceptions import AIESOBaseError
from app.models.device import Device
from app.models.management import (
    DeviceCredential,
    DeviceGroup,
    DeviceGroupMembership,
    EnrollmentToken,
)
from app.models.organization import Organization
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)

# Prefixes make a leaked secret identifiable in a log or a paste. A string
# beginning `aieso_enr_` is recognizably an AI-ESO enrollment token, which is
# what lets secret scanners — including this platform's own GitHub agent —
# match on it.
_ENROLLMENT_PREFIX = "aieso_enr_"
_CREDENTIAL_PREFIX = "aieso_dev_"

# 256 bits. These are machine-generated and never typed by a person, so there
# is no usability reason to make them shorter and no guessing attack to defend
# against at this size.
_TOKEN_BYTES = 32

_DEFAULT_TOKEN_TTL_HOURS = 24
_MAX_TOKEN_TTL_HOURS = 24 * 30
_DEFAULT_CREDENTIAL_TTL_DAYS = 365


class EnrollmentError(AIESOBaseError):
    """Enrollment was refused."""

    def __init__(self, message: str, code: str = "ENROLLMENT_FAILED") -> None:
        super().__init__(message, code=code)


class DeviceAuthError(AIESOBaseError):
    """A device credential was missing, unrecognized, expired, or revoked."""

    def __init__(self, reason: str) -> None:
        # One message for every failure mode. Distinguishing "no such
        # credential" from "revoked" would tell an attacker probing with
        # guessed values which of them corresponded to a real device.
        super().__init__(
            "Device authentication failed.", code="DEVICE_UNAUTHENTICATED"
        )
        self.reason = reason


@dataclass(frozen=True)
class IssuedToken:
    """An enrollment token, returned in plaintext exactly once."""

    token: str
    token_id: uuid.UUID
    label: str
    prefix: str
    expires_at: datetime
    max_uses: int
    device_group_id: Optional[uuid.UUID]


@dataclass(frozen=True)
class EnrolledDevice:
    """The result of a successful enrollment."""

    device_id: uuid.UUID
    organization_id: uuid.UUID
    credential: str
    credential_expires_at: Optional[datetime]
    hostname: str
    is_reenrollment: bool
    device_group_ids: tuple[uuid.UUID, ...]


@dataclass(frozen=True)
class DeviceIdentity:
    """
    An authenticated endpoint.

    The device-plane equivalent of `CurrentUser`. Deliberately narrow: it
    carries no role and no permissions, because a device has exactly one
    authority — to act as itself — and no route should be able to widen that by
    inspecting a field on this object.
    """

    device_id: uuid.UUID
    organization_id: uuid.UUID
    credential_id: uuid.UUID
    hostname: str
    is_isolated: bool


def _hash_secret(secret: str) -> str:
    """
    Digest a machine-generated secret for storage.

    SHA-256 rather than bcrypt, unlike user passwords. bcrypt's cost exists to
    slow guessing of low-entropy human-chosen secrets; these carry 256 bits of
    entropy, so there is nothing to guess, and paying bcrypt on every heartbeat
    from every endpoint in a fleet would be a real cost for no security. This
    matches how refresh tokens are already stored.
    """
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _generate(prefix: str) -> tuple[str, str, str]:
    """Return (plaintext, digest, display prefix)."""
    body = secrets.token_urlsafe(_TOKEN_BYTES)
    plaintext = f"{prefix}{body}"
    return plaintext, _hash_secret(plaintext), plaintext[: len(prefix) + 6]


def compute_hardware_fingerprint(attributes: dict[str, Any]) -> Optional[str]:
    """
    Derive a stable identifier from hardware attributes.

    Built from several attributes rather than one so an ordinary change — a
    replaced disk, a new network card — does not by itself invalidate a
    device's identity. Absent attributes are skipped rather than treated as
    empty strings, which would make two differently-underspecified machines
    fingerprint identically.
    """
    parts = [
        str(attributes.get(key, "")).strip().lower()
        for key in ("machine_guid", "bios_serial", "baseboard_serial", "cpu_id", "mac_address")
    ]
    meaningful = [part for part in parts if part]
    if not meaningful:
        return None
    return hashlib.sha256("|".join(meaningful).encode("utf-8")).hexdigest()


def _as_aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite drops timezone information, and naive/aware comparison raises."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


class EnrollmentService:
    """
    Issues enrollment tokens, admits endpoints, and authenticates them.

    Two distinct credentials, deliberately. An *enrollment token* is short-
    lived, shared, and grants only the right to join — it is pasted into
    deployment scripts and will leak. A *device credential* is long-lived,
    unique to one endpoint, and grants the right to act as that endpoint. If
    they were the same thing, a leaked deployment script would hand an attacker
    the standing identity of every machine it provisioned.
    """

    def __init__(self, db: AsyncSession, audit: Optional[AuditEngine] = None) -> None:
        self._db = db
        self._audit = audit
        self._settings = get_settings()
        self._instruments = get_instruments()

    # ------------------------------------------------------------------
    # Token issuance
    # ------------------------------------------------------------------

    async def issue_token(
        self,
        organization_id: uuid.UUID,
        label: str,
        created_by: uuid.UUID,
        created_by_email: str,
        max_uses: int = 1,
        ttl_hours: int = _DEFAULT_TOKEN_TTL_HOURS,
        device_group_id: Optional[uuid.UUID] = None,
    ) -> IssuedToken:
        """
        Mint an enrollment token. The plaintext is returned once and never again.
        """
        if not label.strip():
            raise EnrollmentError("An enrollment token needs a label.")
        if max_uses < 1 or max_uses > 10_000:
            raise EnrollmentError("max_uses must be between 1 and 10000.")
        if ttl_hours < 1 or ttl_hours > _MAX_TOKEN_TTL_HOURS:
            raise EnrollmentError(
                f"An enrollment token may live at most {_MAX_TOKEN_TTL_HOURS} hours."
            )

        if device_group_id is not None:
            await self._require_group(organization_id, device_group_id)

        plaintext, digest, prefix = _generate(_ENROLLMENT_PREFIX)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=ttl_hours)

        token = EnrollmentToken(
            organization_id=organization_id,
            token_hash=digest,
            label=label.strip()[:120],
            token_prefix=prefix,
            device_group_id=device_group_id,
            max_uses=max_uses,
            expires_at=expires_at,
            created_by=created_by,
        )
        self._db.add(token)
        await self._db.flush()

        if self._audit:
            await self._audit.log_user_action(
                user_id=created_by,
                user_email=created_by_email,
                action="management.enrollment_token.issued",
                description=(
                    f"Issued enrollment token '{token.label}' ({prefix}…) "
                    f"valid for {ttl_hours}h, {max_uses} use(s)."
                ),
                organization_id=organization_id,
                resource_type="enrollment_token",
                resource_id=str(token.id),
                severity="warning",
            )

        logger.info(
            "Enrollment token %s issued for organization %s (%d use(s), %dh).",
            prefix,
            organization_id,
            max_uses,
            ttl_hours,
        )
        return IssuedToken(
            token=plaintext,
            token_id=token.id,
            label=token.label,
            prefix=prefix,
            expires_at=expires_at,
            max_uses=max_uses,
            device_group_id=device_group_id,
        )

    async def revoke_token(
        self,
        organization_id: uuid.UUID,
        token_id: uuid.UUID,
        revoked_by: uuid.UUID,
        revoked_by_email: str,
    ) -> EnrollmentToken:
        token = (
            await self._db.execute(
                select(EnrollmentToken).where(
                    EnrollmentToken.id == token_id,
                    EnrollmentToken.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if token is None:
            raise EnrollmentError("Enrollment token not found.", code="TOKEN_NOT_FOUND")

        token.revoked = True
        token.revoked_at = datetime.now(timezone.utc)
        token.revoked_by = revoked_by
        await self._db.flush()

        if self._audit:
            await self._audit.log_user_action(
                user_id=revoked_by,
                user_email=revoked_by_email,
                action="management.enrollment_token.revoked",
                description=f"Revoked enrollment token '{token.label}' ({token.token_prefix}…).",
                organization_id=organization_id,
                resource_type="enrollment_token",
                resource_id=str(token.id),
                severity="warning",
            )
        return token

    # ------------------------------------------------------------------
    # Enrollment
    # ------------------------------------------------------------------

    async def enroll(
        self,
        token_plaintext: str,
        hostname: str,
        os_type: str = "windows",
        os_version: Optional[str] = None,
        os_build: Optional[str] = None,
        agent_version: Optional[str] = None,
        ip_address: Optional[str] = None,
        mac_address: Optional[str] = None,
        hardware: Optional[dict[str, Any]] = None,
    ) -> EnrolledDevice:
        """
        Admit an endpoint into an organization.

        Re-enrollment of a machine already known by hardware fingerprint
        updates it in place rather than creating a second record. Without that,
        a reimaged laptop becomes a duplicate: the fleet count drifts upward,
        the old record goes permanently offline and generates alerts nobody can
        act on, and the licence ceiling is consumed by ghosts.
        """
        token = await self._resolve_token(token_plaintext)
        organization_id = token.organization_id

        fingerprint = compute_hardware_fingerprint(hardware or {})
        clean_hostname = (hostname or "").strip()[:255]
        if not clean_hostname:
            raise EnrollmentError("A hostname is required to enroll.")

        existing = await self._find_existing_device(
            organization_id, fingerprint, clean_hostname
        )
        is_reenrollment = existing is not None

        if not is_reenrollment:
            await self._assert_capacity(organization_id)

        now = datetime.now(timezone.utc)

        if existing is None:
            device = Device(
                organization_id=organization_id,
                hostname=clean_hostname,
                os_type=os_type,
                first_enrolled_at=now,
            )
            self._db.add(device)
        else:
            device = existing
            device.hostname = clean_hostname

        device.os_version = os_version
        device.os_build = os_build
        device.agent_version = agent_version
        device.ip_address = ip_address
        device.mac_address = mac_address
        device.agent_status = "online"
        device.last_seen_at = now
        device.hardware_info = hardware or {}
        await self._db.flush()

        # Re-enrolment revokes the previous credential. A machine that has just
        # proven possession of a valid enrollment token is the machine; leaving
        # the old credential live would mean a stolen one keeps working
        # indefinitely after the legitimate agent was reinstalled.
        if is_reenrollment:
            await self._revoke_credentials(
                device.id, reason="superseded by re-enrollment"
            )

        credential_plaintext = await self._issue_credential(
            device=device,
            organization_id=organization_id,
            fingerprint=fingerprint,
            token_id=token.id,
        )

        group_ids = await self._apply_token_group(device, token)

        token.use_count += 1
        token.last_used_at = now
        token.last_used_ip = ip_address
        await self._db.flush()

        if self._audit:
            await self._audit.log(
                action="management.device.enrolled",
                description=(
                    f"{'Re-enrolled' if is_reenrollment else 'Enrolled'} endpoint "
                    f"{clean_hostname} using token '{token.label}'."
                ),
                actor_type="device",
                actor_id=str(device.id),
                actor_name=clean_hostname,
                organization_id=organization_id,
                resource_type="device",
                resource_id=str(device.id),
                severity="info",
                ip_address=ip_address,
                metadata={
                    "re_enrollment": is_reenrollment,
                    "token_prefix": token.token_prefix,
                    "agent_version": agent_version,
                },
            )

        logger.info(
            "%s endpoint %s (%s) into organization %s.",
            "Re-enrolled" if is_reenrollment else "Enrolled",
            clean_hostname,
            device.id,
            organization_id,
        )

        return EnrolledDevice(
            device_id=device.id,
            organization_id=organization_id,
            credential=credential_plaintext,
            credential_expires_at=now + timedelta(days=_DEFAULT_CREDENTIAL_TTL_DAYS),
            hostname=clean_hostname,
            is_reenrollment=is_reenrollment,
            device_group_ids=group_ids,
        )

    # ------------------------------------------------------------------
    # Device authentication
    # ------------------------------------------------------------------

    async def authenticate(
        self, credential_plaintext: str, ip_address: Optional[str] = None
    ) -> DeviceIdentity:
        """
        Resolve an endpoint from its credential.

        The device row is re-read on every call rather than trusted from a
        cached identity, for the same reason `get_current_user` re-reads the
        user: a revoked device must stop being able to collect tasks
        immediately, not whenever something happens to expire.
        """
        if not credential_plaintext or not credential_plaintext.startswith(
            _CREDENTIAL_PREFIX
        ):
            raise DeviceAuthError("malformed credential")

        digest = _hash_secret(credential_plaintext)
        credential = (
            await self._db.execute(
                select(DeviceCredential).where(DeviceCredential.secret_hash == digest)
            )
        ).scalar_one_or_none()

        if credential is None:
            raise DeviceAuthError("unknown credential")
        if credential.revoked:
            # A revoked credential being presented is worth noticing: either an
            # agent was not told, or a copy was taken before revocation.
            logger.warning(
                "Revoked device credential presented for device %s from %s.",
                credential.device_id,
                ip_address or "unknown",
            )
            raise DeviceAuthError("revoked credential")

        expires_at = _as_aware(credential.expires_at)
        if expires_at is not None and expires_at < datetime.now(timezone.utc):
            raise DeviceAuthError("expired credential")

        device = (
            await self._db.execute(select(Device).where(Device.id == credential.device_id))
        ).scalar_one_or_none()
        if device is None:
            raise DeviceAuthError("device no longer exists")

        credential.last_used_at = datetime.now(timezone.utc)
        credential.last_used_ip = ip_address

        return DeviceIdentity(
            device_id=device.id,
            organization_id=device.organization_id,
            credential_id=credential.id,
            hostname=device.hostname,
            is_isolated=device.is_isolated,
        )

    async def rotate_credential(
        self, identity: DeviceIdentity, hardware: Optional[dict[str, Any]] = None
    ) -> tuple[str, datetime]:
        """
        Replace a device's credential with a fresh one.

        The fingerprint is checked here rather than on every request. Verifying
        it constantly would lock out a legitimate endpoint after any hardware
        change; checking it at rotation still makes a credential copied to a
        different machine detectable, because the clone must eventually rotate.
        """
        device = (
            await self._db.execute(select(Device).where(Device.id == identity.device_id))
        ).scalar_one()

        current = (
            await self._db.execute(
                select(DeviceCredential).where(
                    DeviceCredential.id == identity.credential_id
                )
            )
        ).scalar_one()

        presented = compute_hardware_fingerprint(hardware or {})
        if (
            presented is not None
            and current.hardware_fingerprint is not None
            and presented != current.hardware_fingerprint
        ):
            logger.warning(
                "Device %s attempted rotation from a different hardware fingerprint.",
                identity.device_id,
            )
            if self._audit:
                await self._audit.log_security_event(
                    event_type="device.fingerprint_mismatch",
                    description=(
                        f"Endpoint {device.hostname} presented a credential from "
                        f"hardware that does not match its enrolment."
                    ),
                    severity="critical",
                    organization_id=identity.organization_id,
                    resource_type="device",
                    resource_id=str(identity.device_id),
                )
            raise DeviceAuthError("hardware fingerprint mismatch")

        plaintext = await self._issue_credential(
            device=device,
            organization_id=identity.organization_id,
            fingerprint=current.hardware_fingerprint or presented,
            token_id=current.enrolled_via_token_id,
        )

        current.revoked = True
        current.revoked_at = datetime.now(timezone.utc)
        current.revoked_reason = "rotated"
        await self._db.flush()

        expires_at = datetime.now(timezone.utc) + timedelta(days=_DEFAULT_CREDENTIAL_TTL_DAYS)
        return plaintext, expires_at

    async def revoke_device(
        self,
        organization_id: uuid.UUID,
        device_id: uuid.UUID,
        revoked_by: uuid.UUID,
        revoked_by_email: str,
        reason: str,
    ) -> None:
        """
        Cut an endpoint off from the management plane.

        The device row is kept. Its findings, scans, and audit history remain
        the record of what happened on that machine, and deleting it to revoke
        access would destroy exactly the evidence a revocation usually
        accompanies.
        """
        device = (
            await self._db.execute(
                select(Device).where(
                    Device.id == device_id, Device.organization_id == organization_id
                )
            )
        ).scalar_one_or_none()
        if device is None:
            raise EnrollmentError("Device not found.", code="DEVICE_NOT_FOUND")

        await self._revoke_credentials(device_id, reason=reason)
        device.agent_status = "offline"
        await self._db.flush()

        if self._audit:
            await self._audit.log_user_action(
                user_id=revoked_by,
                user_email=revoked_by_email,
                action="management.device.revoked",
                description=f"Revoked management access for {device.hostname}: {reason}",
                organization_id=organization_id,
                resource_type="device",
                resource_id=str(device_id),
                severity="warning",
            )
        logger.warning("Device %s revoked: %s", device.hostname, reason)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    async def _resolve_token(self, plaintext: str) -> EnrollmentToken:
        if not plaintext or not plaintext.startswith(_ENROLLMENT_PREFIX):
            raise EnrollmentError(
                "That enrollment token is not valid.", code="INVALID_ENROLLMENT_TOKEN"
            )

        token = (
            await self._db.execute(
                select(EnrollmentToken).where(
                    EnrollmentToken.token_hash == _hash_secret(plaintext)
                )
            )
        ).scalar_one_or_none()

        # One message for every rejection: an enrollment endpoint is reachable
        # by anything that can connect, and distinguishing "expired" from
        # "unknown" would confirm which guessed tokens once existed.
        generic = EnrollmentError(
            "That enrollment token is not valid.", code="INVALID_ENROLLMENT_TOKEN"
        )
        if token is None:
            raise generic
        if token.revoked:
            logger.warning("Revoked enrollment token %s presented.", token.token_prefix)
            raise generic
        expires_at = _as_aware(token.expires_at)
        if expires_at is not None and expires_at < datetime.now(timezone.utc):
            raise generic
        if token.use_count >= token.max_uses:
            logger.warning(
                "Enrollment token %s presented after exhausting its %d use(s).",
                token.token_prefix,
                token.max_uses,
            )
            raise generic

        return token

    async def _assert_capacity(self, organization_id: uuid.UUID) -> None:
        """
        Refuse enrollment past the organization's device ceiling.

        Enforced here rather than reported later because the ceiling is a
        licence term: admitting devices beyond it and invoicing afterwards is
        not a decision this code gets to make on the operator's behalf.
        """
        organization = (
            await self._db.execute(
                select(Organization).where(Organization.id == organization_id)
            )
        ).scalar_one_or_none()
        if organization is None:
            raise EnrollmentError("Organization not found.", code="ORG_NOT_FOUND")
        if not organization.is_active:
            raise EnrollmentError(
                "This organization is not active.", code="ORG_INACTIVE"
            )

        current = int(
            (
                await self._db.execute(
                    select(func.count(Device.id)).where(
                        Device.organization_id == organization_id
                    )
                )
            ).scalar_one()
            or 0
        )
        if organization.max_devices and current >= organization.max_devices:
            raise EnrollmentError(
                f"This organization has reached its licensed limit of "
                f"{organization.max_devices} devices.",
                code="DEVICE_LIMIT_REACHED",
            )

    async def _find_existing_device(
        self,
        organization_id: uuid.UUID,
        fingerprint: Optional[str],
        hostname: str,
    ) -> Optional[Device]:
        """
        Locate a device this enrollment is replacing.

        Fingerprint first, because it survives a rename. Hostname is the
        fallback and is matched only when the existing record has no
        fingerprint of its own — otherwise two genuinely different machines
        that happen to share a name would be merged into one.
        """
        if fingerprint:
            matched = (
                await self._db.execute(
                    select(DeviceCredential).where(
                        DeviceCredential.organization_id == organization_id,
                        DeviceCredential.hardware_fingerprint == fingerprint,
                    )
                )
            ).scalars().first()
            if matched is not None:
                device = (
                    await self._db.execute(
                        select(Device).where(Device.id == matched.device_id)
                    )
                ).scalar_one_or_none()
                if device is not None:
                    return device

        by_hostname = (
            await self._db.execute(
                select(Device).where(
                    Device.organization_id == organization_id,
                    Device.hostname == hostname,
                )
            )
        ).scalars().first()
        if by_hostname is None:
            return None

        known_fingerprints = (
            await self._db.execute(
                select(DeviceCredential.hardware_fingerprint).where(
                    DeviceCredential.device_id == by_hostname.id,
                    DeviceCredential.hardware_fingerprint.is_not(None),
                )
            )
        ).scalars().all()
        if known_fingerprints and fingerprint and fingerprint not in known_fingerprints:
            # Same name, demonstrably different hardware — a new machine.
            return None
        return by_hostname

    async def _issue_credential(
        self,
        device: Device,
        organization_id: uuid.UUID,
        fingerprint: Optional[str],
        token_id: Optional[uuid.UUID],
    ) -> str:
        plaintext, digest, prefix = _generate(_CREDENTIAL_PREFIX)
        now = datetime.now(timezone.utc)

        credential = DeviceCredential(
            device_id=device.id,
            organization_id=organization_id,
            secret_hash=digest,
            secret_prefix=prefix,
            hardware_fingerprint=fingerprint,
            issued_at=now,
            expires_at=now + timedelta(days=_DEFAULT_CREDENTIAL_TTL_DAYS),
            enrolled_via_token_id=token_id,
        )
        self._db.add(credential)
        await self._db.flush()
        return plaintext

    async def _revoke_credentials(self, device_id: uuid.UUID, reason: str) -> int:
        credentials = (
            await self._db.execute(
                select(DeviceCredential).where(
                    DeviceCredential.device_id == device_id,
                    DeviceCredential.revoked.is_(False),
                )
            )
        ).scalars().all()

        now = datetime.now(timezone.utc)
        for credential in credentials:
            credential.revoked = True
            credential.revoked_at = now
            credential.revoked_reason = reason[:255]
        if credentials:
            await self._db.flush()
        return len(credentials)

    async def _require_group(
        self, organization_id: uuid.UUID, group_id: uuid.UUID
    ) -> DeviceGroup:
        group = (
            await self._db.execute(
                select(DeviceGroup).where(
                    DeviceGroup.id == group_id,
                    DeviceGroup.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
        if group is None:
            raise EnrollmentError("Device group not found.", code="GROUP_NOT_FOUND")
        return group

    async def _apply_token_group(
        self, device: Device, token: EnrollmentToken
    ) -> tuple[uuid.UUID, ...]:
        if token.device_group_id is None:
            return ()

        already = (
            await self._db.execute(
                select(DeviceGroupMembership).where(
                    DeviceGroupMembership.device_id == device.id,
                    DeviceGroupMembership.group_id == token.device_group_id,
                )
            )
        ).scalar_one_or_none()
        if already is None:
            self._db.add(
                DeviceGroupMembership(
                    device_id=device.id,
                    group_id=token.device_group_id,
                    organization_id=token.organization_id,
                )
            )
            await self._db.flush()
        return (token.device_group_id,)

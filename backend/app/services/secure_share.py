from __future__ import annotations

"""
Secure Share — domain rules.

The foundation layer: how a share secret is generated and protected, how a
share's validity is decided, and who is authorized to redeem it. It holds no
cryptographic file key logic (that reuses `app.agents.quantum.pqc` in a later
phase) and performs no upload or decryption. What it guarantees here:

- the redemption secret is high-entropy and never stored — only an HMAC of it;
- the human-friendly reference is separate from the secret and cannot redeem;
- expiration, revocation, and download-limit rules are evaluated from real
  state, never assumed;
- authorization is by ownership and recipient identity within one organization.
"""

import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Optional

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.secure_share import SecureShare, SecureShareEvent


class SecureShareError(ValueError):
    """A domain rule was violated. The message is safe to show a user."""

    def __init__(self, message: str, code: str = "SECURE_SHARE_ERROR") -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Classification and expiration — closed, supported sets only
# ---------------------------------------------------------------------------

CLASSIFICATIONS: frozenset[str] = frozenset(
    {"public", "internal", "confidential", "restricted"}
)

# Supported expirations. A share must expire; there is no "never".
EXPIRATION_OPTIONS: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}
_MAX_EXPIRATION = timedelta(days=7)
_MAX_DOWNLOADS = 100


def validate_classification(value: str) -> str:
    text = (value or "").strip().lower()
    if text not in CLASSIFICATIONS:
        raise SecureShareError(
            f"Unknown classification {value!r}. Supported: "
            f"{', '.join(sorted(CLASSIFICATIONS))}.",
            code="INVALID_CLASSIFICATION",
        )
    return text


def resolve_expiration(option: str, now: Optional[datetime] = None) -> datetime:
    """Turn a supported expiration option into an absolute UTC instant."""
    now = now or datetime.now(timezone.utc)
    delta = EXPIRATION_OPTIONS.get(option)
    if delta is None:
        raise SecureShareError(
            f"Unsupported expiration {option!r}. Supported: "
            f"{', '.join(EXPIRATION_OPTIONS)}.",
            code="INVALID_EXPIRATION",
        )
    return now + delta


def validate_max_downloads(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SecureShareError("max_downloads must be an integer.", code="INVALID_MAX_DOWNLOADS")
    if not 1 <= value <= _MAX_DOWNLOADS:
        raise SecureShareError(
            f"max_downloads must be between 1 and {_MAX_DOWNLOADS}.",
            code="INVALID_MAX_DOWNLOADS",
        )
    return value


# ---------------------------------------------------------------------------
# Share secret and reference
# ---------------------------------------------------------------------------

# A reference alphabet without visually ambiguous characters (no 0/O/1/I/L),
# so a code read off a screen is transcribed correctly.
_REFERENCE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


@dataclass(frozen=True)
class IssuedShareSecret:
    """A freshly minted secret. `secret` is returned to the caller exactly once."""

    secret: str
    reference: str
    token_hash: str


def generate_share_secret() -> IssuedShareSecret:
    """
    Mint a redemption secret, its stored hash, and a separate human reference.

    The secret is 256 bits of entropy — far beyond brute force — so its hash is
    a keyed HMAC rather than a slow password KDF. The reference is generated
    independently and is not sufficient to redeem: it only names the share.
    """
    secret = secrets.token_urlsafe(32)
    reference = "-".join(
        "".join(secrets.choice(_REFERENCE_ALPHABET) for _ in range(4)) for _ in range(3)
    )
    return IssuedShareSecret(secret=secret, reference=reference, token_hash=hash_token(secret))


def hash_token(secret: str) -> str:
    """
    A keyed hash of the redemption secret, for storage.

    HMAC-SHA-256 keyed by the application secret: a database leak alone cannot
    be turned back into a redemption secret, and the key stops precomputation.
    The raw secret is never written anywhere.
    """
    key = get_settings().secret_key.encode("utf-8")
    return hmac.new(key, secret.encode("utf-8"), sha256).hexdigest()


def verify_token(secret: str, token_hash: str) -> bool:
    """Constant-time check of a presented secret against a stored hash."""
    return hmac.compare_digest(hash_token(secret), token_hash or "")


# ---------------------------------------------------------------------------
# Validity and authorization
# ---------------------------------------------------------------------------


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_expired(share: SecureShare, now: Optional[datetime] = None) -> bool:
    now = now or datetime.now(timezone.utc)
    expires = _aware(share.expires_at)
    return expires is not None and expires <= now


def is_revoked(share: SecureShare) -> bool:
    return share.status == "revoked" or share.revoked_at is not None


def downloads_remaining(share: SecureShare) -> int:
    return max(0, share.max_downloads - share.downloads_used)


def effective_status(share: SecureShare, now: Optional[datetime] = None) -> str:
    """The share's real status right now, without needing a background sweep."""
    if is_revoked(share):
        return "revoked"
    if is_expired(share, now):
        return "expired"
    if downloads_remaining(share) <= 0:
        return "exhausted"
    return "active"


def assert_redeemable(share: SecureShare, now: Optional[datetime] = None) -> None:
    """Raise the specific reason a share cannot be redeemed, or return."""
    status = effective_status(share, now)
    if status == "revoked":
        raise SecureShareError("This share has been revoked.", code="REVOKED")
    if status == "expired":
        raise SecureShareError("This share has expired.", code="EXPIRED")
    if status == "exhausted":
        raise SecureShareError("This share's download limit has been reached.", code="LIMIT_REACHED")


def is_authorized_recipient(share: SecureShare, user_id: uuid.UUID, user_email: str) -> bool:
    """
    Whether this authenticated user is the share's intended recipient.

    Matches on the resolved recipient user id when present, otherwise on the
    email the share was addressed to (case-insensitive). The sender is not, by
    virtue of being the sender, a recipient.
    """
    if share.recipient_user_id is not None and share.recipient_user_id == user_id:
        return True
    if share.recipient_user_id is None and share.recipient_email:
        return share.recipient_email.strip().lower() == (user_email or "").strip().lower()
    return False


async def consume_download(db: AsyncSession, share: SecureShare, now: Optional[datetime] = None) -> bool:
    """
    Atomically claim one download slot.

    A single conditional UPDATE guarded by `downloads_used < max_downloads` so
    two concurrent downloads cannot both push the count past the limit — the
    race the download endpoint must not lose. Returns True if a slot was
    claimed. The caller only streams the file when this returns True.
    """
    now = now or datetime.now(timezone.utc)
    result = await db.execute(
        update(SecureShare)
        .where(
            SecureShare.id == share.id,
            SecureShare.status == "active",
            SecureShare.revoked_at.is_(None),
            SecureShare.expires_at > now,
            SecureShare.downloads_used < SecureShare.max_downloads,
        )
        .values(downloads_used=SecureShare.downloads_used + 1)
        # Run as pure SQL — the count is claimed in the database, not evaluated
        # in Python (which would trip on naive/aware datetime comparison and,
        # more importantly, would not be atomic across concurrent requests).
        .execution_options(synchronize_session=False)
    )
    claimed = (result.rowcount or 0) == 1
    if claimed:
        await db.refresh(share)
        # Mark exhaustion so the status is truthful without waiting for a read.
        if downloads_remaining(share) <= 0:
            share.status = "exhausted"
            await db.flush()
    return claimed


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

EVENT_TYPES: frozenset[str] = frozenset(
    {
        "upload", "scan", "classification", "encryption", "share_created",
        "redeem_attempt", "authorized", "denied", "decrypt", "download",
        "revoked", "expired", "integrity_failure", "malware_detected",
    }
)


async def record_event(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    event_type: str,
    outcome: str = "success",
    secure_file_id: Optional[uuid.UUID] = None,
    secure_share_id: Optional[uuid.UUID] = None,
    actor_user_id: Optional[uuid.UUID] = None,
    detail: Optional[str] = None,
    correlation_id: Optional[str] = None,
) -> SecureShareEvent:
    """
    Append one domain event. Never records plaintext, a key, or the raw token.

    The caller is responsible for keeping `detail` free of secrets — it is a
    short human note, not a place for evidence.
    """
    if event_type not in EVENT_TYPES:
        raise SecureShareError(f"Unknown event type {event_type!r}.", code="INVALID_EVENT")
    event = SecureShareEvent(
        organization_id=organization_id,
        secure_file_id=secure_file_id,
        secure_share_id=secure_share_id,
        actor_user_id=actor_user_id,
        event_type=event_type,
        outcome=outcome,
        detail=detail,
        correlation_id=correlation_id,
    )
    db.add(event)
    await db.flush()
    return event

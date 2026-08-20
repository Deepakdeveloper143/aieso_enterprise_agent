from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

import bcrypt
import jwt

from app.config import get_settings
from app.exceptions import AuthError

logger = logging.getLogger(__name__)
settings = get_settings()

# Rejected outright rather than merely warned about — a deployment running on
# the sample key has no authentication at all, since anyone can mint tokens.
INSECURE_SECRET_KEYS = frozenset({
    "change-me",
    "change-this-to-a-long-random-secret-key-in-production",
    "secret",
    "changeme",
})

_MIN_SECRET_LENGTH = 32
_BCRYPT_ROUNDS = 12


class TokenType(str, Enum):
    ACCESS = "access"
    REFRESH = "refresh"


@dataclass(frozen=True)
class TokenClaims:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    role: str
    email: str
    token_type: TokenType
    jti: str
    expires_at: datetime
    issued_at: datetime


class TokenError(AuthError):
    """A token was missing, malformed, expired, or of the wrong type."""

    def __init__(self, reason: str) -> None:
        # Initialize the base directly. Deriving from UnauthorizedError and
        # then overwriting self.message left the exception's args holding the
        # generic text, so the actual reason never reached the caller.
        super().__init__(f"Invalid token: {reason}", code="INVALID_TOKEN")


# ----------------------------------------------------------------------
# Secret validation
# ----------------------------------------------------------------------

def validate_secret_key(secret: str, debug: bool = False) -> None:
    """
    Refuse to start with a guessable signing key.

    Called at application startup so the failure is loud and immediate rather
    than surfacing as silently forgeable tokens in production.
    """
    generate = (
        'Generate one with `python -c "import secrets; '
        'print(secrets.token_urlsafe(48))"` and set it in the environment '
        "before starting AI-ESO."
    )

    # Empty and placeholder are reported separately. Both are fatal, but they
    # send someone to different places: a blank value usually means the key was
    # never filled in — a `SECRET_KEY=` line with nothing after it reads as
    # "configured" at a glance — while a placeholder means a template was
    # copied verbatim. Reporting the first as the second sends an operator
    # searching their .env for a default that is not there.
    if not secret:
        raise RuntimeError(f"SECRET_KEY is empty or unset. {generate}")
    if secret in INSECURE_SECRET_KEYS:
        raise RuntimeError(f"SECRET_KEY is set to a known placeholder value. {generate}")
    if len(secret) < _MIN_SECRET_LENGTH and not debug:
        raise RuntimeError(
            f"SECRET_KEY must be at least {_MIN_SECRET_LENGTH} characters in production; "
            f"the configured value is {len(secret)}."
        )


# ----------------------------------------------------------------------
# Password hashing
# ----------------------------------------------------------------------

def _prehash(password: str) -> bytes:
    """
    Compress the password to a fixed 44-byte digest before bcrypt.

    bcrypt silently truncates input beyond 72 bytes, which would make two long
    passwords sharing a 72-byte prefix interchangeable. SHA-256 then base64
    keeps the full password material significant at any length.
    """
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("Password must not be empty.")
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(password: str, hashed: Optional[str]) -> bool:
    """
    Check a password against its hash.

    When no hash exists a dummy comparison still runs, so the response time
    does not reveal whether an account exists.
    """
    if not hashed:
        bcrypt.checkpw(_prehash(password), _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(_prehash(password), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


# Precomputed once at import: comparing against it costs the same as a real check.
_DUMMY_HASH = bcrypt.hashpw(_prehash("dummy-password-for-timing"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS))


# ----------------------------------------------------------------------
# Token issuance and verification
# ----------------------------------------------------------------------

def _encode(
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    role: str,
    email: str,
    token_type: TokenType,
    expires_delta: timedelta,
) -> tuple[str, str, datetime]:
    now = datetime.now(timezone.utc)
    expires_at = now + expires_delta
    jti = secrets.token_urlsafe(16)

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "org": str(organization_id),
        "role": role,
        "email": email,
        "type": token_type.value,
        "jti": jti,
        # RFC 7519 NumericDate permits non-integer values, and sub-second
        # precision matters here: `iat` is compared against password_changed_at
        # to invalidate tokens issued before a password change. Truncating to
        # whole seconds made that comparison depend on millisecond alignment.
        "iat": now.timestamp(),
        "nbf": now.timestamp(),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, expires_at


def create_access_token(
    user_id: uuid.UUID, organization_id: uuid.UUID, role: str, email: str
) -> tuple[str, str, datetime]:
    return _encode(
        user_id,
        organization_id,
        role,
        email,
        TokenType.ACCESS,
        timedelta(minutes=settings.access_token_expire_minutes),
    )


def create_refresh_token(
    user_id: uuid.UUID, organization_id: uuid.UUID, role: str, email: str
) -> tuple[str, str, datetime]:
    return _encode(
        user_id,
        organization_id,
        role,
        email,
        TokenType.REFRESH,
        timedelta(days=settings.refresh_token_expire_days),
    )


def decode_token(token: str, expected_type: TokenType) -> TokenClaims:
    """
    Verify a token's signature, expiry, and type.

    The algorithm is pinned to the configured one: accepting the header's
    `alg` would allow an attacker to present an unsigned "none" token or
    downgrade an RS256 deployment to HS256 using the public key as the secret.
    """
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub", "type", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        raise TokenError("the token has expired")
    except jwt.InvalidTokenError as exc:
        raise TokenError(str(exc) or "signature verification failed")

    actual_type = payload.get("type")
    if actual_type != expected_type.value:
        # A refresh token presented as an access token would otherwise grant
        # long-lived API access, defeating short access-token lifetimes.
        raise TokenError(f"expected a {expected_type.value} token, got '{actual_type}'")

    try:
        return TokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            organization_id=uuid.UUID(payload["org"]),
            role=payload["role"],
            email=payload.get("email", ""),
            token_type=TokenType(actual_type),
            jti=payload["jti"],
            expires_at=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
            issued_at=datetime.fromtimestamp(payload["iat"], tz=timezone.utc),
        )
    except (KeyError, ValueError) as exc:
        raise TokenError(f"malformed claims: {exc}")


def hash_token(token: str) -> str:
    """
    Digest used to store refresh tokens.

    Only the digest is persisted, so a database disclosure does not hand an
    attacker usable refresh tokens.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

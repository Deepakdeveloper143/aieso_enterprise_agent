from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings
from app.exceptions import InvalidMFACodeError

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Time-based one-time passwords (RFC 6238) and secret protection.
#
# Implemented directly rather than via `pyotp`. The algorithm is thirty lines
# of HMAC, and the parts that actually decide whether the second factor holds
# — constant-time comparison, replay rejection, a bounded drift window — are
# decisions this file has to make regardless of which library computes the
# digest. Adding a dependency would not remove any of them.
#
# SHA-1 is the digest, which looks wrong out of context. HOTP's security does
# not rest on collision resistance, only on HMAC's PRF property, for which
# HMAC-SHA1 remains sound; and every widely deployed authenticator app assumes
# SHA-1. Choosing SHA-256 here would silently break enrolment on most phones
# in exchange for no real gain.
# ----------------------------------------------------------------------

_SECRET_BYTES = 20  # 160 bits, the RFC 4226 recommendation
_HKDF_INFO = b"aieso-mfa-secret-encryption-v1"
_BACKUP_CODE_BYTES = 5  # 40 bits, rendered as 8 base32 characters
_KEY_VERSION = 1


@dataclass(frozen=True)
class EncryptedSecret:
    """A TOTP secret at rest."""

    ciphertext: str
    nonce: str
    key_version: int


@dataclass(frozen=True)
class TOTPVerification:
    """The outcome of checking a submitted code."""

    valid: bool
    step: Optional[int] = None


# ----------------------------------------------------------------------
# Secret generation and encoding
# ----------------------------------------------------------------------

def generate_totp_secret() -> str:
    """A fresh base32 secret, in the form authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(_SECRET_BYTES)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    """
    Decode a base32 secret, tolerating the formatting users introduce.

    Authenticator secrets get transcribed by hand, and people insert spaces and
    lowercase them. Rejecting those would produce an enrolment failure whose
    cause is invisible to the person hitting it.
    """
    normalized = secret.strip().replace(" ", "").replace("-", "").upper()
    padding = "=" * (-len(normalized) % 8)
    try:
        return base64.b32decode(normalized + padding, casefold=True)
    except Exception as exc:
        raise ValueError("The MFA secret is not valid base32.") from exc


# ----------------------------------------------------------------------
# Code generation and verification
# ----------------------------------------------------------------------

def _hotp(key: bytes, counter: int, digits: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10**digits)).zfill(digits)


def current_step(period_seconds: int, at: Optional[float] = None) -> int:
    return int((at if at is not None else time.time()) // period_seconds)


def generate_totp(
    secret: str,
    period_seconds: Optional[int] = None,
    digits: Optional[int] = None,
    at: Optional[float] = None,
) -> str:
    """
    The code valid at `at`.

    Exported because enrolment confirmation and the test suite both need to
    produce a code the same way the verifier will read it.
    """
    settings = get_settings()
    period = period_seconds or settings.mfa_totp_period_seconds
    length = digits or settings.mfa_totp_digits
    return _hotp(_decode_secret(secret), current_step(period, at), length)


def verify_totp(
    secret: str,
    code: str,
    last_used_step: Optional[int] = None,
    period_seconds: Optional[int] = None,
    digits: Optional[int] = None,
    skew_steps: Optional[int] = None,
    at: Optional[float] = None,
) -> TOTPVerification:
    """
    Check a submitted code, rejecting replays.

    Two properties beyond computing the digest:

    Every candidate step is compared in constant time, and all of them are
    checked even after one matches. Returning early on a match makes
    verification time depend on *which* step matched, which leaks the client's
    clock offset — small, but free to avoid.

    A step at or below `last_used_step` is refused even when the code is
    arithmetically correct. A TOTP code stays valid for its entire window, so
    without this an attacker who captures one — shoulder-surfing, or a phishing
    proxy relaying it — can reuse it for the remainder of that window. This is
    what makes the factor single-use rather than merely time-limited.
    """
    settings = get_settings()
    period = period_seconds or settings.mfa_totp_period_seconds
    length = digits or settings.mfa_totp_digits
    drift = settings.mfa_totp_skew_steps if skew_steps is None else skew_steps

    submitted = (code or "").strip().replace(" ", "").replace("-", "")
    if not submitted.isdigit() or len(submitted) != length:
        return TOTPVerification(valid=False)

    try:
        key = _decode_secret(secret)
    except ValueError:
        logger.error("Stored MFA secret could not be decoded.")
        return TOTPVerification(valid=False)

    now_step = current_step(period, at)
    matched_step: Optional[int] = None

    for offset in range(-drift, drift + 1):
        candidate_step = now_step + offset
        if candidate_step < 0:
            continue
        expected = _hotp(key, candidate_step, length)
        if hmac.compare_digest(expected, submitted) and matched_step is None:
            matched_step = candidate_step

    if matched_step is None:
        return TOTPVerification(valid=False)

    if last_used_step is not None and matched_step <= last_used_step:
        logger.warning(
            "Rejected a replayed MFA code (step %d, last accepted %d).",
            matched_step,
            last_used_step,
        )
        return TOTPVerification(valid=False)

    return TOTPVerification(valid=True, step=matched_step)


def provisioning_uri(secret: str, account_name: str, issuer: Optional[str] = None) -> str:
    """
    The `otpauth://` URI an authenticator app scans.

    Every component is percent-encoded: an account name is an email address
    and an issuer is operator-configured, and either can contain characters
    that would otherwise terminate the query string and produce a URI that
    enrols against the wrong parameters.
    """
    settings = get_settings()
    issuer_name = issuer or settings.mfa_issuer
    label = quote(f"{issuer_name}:{account_name}", safe="")
    params = "&".join(
        [
            f"secret={quote(secret, safe='')}",
            f"issuer={quote(issuer_name, safe='')}",
            "algorithm=SHA1",
            f"digits={settings.mfa_totp_digits}",
            f"period={settings.mfa_totp_period_seconds}",
        ]
    )
    return f"otpauth://totp/{label}?{params}"


# ----------------------------------------------------------------------
# Secret encryption at rest
# ----------------------------------------------------------------------

def _encryption_key(key_version: int = _KEY_VERSION) -> bytes:
    """
    Derive the secret-encryption key from the application signing key.

    Derived rather than reused directly so that the key encrypting MFA secrets
    is not the same value that signs tokens: distinct purposes should not share
    key material, and HKDF gives that separation for free. The version is bound
    into the derivation, so rotating it produces a genuinely different key
    rather than the same one under a new label.
    """
    settings = get_settings()
    if not settings.secret_key:
        raise RuntimeError("SECRET_KEY must be configured before MFA secrets can be stored.")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_HKDF_INFO + str(key_version).encode("ascii"),
    ).derive(settings.secret_key.encode("utf-8"))


def encrypt_secret(secret: str, key_version: int = _KEY_VERSION) -> EncryptedSecret:
    """Encrypt a TOTP secret for storage with AES-256-GCM."""
    aesgcm = AESGCM(_encryption_key(key_version))
    nonce = secrets.token_bytes(12)
    # The key version is authenticated as associated data, so a stored row
    # cannot be replayed against a different key version to force a downgrade.
    ciphertext = aesgcm.encrypt(
        nonce, secret.encode("utf-8"), str(key_version).encode("ascii")
    )
    return EncryptedSecret(
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        nonce=base64.b64encode(nonce).decode("ascii"),
        key_version=key_version,
    )


def decrypt_secret(stored: EncryptedSecret) -> str:
    """Recover a stored TOTP secret."""
    aesgcm = AESGCM(_encryption_key(stored.key_version))
    try:
        plaintext = aesgcm.decrypt(
            base64.b64decode(stored.nonce),
            base64.b64decode(stored.ciphertext),
            str(stored.key_version).encode("ascii"),
        )
    except Exception as exc:
        # Reached when SECRET_KEY changed after enrolment. Surfaced explicitly
        # because the fix — restore the key, or re-enrol the user — is not
        # something a generic decryption error would suggest.
        raise InvalidMFACodeError() from exc
    return plaintext.decode("utf-8")


# ----------------------------------------------------------------------
# Backup codes
# ----------------------------------------------------------------------

def generate_backup_codes(count: Optional[int] = None) -> list[str]:
    """
    Single-use recovery codes, shown to the user exactly once.

    Base32 without padding, grouped for legibility: these get written down and
    typed back in under stress, and an alphabet without 0/O/1/I confusion is
    worth the four bits it costs.
    """
    settings = get_settings()
    total = count or settings.mfa_backup_code_count
    codes: list[str] = []
    for _ in range(total):
        raw = base64.b32encode(secrets.token_bytes(_BACKUP_CODE_BYTES)).decode("ascii")
        cleaned = raw.rstrip("=")
        codes.append(f"{cleaned[:4]}-{cleaned[4:8]}")
    return codes


def hash_backup_code(code: str) -> str:
    """
    Digest a backup code for storage.

    bcrypt is used rather than a bare SHA-256 for the same reason it is used
    for passwords: these are short, human-typed secrets, and an unsalted fast
    hash of a 40-bit value is enumerable offline in minutes.
    """
    import bcrypt

    normalized = _normalize_backup_code(code)
    digest = base64.b64encode(hashlib.sha256(normalized.encode("utf-8")).digest())
    return bcrypt.hashpw(digest, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_backup_code(code: str, code_hash: str) -> bool:
    import bcrypt

    normalized = _normalize_backup_code(code)
    digest = base64.b64encode(hashlib.sha256(normalized.encode("utf-8")).digest())
    try:
        return bcrypt.checkpw(digest, code_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _normalize_backup_code(code: str) -> str:
    """Strip the formatting added for readability before comparing."""
    return (code or "").strip().upper().replace(" ", "").replace("-", "")

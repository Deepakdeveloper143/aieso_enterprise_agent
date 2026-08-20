from __future__ import annotations

import base64
import hashlib
import logging
import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings
from app.exceptions import AIESOBaseError

logger = logging.getLogger(__name__)

# The key sealing the vault's own key material is derived from the application
# signing key, not equal to it. Distinct purposes should never share key
# material, and HKDF gives that separation for the cost of one derivation.
_HKDF_INFO = b"aieso-vault-key-encryption-v1"
_SEAL_KEY_VERSION = 1
_NONCE_BYTES = 12

# Recovery identifiers carry 256 bits. They are machine-generated lookup
# tokens, so there is no usability reason to shorten them and nothing to guess
# at this size.
_RECOVERY_BYTES = 32
_RECOVERY_PREFIX = "AIESO"


class VaultError(AIESOBaseError):
    """A vault operation failed."""

    def __init__(self, message: str, code: str = "VAULT_ERROR") -> None:
        super().__init__(message, code=code)


class VaultSealError(VaultError):
    """
    The vault's key material could not be unsealed.

    Almost always means `SECRET_KEY` changed after the vault was created. Named
    distinctly because the remedy — restore the previous key — is not something
    a generic decryption failure would suggest, and because the alternative
    reading ("the data is corrupt") would send someone to restore a backup they
    do not need.
    """

    def __init__(self) -> None:
        super().__init__(
            "The vault key could not be unsealed. This normally means SECRET_KEY "
            "changed after the vault was created; restore the previous value, or "
            "the secrets sealed under it cannot be recovered.",
            code="VAULT_SEAL_FAILED",
        )


@dataclass(frozen=True)
class SealedMaterial:
    """Key material at rest."""

    ciphertext: str
    nonce: str
    key_version: int


class KeyProvider(ABC):
    """
    Where the vault's root key comes from.

    Abstract because the shipped implementation derives it from `SECRET_KEY`,
    which makes the vault exactly as strong as that value — an honest ceiling
    for a self-contained deployment, and not good enough for one holding
    customer data under a regulatory obligation.

    A deployment with an HSM or a cloud KMS implements this instead, and nothing
    else in the vault changes.
    """

    @property
    @abstractmethod
    def key_version(self) -> int: ...

    @abstractmethod
    def seal(self, plaintext: bytes, associated_data: bytes) -> SealedMaterial: ...

    @abstractmethod
    def unseal(self, sealed: SealedMaterial, associated_data: bytes) -> bytes: ...


class DerivedKeyProvider(KeyProvider):
    """
    Roots the vault in the application signing key.

    The default. Requires no external dependency, which is what makes an
    air-gapped or single-node install work out of the box — and is precisely
    why the limitation is documented rather than glossed: anyone who can read
    `SECRET_KEY` can open the vault.
    """

    def __init__(self, key_version: int = _SEAL_KEY_VERSION) -> None:
        self._key_version = key_version

    @property
    def key_version(self) -> int:
        return self._key_version

    def _key(self) -> bytes:
        settings = get_settings()
        if not settings.secret_key:
            raise VaultError(
                "SECRET_KEY must be configured before the vault can be used.",
                code="VAULT_NOT_CONFIGURED",
            )
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_HKDF_INFO + str(self._key_version).encode("ascii"),
        ).derive(settings.secret_key.encode("utf-8"))

    def seal(self, plaintext: bytes, associated_data: bytes) -> SealedMaterial:
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ciphertext = AESGCM(self._key()).encrypt(nonce, plaintext, associated_data)
        return SealedMaterial(
            ciphertext=base64.b64encode(ciphertext).decode("ascii"),
            nonce=base64.b64encode(nonce).decode("ascii"),
            key_version=self._key_version,
        )

    def unseal(self, sealed: SealedMaterial, associated_data: bytes) -> bytes:
        provider = (
            self
            if sealed.key_version == self._key_version
            else DerivedKeyProvider(sealed.key_version)
        )
        try:
            return AESGCM(provider._key()).decrypt(
                base64.b64decode(sealed.nonce),
                base64.b64decode(sealed.ciphertext),
                associated_data,
            )
        except Exception as exc:
            raise VaultSealError() from exc


_provider: Optional[KeyProvider] = None


def get_key_provider() -> KeyProvider:
    global _provider
    if _provider is None:
        _provider = DerivedKeyProvider()
    return _provider


def set_key_provider(provider: KeyProvider) -> None:
    """Install an HSM- or KMS-backed provider. Called during startup wiring."""
    global _provider
    _provider = provider
    logger.info("Vault key provider set to %s.", type(provider).__name__)


def reset_key_provider() -> None:
    """Test-support only."""
    global _provider
    _provider = None


# ----------------------------------------------------------------------
# Recovery identifiers
# ----------------------------------------------------------------------

def generate_recovery_id() -> str:
    """
    A lookup token for a protected document.

    Grouped and prefixed because these are read aloud, written down, and typed
    back in under pressure. The grouping costs nothing and the prefix makes a
    leaked value recognizable to a secret scanner — including this platform's
    own.

    Deliberately *not* the decryption key. A recovery id travels in tickets and
    URLs; making it sufficient to open a document would mean anyone who ever
    saw one holds decryption authority forever.
    """
    body = base64.b32encode(secrets.token_bytes(_RECOVERY_BYTES)).decode("ascii").rstrip("=")
    groups = [body[index : index + 4] for index in range(0, 24, 4)]
    return f"{_RECOVERY_PREFIX}-" + "-".join(groups)


def normalize_recovery_id(value: str) -> str:
    """Strip the formatting added for legibility before hashing or comparing."""
    return (value or "").strip().upper().replace(" ", "").replace("-", "")


def hash_recovery_id(value: str) -> str:
    """
    Digest a recovery id for storage.

    SHA-256 rather than bcrypt: this is a 256-bit machine-generated value with
    nothing to guess, and a recovery lookup happens on a request path where
    bcrypt's deliberate slowness would be a cost with no corresponding benefit.
    The same reasoning governs device credentials elsewhere in the platform.
    """
    return hashlib.sha256(normalize_recovery_id(value).encode("utf-8")).hexdigest()


def looks_like_recovery_id(value: str) -> bool:
    normalized = normalize_recovery_id(value)
    return normalized.startswith(_RECOVERY_PREFIX) and len(normalized) >= 24

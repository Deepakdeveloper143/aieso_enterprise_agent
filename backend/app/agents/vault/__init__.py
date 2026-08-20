"""
AI-ESO Secure Vault Agent.

Encrypted storage for credentials, keys, and protected documents.

**Envelope encryption throughout.** Each secret gets its own data key,
established with ML-KEM and used with AES-256-GCM; that data key is wrapped by
an organization key-encryption key, whose own secret material is sealed by the
configured `KeyProvider`. The structure exists so rotation is cheap — rewrapping
data keys takes seconds where re-encrypting every stored secret does not, and a
rotation that is expensive is one nobody performs.

**The root key is honest about its ceiling.** `DerivedKeyProvider` roots the
vault in `SECRET_KEY`, which means anyone who can read that value can open the
vault. That is a reasonable trade for a self-contained or air-gapped install and
an unreasonable one for a deployment under a regulatory obligation, so
`KeyProvider` is the documented seam for an HSM or KMS.

**Plaintext leaves through exactly one method.** `read_secret` produces values;
listings, stats, health checks, metrics, and `__repr__` carry metadata only.
There is no incidental path by which a secret reaches a log line.

**Every access is logged, including refusals.** A denied read is the more
interesting event — someone asked for something they were not entitled to — and
`VaultAccessLog` is separate from the general audit trail because it is the
record an auditor asks for first.

**Recovery identifiers are lookup tokens, not keys.** Only their digest is
stored, and recovery additionally requires authentication and authorization. A
recovery id travels in tickets and URLs; making it sufficient to open a document
would mean anyone who ever saw one holds decryption authority forever.
"""

from app.agents.vault.agent import SecureVaultAgent
from app.agents.vault.keys import (
    DerivedKeyProvider,
    KeyProvider,
    SealedMaterial,
    VaultError,
    VaultSealError,
    generate_recovery_id,
    get_key_provider,
    hash_recovery_id,
    looks_like_recovery_id,
    normalize_recovery_id,
    reset_key_provider,
    set_key_provider,
)
from app.agents.vault.service import (
    ProtectedDocumentResult,
    SecretMetadata,
    SecretNotFound,
    VaultAccessDenied,
    VaultService,
)

__all__ = [
    "SecureVaultAgent",
    "DerivedKeyProvider",
    "KeyProvider",
    "SealedMaterial",
    "VaultError",
    "VaultSealError",
    "generate_recovery_id",
    "get_key_provider",
    "hash_recovery_id",
    "looks_like_recovery_id",
    "normalize_recovery_id",
    "reset_key_provider",
    "set_key_provider",
    "ProtectedDocumentResult",
    "SecretMetadata",
    "SecretNotFound",
    "VaultAccessDenied",
    "VaultService",
]

from __future__ import annotations

import base64
import logging
import os
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# Post-quantum primitives come from quantcrypt, which wraps the PQClean
# reference implementations. This module deliberately contains no lattice
# arithmetic of its own: a hand-written ML-KEM would carry no review, no
# constant-time guarantees, and no side-channel analysis, which is strictly
# worse than depending on a vetted implementation.
try:
    from quantcrypt.dss import MLDSA_65
    from quantcrypt.kem import MLKEM_768

    _PQC_IMPORTED = True
    _PQC_IMPORT_REASON = ""
except Exception as exc:  # pragma: no cover - depends on the install environment
    MLKEM_768 = None  # type: ignore[assignment]
    MLDSA_65 = None  # type: ignore[assignment]
    _PQC_IMPORTED = False
    _PQC_IMPORT_REASON = f"{type(exc).__name__}: {exc}"


def _probe_pqc() -> tuple[bool, str]:
    """
    Whether the post-quantum primitives actually run in this environment.

    quantcrypt imports as a pure-Python package but loads its PQClean native
    binaries **lazily, on first instantiation**. On an environment missing those
    binaries — a stripped or mis-packaged install, a missing C runtime — the
    class imports cleanly and then ``MLKEM_768()`` raises ``PQAImportError``.
    Importing is therefore not proof the algorithm works, and PQAImportError is
    not an ImportError subclass, so the import guard above cannot catch it. That
    gap is exactly what turned an unsupported environment into a 500 at
    ``/vault/keys/rotate`` instead of a controlled "unavailable".

    So availability is established by actually exercising the primitives once,
    here, and reported honestly. The cost is one key generation at import; it is
    sub-millisecond where the binaries are present and only runs once.
    """
    if not _PQC_IMPORTED:
        return False, _PQC_IMPORT_REASON
    try:
        MLKEM_768().keygen()
        MLDSA_65().keygen()
        return True, ""
    except Exception as exc:  # pragma: no cover - depends on the install environment
        # Any failure to instantiate/run (PQAImportError, missing binary, …)
        # means the algorithm cannot be used here. Reported, not raised, so the
        # process still starts and the vault degrades to a controlled state.
        return False, f"{type(exc).__name__}: {exc}"


PQC_AVAILABLE, PQC_UNAVAILABLE_REASON = _probe_pqc()
if not PQC_AVAILABLE:
    logger.warning("Post-quantum primitives unavailable: %s", PQC_UNAVAILABLE_REASON)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    AEAD_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    AESGCM = None  # type: ignore[assignment]
    AEAD_AVAILABLE = False
    logger.warning("AEAD primitives unavailable: %s", exc)


KEM_ALGORITHM = "ML-KEM-768"
DSS_ALGORITHM = "ML-DSA-65"
HYBRID_ALGORITHM = "ML-KEM-768+AES-256-GCM"

_AES_KEY_BYTES = 32
_NONCE_BYTES = 12
_HKDF_INFO = b"AI-ESO hybrid envelope v1"


class PQCUnavailableError(RuntimeError):
    """Post-quantum primitives are not installed in this environment."""

    def __init__(self) -> None:
        super().__init__(
            "Post-quantum primitives are unavailable"
            + (f" ({PQC_UNAVAILABLE_REASON})" if PQC_UNAVAILABLE_REASON else "")
            + ". Install the 'quantcrypt' package to enable ML-KEM and ML-DSA."
        )


@dataclass(frozen=True)
class KeyPair:
    algorithm: str
    public_key: bytes
    secret_key: bytes

    def public_b64(self) -> str:
        return base64.b64encode(self.public_key).decode("ascii")

    def fingerprint(self) -> str:
        """SHA-256 over the public key, for inventory identification."""
        import hashlib

        return hashlib.sha256(self.public_key).hexdigest()


@dataclass(frozen=True)
class HybridEnvelope:
    """
    An encrypted payload plus everything needed to open it with the matching
    secret key.

    The data key is established with ML-KEM and used with AES-256-GCM. AES-256
    is retained rather than replaced because Grover only halves symmetric
    security, leaving roughly 128 bits — the asymmetric step is the part that
    needed changing.
    """

    algorithm: str
    kem_ciphertext: bytes
    nonce: bytes
    ciphertext: bytes

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "kem_ciphertext": base64.b64encode(self.kem_ciphertext).decode("ascii"),
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "HybridEnvelope":
        return cls(
            algorithm=data["algorithm"],
            kem_ciphertext=base64.b64decode(data["kem_ciphertext"]),
            nonce=base64.b64decode(data["nonce"]),
            ciphertext=base64.b64decode(data["ciphertext"]),
        )


def _require_pqc() -> None:
    if not PQC_AVAILABLE:
        raise PQCUnavailableError()


# ----------------------------------------------------------------------
# Key establishment (FIPS 203)
# ----------------------------------------------------------------------

def generate_kem_keypair() -> KeyPair:
    _require_pqc()
    public_key, secret_key = MLKEM_768().keygen()
    return KeyPair(algorithm=KEM_ALGORITHM, public_key=public_key, secret_key=secret_key)


def generate_signing_keypair() -> KeyPair:
    _require_pqc()
    public_key, secret_key = MLDSA_65().keygen()
    return KeyPair(algorithm=DSS_ALGORITHM, public_key=public_key, secret_key=secret_key)


# ----------------------------------------------------------------------
# Digital signatures (FIPS 204)
# ----------------------------------------------------------------------

def sign(secret_key: bytes, message: bytes) -> bytes:
    _require_pqc()
    return MLDSA_65().sign(secret_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """
    Verify a signature, returning False rather than raising on failure.

    The underlying library signals rejection with an exception; a boolean is
    easier to use correctly at call sites, where a caught-and-ignored exception
    would silently accept a forged signature.
    """
    _require_pqc()
    try:
        return bool(MLDSA_65().verify(public_key, message, signature))
    except Exception:
        return False


# ----------------------------------------------------------------------
# Hybrid encryption
# ----------------------------------------------------------------------

def _derive_data_key(shared_secret: bytes) -> bytes:
    """
    Derive the AEAD key from the KEM shared secret via HKDF.

    The shared secret is not used directly as an AES key: HKDF binds it to a
    context string and produces uniformly distributed key material.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_AES_KEY_BYTES,
        salt=None,
        info=_HKDF_INFO,
    ).derive(shared_secret)


def hybrid_encrypt(public_key: bytes, plaintext: bytes, associated_data: Optional[bytes] = None) -> HybridEnvelope:
    _require_pqc()
    if not AEAD_AVAILABLE:
        raise RuntimeError("AES-GCM is unavailable; install the 'cryptography' package.")

    kem_ciphertext, shared_secret = MLKEM_768().encaps(public_key)
    data_key = _derive_data_key(shared_secret)
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, associated_data)

    return HybridEnvelope(
        algorithm=HYBRID_ALGORITHM,
        kem_ciphertext=kem_ciphertext,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def hybrid_decrypt(
    secret_key: bytes, envelope: HybridEnvelope, associated_data: Optional[bytes] = None
) -> bytes:
    _require_pqc()
    if not AEAD_AVAILABLE:
        raise RuntimeError("AES-GCM is unavailable; install the 'cryptography' package.")

    shared_secret = MLKEM_768().decaps(secret_key, envelope.kem_ciphertext)
    data_key = _derive_data_key(shared_secret)
    # AESGCM.decrypt raises InvalidTag on any tampering, which callers should
    # let propagate rather than treat as a decryption miss.
    return AESGCM(data_key).decrypt(envelope.nonce, envelope.ciphertext, associated_data)


def capability_report() -> dict:
    """What this deployment can actually do, for health checks and audit."""
    return {
        "pqc_available": PQC_AVAILABLE,
        "pqc_unavailable_reason": PQC_UNAVAILABLE_REASON or None,
        "aead_available": AEAD_AVAILABLE,
        "kem_algorithm": KEM_ALGORITHM if PQC_AVAILABLE else None,
        "signature_algorithm": DSS_ALGORITHM if PQC_AVAILABLE else None,
        "hybrid_algorithm": HYBRID_ALGORITHM if PQC_AVAILABLE and AEAD_AVAILABLE else None,
        "standards": ["FIPS 203 (ML-KEM)", "FIPS 204 (ML-DSA)"] if PQC_AVAILABLE else [],
        "implementation": "quantcrypt / PQClean reference implementations",
    }

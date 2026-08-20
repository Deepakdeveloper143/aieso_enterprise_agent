from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

# ----------------------------------------------------------------------
# Why algorithms are classified the way they are
#
# Shor's algorithm solves integer factorization and discrete logarithms in
# polynomial time on a sufficiently large quantum computer. Every asymmetric
# algorithm whose security rests on those problems — RSA, DSA, Diffie-Hellman,
# and the entire elliptic-curve family — is therefore broken outright, not
# merely weakened. Increasing the key size does not help: it raises the qubit
# count required but keeps the problem polynomial.
#
# Grover's algorithm gives a quadratic speed-up on unstructured search, which
# halves the effective security of symmetric ciphers and hash functions.
# AES-128 drops to roughly 64 bits of security; AES-256 retains about 128 and
# stays acceptable. Symmetric cryptography is weakened but survivable, which is
# why migration effort belongs on the asymmetric side.
#
# NIST standardized the replacements in August 2024: FIPS 203 (ML-KEM, from
# CRYSTALS-Kyber), FIPS 204 (ML-DSA, from CRYSTALS-Dilithium), and FIPS 205
# (SLH-DSA, from SPHINCS+).
# ----------------------------------------------------------------------


class QuantumRisk(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class AlgorithmFamily(str, Enum):
    ASYMMETRIC_SIGNATURE = "asymmetric_signature"
    ASYMMETRIC_KEM = "asymmetric_kem"
    KEY_EXCHANGE = "key_exchange"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    MAC = "mac"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AlgorithmAssessment:
    algorithm: str
    family: AlgorithmFamily
    risk: QuantumRisk
    is_quantum_safe: bool
    # Why this classification holds, in terms an operator can act on.
    rationale: str
    # NIST-standardized successor, where one applies.
    replacement: Optional[str] = None
    # Already broken or deprecated by classical cryptanalysis, independent of
    # any quantum consideration. These need attention now, not by 2035.
    classically_broken: bool = False
    effective_bits_post_quantum: Optional[int] = None
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "family": self.family.value,
            "quantum_risk": self.risk.value,
            "is_quantum_safe": self.is_quantum_safe,
            "rationale": self.rationale,
            "replacement": self.replacement,
            "classically_broken": self.classically_broken,
            "effective_bits_post_quantum": self.effective_bits_post_quantum,
            "notes": self.notes,
        }


_SHOR_BROKEN = (
    "Broken by Shor's algorithm on a cryptographically relevant quantum "
    "computer. Security rests on a problem that becomes polynomial-time, so "
    "increasing the key size does not restore it."
)

_GROVER_HALVED = (
    "Weakened by Grover's algorithm, which halves the effective security of "
    "symmetric primitives. The algorithm remains sound; the key size is what "
    "matters."
)

# Post-quantum standards. Recognized so an already-migrated asset is not
# reported as work still to do.
_PQC_ALGORITHMS: dict[str, tuple[AlgorithmFamily, str]] = {
    "ML-KEM-512": (AlgorithmFamily.ASYMMETRIC_KEM, "FIPS 203, NIST security category 1"),
    "ML-KEM-768": (AlgorithmFamily.ASYMMETRIC_KEM, "FIPS 203, NIST security category 3"),
    "ML-KEM-1024": (AlgorithmFamily.ASYMMETRIC_KEM, "FIPS 203, NIST security category 5"),
    "ML-DSA-44": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 204, NIST security category 2"),
    "ML-DSA-65": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 204, NIST security category 3"),
    "ML-DSA-87": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 204, NIST security category 5"),
    "SLH-DSA-SHA2-128S": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 205, hash-based"),
    "SLH-DSA-SHA2-192S": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 205, hash-based"),
    "SLH-DSA-SHA2-256S": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "FIPS 205, hash-based"),
    "FALCON-512": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "NIST selection, standardization pending"),
    "FALCON-1024": (AlgorithmFamily.ASYMMETRIC_SIGNATURE, "NIST selection, standardization pending"),
}

# Hashes and symmetric ciphers that classical cryptanalysis already defeats.
_CLASSICALLY_BROKEN: dict[str, str] = {
    "MD5": "Practical collisions since 2004; unsuitable for any security purpose.",
    "MD4": "Trivially broken.",
    "SHA-1": "Practical collision demonstrated in 2017 (SHAttered); deprecated for signatures.",
    "DES": "56-bit key, brute-forceable in hours on commodity hardware.",
    "3DES": "64-bit block size makes it vulnerable to Sweet32; deprecated by NIST after 2023.",
    "RC4": "Statistical biases allow plaintext recovery; prohibited in TLS by RFC 7465.",
    "RC2": "Obsolete and weak.",
}

_RSA_RE = re.compile(r"^RSA[-_]?(\d{3,5})?$", re.IGNORECASE)
_ECDSA_RE = re.compile(r"^(ECDSA|ECDH|EC)[-_]?(P-?\d{3}|SECP\w+|PRIME\w+)?$", re.IGNORECASE)
_AES_RE = re.compile(r"^AES[-_]?(\d{3})", re.IGNORECASE)
_SHA2_RE = re.compile(r"^SHA-?(224|256|384|512)$", re.IGNORECASE)
_SHA3_RE = re.compile(r"^SHA-?3-?(224|256|384|512)$", re.IGNORECASE)
_DSA_RE = re.compile(r"^DSA[-_]?(\d{3,5})?$", re.IGNORECASE)
_DH_RE = re.compile(r"^(DH|DHE|Diffie-?Hellman)[-_]?(\d{3,5})?$", re.IGNORECASE)
_ED_RE = re.compile(r"^ED(25519|448)$", re.IGNORECASE)


def normalize(algorithm: Optional[str]) -> str:
    if not algorithm:
        return ""
    return algorithm.strip().upper().replace("_", "-")


def assess_algorithm(algorithm: Optional[str], key_size: Optional[int] = None) -> AlgorithmAssessment:
    """
    Classify an algorithm's exposure to quantum attack.

    `key_size` is used when the name does not carry it (a certificate reporting
    "RSA" with a separate 2048-bit modulus, for example).
    """
    name = normalize(algorithm)
    if not name:
        return AlgorithmAssessment(
            algorithm=algorithm or "",
            family=AlgorithmFamily.UNKNOWN,
            risk=QuantumRisk.UNKNOWN,
            is_quantum_safe=False,
            rationale="The algorithm could not be identified, so its exposure is unknown.",
            notes="Unidentified cryptography should be treated as at risk until confirmed.",
        )

    # --- Already post-quantum ---
    if name in _PQC_ALGORITHMS:
        family, note = _PQC_ALGORITHMS[name]
        return AlgorithmAssessment(
            algorithm=name,
            family=family,
            risk=QuantumRisk.SAFE,
            is_quantum_safe=True,
            rationale="A NIST post-quantum standard, believed secure against both classical and quantum attack.",
            notes=note,
        )

    if "HYBRID" in name or ("+" in name and any(p in name for p in ("ML-KEM", "KYBER"))):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.KEY_EXCHANGE,
            risk=QuantumRisk.SAFE,
            is_quantum_safe=True,
            rationale=(
                "A hybrid construction combining a classical and a post-quantum "
                "algorithm. It stays secure as long as either component holds, "
                "which is the recommended migration posture."
            ),
        )

    # --- Classically broken, independent of quantum concerns ---
    if name in _CLASSICALLY_BROKEN:
        family = AlgorithmFamily.HASH if name.startswith(("MD", "SHA")) else AlgorithmFamily.SYMMETRIC
        return AlgorithmAssessment(
            algorithm=name,
            family=family,
            risk=QuantumRisk.CRITICAL,
            is_quantum_safe=False,
            rationale=_CLASSICALLY_BROKEN[name],
            replacement="SHA-256 or SHA-3" if family is AlgorithmFamily.HASH else "AES-256-GCM",
            classically_broken=True,
            notes="This requires replacement now; it is not a post-quantum migration item.",
        )

    # --- Shor-broken asymmetric ---
    rsa = _RSA_RE.match(name)
    if rsa:
        bits = int(rsa.group(1)) if rsa.group(1) else (key_size or 0)
        # Under 2048 bits RSA is already marginal against classical attack.
        risk = QuantumRisk.CRITICAL if bits and bits < 2048 else QuantumRisk.HIGH
        return AlgorithmAssessment(
            algorithm=f"RSA-{bits}" if bits else "RSA",
            family=AlgorithmFamily.ASYMMETRIC_SIGNATURE,
            risk=risk,
            is_quantum_safe=False,
            rationale=_SHOR_BROKEN,
            replacement="ML-DSA-65 for signatures, ML-KEM-768 for key establishment",
            classically_broken=bool(bits and bits < 1024),
            effective_bits_post_quantum=0,
            notes=(
                f"RSA-{bits} is below the 2048-bit classical minimum and needs "
                f"attention regardless of quantum timelines."
                if bits and bits < 2048
                else "Secure against classical attack today; the exposure is future decryption."
            ),
        )

    if _ECDSA_RE.match(name) or name.startswith(("SECP", "PRIME256", "NISTP")):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.ASYMMETRIC_SIGNATURE,
            risk=QuantumRisk.HIGH,
            is_quantum_safe=False,
            rationale=_SHOR_BROKEN,
            replacement="ML-DSA-65 for signatures, ML-KEM-768 for key establishment",
            effective_bits_post_quantum=0,
            notes=(
                "Elliptic curves need fewer qubits to break than equivalently "
                "rated RSA, so they are expected to fall first."
            ),
        )

    if _ED_RE.match(name):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.ASYMMETRIC_SIGNATURE,
            risk=QuantumRisk.HIGH,
            is_quantum_safe=False,
            rationale=_SHOR_BROKEN,
            replacement="ML-DSA-65, or a hybrid Ed25519 + ML-DSA signature",
            effective_bits_post_quantum=0,
            notes="Modern and classically strong, but built on elliptic curves.",
        )

    if _DSA_RE.match(name) or _DH_RE.match(name):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.KEY_EXCHANGE if _DH_RE.match(name) else AlgorithmFamily.ASYMMETRIC_SIGNATURE,
            risk=QuantumRisk.HIGH,
            is_quantum_safe=False,
            rationale=_SHOR_BROKEN,
            replacement="ML-KEM-768 for key establishment",
            effective_bits_post_quantum=0,
        )

    # --- Grover-weakened symmetric ---
    aes = _AES_RE.match(name)
    if aes:
        bits = int(aes.group(1))
        effective = bits // 2
        if bits >= 256:
            risk, safe = QuantumRisk.SAFE, True
            note = "AES-256 retains roughly 128 bits of security against Grover, which is sufficient."
        elif bits >= 192:
            risk, safe = QuantumRisk.LOW, False
            note = "AES-192 retains roughly 96 bits; acceptable near term, but AES-256 is the durable choice."
        else:
            risk, safe = QuantumRisk.MEDIUM, False
            note = "AES-128 falls to roughly 64 bits of security, which is not a sufficient margin."
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.SYMMETRIC,
            risk=risk,
            is_quantum_safe=safe,
            rationale=_GROVER_HALVED,
            replacement=None if safe else "AES-256-GCM",
            effective_bits_post_quantum=effective,
            notes=note,
        )

    sha2 = _SHA2_RE.match(name)
    sha3 = _SHA3_RE.match(name)
    if sha2 or sha3:
        bits = int((sha2 or sha3).group(1))
        effective = bits // 2
        safe = bits >= 384
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.HASH,
            risk=QuantumRisk.SAFE if safe else QuantumRisk.LOW,
            is_quantum_safe=safe,
            rationale=_GROVER_HALVED,
            replacement=None if safe else "SHA-384 or SHA-512 where collision resistance must hold long term",
            effective_bits_post_quantum=effective,
            notes=(
                f"{name} retains roughly {effective} bits of collision resistance "
                f"against a quantum adversary."
            ),
        )

    if name.startswith("CHACHA20"):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.SYMMETRIC,
            risk=QuantumRisk.SAFE,
            is_quantum_safe=True,
            rationale=_GROVER_HALVED,
            effective_bits_post_quantum=128,
            notes="A 256-bit key leaves roughly 128 bits against Grover.",
        )

    if name.startswith("HMAC"):
        return AlgorithmAssessment(
            algorithm=name,
            family=AlgorithmFamily.MAC,
            risk=QuantumRisk.SAFE,
            is_quantum_safe=True,
            rationale=(
                "HMAC security depends on the key rather than collision resistance, "
                "so Grover's speed-up has limited practical effect at 256-bit keys."
            ),
        )

    return AlgorithmAssessment(
        algorithm=name,
        family=AlgorithmFamily.UNKNOWN,
        risk=QuantumRisk.UNKNOWN,
        is_quantum_safe=False,
        rationale="This algorithm is not in the classification set, so its exposure is unknown.",
        notes="Unidentified cryptography should be treated as at risk until confirmed.",
    )


# Numeric weighting for the readiness score. Unknown sits between medium and
# high because an unidentified algorithm is a gap in visibility, not evidence
# of safety.
RISK_WEIGHT: dict[QuantumRisk, float] = {
    QuantumRisk.SAFE: 0.0,
    QuantumRisk.LOW: 0.25,
    QuantumRisk.MEDIUM: 0.5,
    QuantumRisk.UNKNOWN: 0.65,
    QuantumRisk.HIGH: 0.85,
    QuantumRisk.CRITICAL: 1.0,
}

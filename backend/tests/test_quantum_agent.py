from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone

import pytest

from app.agents.quantum import pqc
from app.agents.quantum.agent import QuantumAgent
from app.agents.quantum.crypto_algorithms import (
    AlgorithmFamily,
    QuantumRisk,
    assess_algorithm,
)
from app.agents.quantum.readiness import build_readiness_report
from app.agents.quantum.scanners.base import CryptoAsset, asset_to_finding
from app.agents.quantum.scanners.ssh_keys import SSHKeyScanner
from app.core.base_agent import AgentTask

pytestmark_pqc = pytest.mark.skipif(
    not pqc.PQC_AVAILABLE, reason="post-quantum primitives are not installed"
)


# ----------------------------------------------------------------------
# Algorithm classification
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "algorithm,expected_risk,quantum_safe",
    [
        # Shor breaks these outright — key size does not rescue them.
        ("RSA-2048", QuantumRisk.HIGH, False),
        ("RSA-4096", QuantumRisk.HIGH, False),
        ("ECDSA-P256", QuantumRisk.HIGH, False),
        ("ED25519", QuantumRisk.HIGH, False),
        ("DSA-2048", QuantumRisk.HIGH, False),
        ("DH-2048", QuantumRisk.HIGH, False),
        # Grover only halves symmetric security.
        ("AES-256", QuantumRisk.SAFE, True),
        ("AES-192", QuantumRisk.LOW, False),
        ("AES-128", QuantumRisk.MEDIUM, False),
        ("CHACHA20-POLY1305", QuantumRisk.SAFE, True),
        ("SHA-256", QuantumRisk.LOW, False),
        ("SHA-384", QuantumRisk.SAFE, True),
        ("SHA-512", QuantumRisk.SAFE, True),
        # NIST post-quantum standards.
        ("ML-KEM-768", QuantumRisk.SAFE, True),
        ("ML-DSA-65", QuantumRisk.SAFE, True),
        ("SLH-DSA-SHA2-128S", QuantumRisk.SAFE, True),
        # Already broken classically.
        ("MD5", QuantumRisk.CRITICAL, False),
        ("SHA-1", QuantumRisk.CRITICAL, False),
        ("3DES", QuantumRisk.CRITICAL, False),
        ("RC4", QuantumRisk.CRITICAL, False),
    ],
)
def test_algorithm_risk_classification(algorithm, expected_risk, quantum_safe):
    assessment = assess_algorithm(algorithm)
    assert assessment.risk is expected_risk, f"{algorithm}: {assessment.rationale}"
    assert assessment.is_quantum_safe is quantum_safe


def test_rsa_below_2048_is_critical_not_merely_high():
    """Short RSA is a present-tense problem, not a 2035 one."""
    assert assess_algorithm("RSA-1024").risk is QuantumRisk.CRITICAL
    assert assess_algorithm("RSA-512").classically_broken is True
    assert assess_algorithm("RSA-2048").classically_broken is False


def test_key_size_is_used_when_the_name_omits_it():
    """Certificates report 'RSA' with the modulus size held separately."""
    assert assess_algorithm("RSA", key_size=1024).risk is QuantumRisk.CRITICAL
    assert assess_algorithm("RSA", key_size=4096).risk is QuantumRisk.HIGH


def test_symmetric_effective_bits_reflect_grover():
    assert assess_algorithm("AES-128").effective_bits_post_quantum == 64
    assert assess_algorithm("AES-256").effective_bits_post_quantum == 128


def test_asymmetric_retains_no_security_against_shor():
    """Shor is not a halving — it is a break."""
    for algorithm in ("RSA-4096", "ECDSA-P521", "ED25519"):
        assert assess_algorithm(algorithm).effective_bits_post_quantum == 0


def test_classically_broken_algorithms_say_so_explicitly():
    for algorithm in ("MD5", "SHA-1", "RC4", "3DES", "DES"):
        assessment = assess_algorithm(algorithm)
        assert assessment.classically_broken is True
        assert "now" in assessment.notes.lower()


def test_hybrid_constructions_are_treated_as_safe():
    assessment = assess_algorithm("ML-KEM-768+X25519-HYBRID")
    assert assessment.is_quantum_safe is True
    assert "either component" in assessment.rationale


def test_unknown_algorithm_is_not_assumed_safe():
    """A visibility gap must never read as a clean result."""
    assessment = assess_algorithm("SomeProprietaryCipher")
    assert assessment.risk is QuantumRisk.UNKNOWN
    assert assessment.is_quantum_safe is False


def test_empty_algorithm_is_unknown():
    assert assess_algorithm(None).risk is QuantumRisk.UNKNOWN
    assert assess_algorithm("").risk is QuantumRisk.UNKNOWN


def test_replacements_point_at_nist_standards():
    for algorithm in ("RSA-2048", "ECDSA-P256", "DSA-2048"):
        replacement = assess_algorithm(algorithm).replacement or ""
        assert "ML-DSA" in replacement or "ML-KEM" in replacement


# ----------------------------------------------------------------------
# Asset assessment and finding conversion
# ----------------------------------------------------------------------

def _asset(**kwargs) -> CryptoAsset:
    defaults = dict(
        asset_type="certificate",
        name="www.example.com",
        algorithm="RSA-2048",
        key_size=2048,
        location=r"C:\certs\www.pem",
    )
    defaults.update(kwargs)
    return CryptoAsset(**defaults)


def test_quantum_safe_asset_produces_no_finding():
    """An already-migrated asset is inventory, not work."""
    assert asset_to_finding(_asset(algorithm="ML-KEM-768")) is None


def test_vulnerable_asset_produces_a_finding():
    finding = asset_to_finding(_asset())
    assert finding is not None
    assert finding.finding_type == "quantum_vulnerable_crypto"
    assert finding.severity == "high"


def test_expired_certificate_outranks_its_migration_risk():
    """An expired certificate is a live failure, not a 2035 deadline."""
    finding = asset_to_finding(
        _asset(expires_at=datetime.now(timezone.utc) - timedelta(days=30))
    )
    assert finding is not None
    assert "expired" in finding.tags
    assert finding.severity == "high"


def test_expired_quantum_safe_asset_still_reports():
    finding = asset_to_finding(
        _asset(algorithm="ML-DSA-65", expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    )
    assert finding is not None, "expiry matters even when the algorithm is safe"


def test_harvest_sensitive_context_is_called_out():
    finding = asset_to_finding(_asset(usage_context="tls_server"))
    assert finding is not None
    assert "harvest_now_decrypt_later" in finding.tags
    assert "record the traffic today" in finding.description


def test_non_sensitive_context_omits_harvest_language():
    finding = asset_to_finding(_asset(usage_context="ssh_authentication"))
    assert finding is not None
    assert "harvest_now_decrypt_later" not in finding.tags


def test_asset_expiry_handles_naive_timestamps():
    """Certificate parsing can yield naive datetimes depending on the source."""
    past = _asset(expires_at=datetime.utcnow() - timedelta(days=5))
    future = _asset(expires_at=datetime.utcnow() + timedelta(days=5))
    assert past.is_expired is True
    assert future.is_expired is False


def test_inventory_dict_maps_onto_the_model():
    payload = _asset(usage_context="tls_server").to_inventory_dict()
    for field in (
        "asset_type", "algorithm", "key_size", "location", "fingerprint",
        "is_expired", "is_quantum_safe", "quantum_risk_level", "raw_metadata",
    ):
        assert field in payload
    assert payload["quantum_risk_level"] == "high"
    assert payload["is_quantum_safe"] is False


# ----------------------------------------------------------------------
# SSH key parsing
# ----------------------------------------------------------------------

def test_rsa_key_size_is_recovered_from_the_wire_format():
    """
    RSA-1024 and RSA-4096 carry very different risk, and the key type prefix
    does not distinguish them — the modulus length has to be parsed.
    """
    import base64
    import struct

    def build(modulus_bits: int) -> str:
        modulus = (1 << (modulus_bits - 1)).to_bytes(modulus_bits // 8, "big")
        blob = (
            struct.pack(">I", 7) + b"ssh-rsa"
            + struct.pack(">I", 3) + b"\x01\x00\x01"
            + struct.pack(">I", len(modulus)) + modulus
        )
        return base64.b64encode(blob).decode()

    assert SSHKeyScanner._rsa_key_size(build(2048)) == 2048
    assert SSHKeyScanner._rsa_key_size(build(4096)) == 4096


def test_malformed_ssh_blob_does_not_raise():
    assert SSHKeyScanner._rsa_key_size("not-base64!!") is None
    assert SSHKeyScanner._rsa_key_size("") is None


def test_public_key_line_parsing(tmp_path):
    scanner = SSHKeyScanner()
    asset = scanner._parse_public_key_line(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKx7 user@host", str(tmp_path / "id.pub")
    )
    assert asset is not None
    assert asset.algorithm == "ED25519"
    assert asset.name == "user@host"


@pytest.mark.parametrize("line", ["", "   ", "# a comment", "garbage line here"])
def test_non_key_lines_are_ignored(line, tmp_path):
    assert SSHKeyScanner()._parse_public_key_line(line, str(tmp_path / "f")) is None


def test_known_hosts_is_summarized_not_enumerated(tmp_path):
    """One finding per trusted host key would swamp any developer machine."""
    scanner = SSHKeyScanner()
    content = "\n".join(
        [
            "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKx7",
            "gitlab.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKx8",
            "old.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB",
        ]
    )
    assets = scanner._summarize_known_hosts(str(tmp_path / "known_hosts"), content)

    by_algorithm = {a.algorithm: a for a in assets}
    assert set(by_algorithm) == {"ED25519", "RSA"}
    assert by_algorithm["ED25519"].raw_metadata["count"] == 2


# ----------------------------------------------------------------------
# TLS cipher suite parsing
#
# Regression: the key exchange was matched with \b(ECDHE|DHE|RSA)\b, which
# never matches inside an underscore-delimited suite name because underscore is
# a word character. A live host with 28 vulnerable suites was reported clean —
# a false negative, which for a security tool is worse than noise.
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "suite,expected",
    [
        ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE"),
        ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE"),
        ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE"),
        ("TLS_RSA_WITH_AES_128_CBC_SHA", "RSA"),
        ("TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", "ECDH"),
        # TLS 1.3 names carry no key exchange, but the protocol mandates ECDHE.
        ("TLS_AES_256_GCM_SHA384", "ECDHE"),
        ("TLS_AES_128_GCM_SHA256", "ECDHE"),
        ("TLS_CHACHA20_POLY1305_SHA256", "ECDHE"),
        ("", None),
    ],
)
def test_key_exchange_is_extracted_from_suite_names(suite, expected):
    from app.agents.quantum.scanners.tls_config import key_exchange_for

    assert key_exchange_for(suite) == expected


def test_reported_exchange_field_is_preferred_when_present():
    from app.agents.quantum.scanners.tls_config import key_exchange_for

    assert key_exchange_for("TLS_AES_256_GCM_SHA384", "DHE") == "DHE"
    # Windows leaves this field empty on most suites; fall back to the name.
    assert key_exchange_for("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "") == "ECDHE"


def test_every_windows_default_suite_is_recognized():
    """
    The real suite list from a Windows 11 host. Every one uses a key exchange
    Shor breaks, so none may be silently skipped.
    """
    from app.agents.quantum.scanners.tls_config import key_exchange_for

    suites = [
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_256_CBC_SHA256",
    ]
    resolved = [key_exchange_for(s) for s in suites]
    assert all(r is not None for r in resolved), f"unrecognized: {list(zip(suites, resolved))}"
    assert all(not assess_algorithm(r).is_quantum_safe for r in resolved)


@pytest.mark.asyncio
async def test_phantom_null_rows_do_not_read_as_a_clean_result():
    """
    Regression: Get-TlsCipherSuite passes its whole result as one pipeline item,
    so Select-Object produced a single row of nulls (or of arrays). Counting
    that as data made a host with 28 vulnerable suites report clean.
    """
    from app.agents.quantum.scanners.tls_config import TLSConfigScanner
    from app.agents.scanner_base import ScannerContext

    class FakeAPI:
        available = True

        async def run_powershell(self, command):
            if command.name == "schannel_ciphers":
                return [
                    # The exact shapes the broken command produced.
                    {"Name": None, "Cipher": None, "CipherLength": None, "Exchange": None},
                    {"Name": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
                     "Cipher": ["AES", "AES"], "CipherLength": [256, 128], "Exchange": ["", ""]},
                ]
            return []

    findings = [
        f async for f in TLSConfigScanner().scan(ScannerContext(windows_api=FakeAPI()))
    ]
    assert findings == [], "unparseable rows must not be reported as configuration"


@pytest.mark.asyncio
async def test_real_suite_rows_produce_a_quantum_finding():
    """The same scanner, given properly enumerated rows, must report exposure."""
    from app.agents.quantum.scanners.tls_config import TLSConfigScanner
    from app.agents.scanner_base import ScannerContext

    class FakeAPI:
        available = True

        async def run_powershell(self, command):
            if command.name == "schannel_ciphers":
                return [
                    {"Name": "TLS_AES_256_GCM_SHA384", "Cipher": "AES",
                     "CipherLength": 256, "Exchange": ""},
                    {"Name": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "Cipher": None,
                     "CipherLength": 0, "Exchange": None},
                    {"Name": "TLS_RSA_WITH_NULL_SHA256", "Cipher": "",
                     "CipherLength": 0, "Exchange": "RSA"},
                ]
            return []

    findings = [
        f async for f in TLSConfigScanner().scan(ScannerContext(windows_api=FakeAPI()))
    ]
    kinds = {f.finding_type for f in findings}
    assert "quantum_vulnerable_crypto" in kinds
    quantum = next(f for f in findings if f.finding_type == "quantum_vulnerable_crypto")
    assert quantum.raw_data["affected_suite_count"] == 3
    assert "harvest_now_decrypt_later" in quantum.tags


@pytest.mark.parametrize(
    "suite,cipher,bits",
    [
        ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "AES", 256),
        ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "AES", 128),
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", None),
        ("TLS_RSA_WITH_RC4_128_SHA", "RC4", 128),
        ("TLS_CHACHA20_POLY1305_SHA256", "CHACHA20", 256),
    ],
)
def test_cipher_is_extracted_when_windows_omits_it(suite, cipher, bits):
    """Windows reports Cipher only for TLS 1.3 suites; the name always carries it."""
    from app.agents.quantum.scanners.tls_config import cipher_for

    assert cipher_for(suite) == (cipher, bits)


# ----------------------------------------------------------------------
# Readiness scoring and migration planning
# ----------------------------------------------------------------------

def test_fully_migrated_estate_scores_perfectly():
    assets = [_asset(algorithm="ML-KEM-768"), _asset(algorithm="ML-DSA-65")]
    report = build_readiness_report(assets)
    assert report.overall_score == 100.0
    assert report.at_risk_count == 0
    assert report.recommendations == []


def test_vulnerable_estate_scores_poorly_and_plans():
    assets = [_asset(algorithm="RSA-2048"), _asset(algorithm="ECDSA-P256")]
    report = build_readiness_report(assets)
    assert report.overall_score < 25
    assert report.at_risk_count == 2
    assert len(report.recommendations) == 2
    assert all("ML-" in r.recommended_algorithm for r in report.recommendations)


def test_empty_estate_is_reported_as_a_coverage_gap():
    """Zero assets almost always means the scan lacked access, not that it is clean."""
    report = build_readiness_report([])
    assert "coverage gap" in report.summary


def test_classically_broken_assets_are_immediate_priority():
    report = build_readiness_report([_asset(algorithm="MD5")])
    assert report.classically_broken_count == 1
    assert report.recommendations[0].priority == "immediate"
    assert "not a future-dated" in report.recommendations[0].rationale


def test_recommendations_are_ordered_by_priority():
    assets = [
        _asset(algorithm="RSA-2048", name="medium-item"),
        _asset(algorithm="MD5", name="broken-item"),
        _asset(algorithm="RSA-2048", name="tls-item", usage_context="tls_server"),
    ]
    priorities = [r.priority for r in build_readiness_report(assets).recommendations]
    assert priorities.index("immediate") < priorities.index("high")


def test_harvest_risk_scales_with_exposure():
    low = build_readiness_report([_asset(algorithm="RSA-2048") for _ in range(10)])
    assert low.harvest_now_decrypt_later_risk == "low"

    high = build_readiness_report(
        [_asset(algorithm="RSA-2048", usage_context="tls_server") for _ in range(10)]
    )
    assert high.harvest_now_decrypt_later_risk == "critical"
    assert high.harvest_sensitive_count == 10


def test_unknown_algorithms_reduce_the_score():
    """An unidentified algorithm is a gap in visibility, not evidence of safety."""
    known = build_readiness_report([_asset(algorithm="AES-256")])
    unknown = build_readiness_report([_asset(algorithm="MysteryCipher")])
    assert unknown.overall_score < known.overall_score


def test_summary_cites_the_nist_deadlines():
    summary = build_readiness_report([_asset()]).summary
    assert "2030" in summary and "2035" in summary


# ----------------------------------------------------------------------
# Real post-quantum cryptography
# ----------------------------------------------------------------------

@pytestmark_pqc
def test_ml_kem_encapsulation_round_trip():
    keypair = pqc.generate_kem_keypair()
    assert keypair.algorithm == "ML-KEM-768"
    # FIPS 203 parameter sizes for ML-KEM-768.
    assert len(keypair.public_key) == 1184
    assert len(keypair.secret_key) == 2400


@pytestmark_pqc
def test_hybrid_encryption_round_trip():
    keypair = pqc.generate_kem_keypair()
    plaintext = b"vault secret: database password"

    envelope = pqc.hybrid_encrypt(keypair.public_key, plaintext)
    assert envelope.algorithm == "ML-KEM-768+AES-256-GCM"
    assert plaintext not in envelope.ciphertext

    assert pqc.hybrid_decrypt(keypair.secret_key, envelope) == plaintext


@pytestmark_pqc
def test_hybrid_decryption_fails_with_the_wrong_key():
    envelope = pqc.hybrid_encrypt(pqc.generate_kem_keypair().public_key, b"secret")
    other = pqc.generate_kem_keypair()
    with pytest.raises(Exception):
        pqc.hybrid_decrypt(other.secret_key, envelope)


@pytestmark_pqc
def test_tampered_ciphertext_is_rejected():
    """AES-GCM must detect modification, not silently return garbage."""
    keypair = pqc.generate_kem_keypair()
    envelope = pqc.hybrid_encrypt(keypair.public_key, b"secret payload")

    tampered = pqc.HybridEnvelope(
        algorithm=envelope.algorithm,
        kem_ciphertext=envelope.kem_ciphertext,
        nonce=envelope.nonce,
        ciphertext=bytes([envelope.ciphertext[0] ^ 0x01]) + envelope.ciphertext[1:],
    )
    with pytest.raises(Exception):
        pqc.hybrid_decrypt(keypair.secret_key, tampered)


@pytestmark_pqc
def test_associated_data_is_authenticated():
    keypair = pqc.generate_kem_keypair()
    envelope = pqc.hybrid_encrypt(keypair.public_key, b"secret", associated_data=b"vault:prod")

    assert pqc.hybrid_decrypt(keypair.secret_key, envelope, associated_data=b"vault:prod") == b"secret"
    with pytest.raises(Exception):
        pqc.hybrid_decrypt(keypair.secret_key, envelope, associated_data=b"vault:staging")


@pytestmark_pqc
def test_envelopes_are_never_identical_for_the_same_plaintext():
    """A fresh encapsulation and nonce per message; no deterministic output."""
    keypair = pqc.generate_kem_keypair()
    a = pqc.hybrid_encrypt(keypair.public_key, b"same message")
    b = pqc.hybrid_encrypt(keypair.public_key, b"same message")
    assert a.ciphertext != b.ciphertext
    assert a.nonce != b.nonce
    assert a.kem_ciphertext != b.kem_ciphertext


@pytestmark_pqc
def test_envelope_serialization_round_trip():
    keypair = pqc.generate_kem_keypair()
    envelope = pqc.hybrid_encrypt(keypair.public_key, b"persisted secret")

    restored = pqc.HybridEnvelope.from_dict(envelope.to_dict())
    assert pqc.hybrid_decrypt(keypair.secret_key, restored) == b"persisted secret"


@pytestmark_pqc
def test_ml_dsa_signature_round_trip():
    keypair = pqc.generate_signing_keypair()
    message = b"approval: isolate device 7f3a"

    signature = pqc.sign(keypair.secret_key, message)
    assert pqc.verify(keypair.public_key, message, signature) is True


@pytestmark_pqc
def test_signature_rejects_a_modified_message():
    keypair = pqc.generate_signing_keypair()
    signature = pqc.sign(keypair.secret_key, b"approve isolation")
    # verify() returns False rather than raising, so a caught-and-ignored
    # exception cannot silently accept a forgery.
    assert pqc.verify(keypair.public_key, b"approve deletion", signature) is False


@pytestmark_pqc
def test_signature_rejects_the_wrong_public_key():
    signer = pqc.generate_signing_keypair()
    impostor = pqc.generate_signing_keypair()
    signature = pqc.sign(signer.secret_key, b"message")
    assert pqc.verify(impostor.public_key, b"message", signature) is False


@pytestmark_pqc
def test_keypair_fingerprints_are_stable_and_distinct():
    a, b = pqc.generate_kem_keypair(), pqc.generate_kem_keypair()
    assert a.fingerprint() == a.fingerprint()
    assert a.fingerprint() != b.fingerprint()
    assert len(a.fingerprint()) == 64


def test_capability_report_states_what_is_actually_available():
    report = pqc.capability_report()
    assert "pqc_available" in report
    if report["pqc_available"]:
        assert report["kem_algorithm"] == "ML-KEM-768"
        assert "FIPS 203 (ML-KEM)" in report["standards"]
    else:
        assert report["pqc_unavailable_reason"]


# ----------------------------------------------------------------------
# Agent wiring
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_health_check_reports_crypto_capability():
    agent = QuantumAgent()
    health = await agent.health_check()

    assert health["healthy"] is True
    assert health["agent_type"] == "quantum"
    assert health["scanners_total"] == 3
    assert "post_quantum" in health


def test_scanner_selection():
    agent = QuantumAgent()
    assert {s.name for s in agent._select_scanners(["certificates"])} == {"certificates"}
    assert len(agent._select_scanners(["nope"])) == 3
    assert len(agent._select_scanners(None)) == 3


@pytest.mark.asyncio
async def test_scan_does_not_block_the_event_loop():
    agent = QuantumAgent()
    ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    beat = asyncio.create_task(heartbeat())
    started = time.monotonic()
    findings = [f async for f in agent.execute(AgentTask(agent_type="quantum"))]
    elapsed = time.monotonic() - started
    stop.set()
    await beat

    expected_minimum = min(20, max(1, int(elapsed / 0.05)))
    assert ticks >= expected_minimum, (
        f"event loop appears blocked: {ticks} ticks during a {elapsed:.1f}s scan "
        f"producing {len(findings)} finding(s)"
    )


@pytest.mark.asyncio
async def test_scanner_failure_does_not_abort_the_scan():
    agent = QuantumAgent()

    class ExplodingScanner:
        name = "exploding"
        requires_windows = False

        def is_supported(self, ctx):
            return True

        async def scan(self, ctx):
            raise RuntimeError("scanner blew up")
            yield  # pragma: no cover

    agent._scanners = [ExplodingScanner(), *[s for s in agent._scanners if s.name == "ssh_keys"]]
    findings = [f async for f in agent.execute(AgentTask(agent_type="quantum"))]
    assert isinstance(findings, list)


@pytest.mark.asyncio
async def test_cbom_has_components_and_readiness():
    agent = QuantumAgent()
    cbom = await agent.build_cbom()

    assert cbom["bom_format"] == "AI-ESO-CBOM"
    assert "components" in cbom
    assert "readiness" in cbom
    assert cbom["component_count"] == len(cbom["components"])
    assert "overall_score" in cbom["readiness"]

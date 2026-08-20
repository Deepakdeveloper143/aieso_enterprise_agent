from __future__ import annotations

import logging
import re
from typing import Any, AsyncIterator, Optional

from app.agents.quantum.crypto_algorithms import assess_algorithm
from app.agents.quantum.scanners.base import BaseScanner, ScannerContext
from app.agents.quantum.windows_commands import PS_SCHANNEL_CIPHERS, PS_SCHANNEL_PROTOCOLS
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Protocol versions that are deprecated or prohibited outright.
_DEPRECATED_PROTOCOLS: dict[str, tuple[str, str]] = {
    "SSL 2.0": ("critical", "prohibited by RFC 6176; fundamentally broken"),
    "SSL 3.0": ("critical", "prohibited by RFC 7568; broken by POODLE"),
    "TLS 1.0": ("high", "deprecated by RFC 8996; no longer permitted under PCI DSS"),
    "TLS 1.1": ("high", "deprecated by RFC 8996"),
}

# Key exchange mechanisms, which is where quantum exposure actually lives in
# TLS. The symmetric cipher survives Grover; the handshake does not survive Shor.
#
# Cipher suite names are underscore-delimited (TLS_ECDHE_ECDSA_WITH_AES_256_
# GCM_SHA384), and underscore is a word character, so \b anchors never match
# inside them. An earlier version used \b and silently reported a host with 28
# vulnerable suites as clean — a false negative, which for a security tool is
# worse than noise. Tokenizing on underscores is unambiguous.
_KEX_TOKENS: tuple[str, ...] = ("ECDHE", "DHE", "ECDH", "DH", "RSA")

# TLS 1.3 suites carry no key exchange in the name because the protocol always
# uses ephemeral (EC)DH. They are quantum-vulnerable for exactly that reason,
# so treating "no KEX in the name" as "no exposure" would be wrong.
_TLS13_SUITES: frozenset[str] = frozenset({
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
})

_CIPHER_FROM_NAME = re.compile(
    r"_(?:WITH_)?(AES|CHACHA20|3DES|DES|RC4|RC2|NULL)_?(\d{2,3})?", re.IGNORECASE
)


def key_exchange_for(suite_name: str, reported_exchange: str = "") -> Optional[str]:
    """
    Determine a suite's key exchange mechanism.

    Windows leaves the `Exchange` field empty for most suites, so the canonical
    source is the suite name itself.
    """
    if reported_exchange:
        candidate = reported_exchange.strip().upper()
        if candidate in _KEX_TOKENS:
            return candidate

    name = (suite_name or "").strip().upper()
    if not name:
        return None

    if name in _TLS13_SUITES:
        # Not named in the suite, but mandated by the protocol.
        return "ECDHE"

    tokens = name.split("_")
    # Longest first: a name containing ECDHE also contains DH as a substring,
    # but token matching makes that irrelevant — order still guards against
    # future non-tokenized inputs.
    for token in _KEX_TOKENS:
        if token in tokens:
            return token
    return None


def cipher_for(suite_name: str, reported_cipher: str = "", reported_bits: Optional[int] = None):
    """Extract the bulk cipher, falling back to the suite name when Windows omits it."""
    if reported_cipher and reported_bits:
        return reported_cipher.strip().upper(), int(reported_bits)

    match = _CIPHER_FROM_NAME.search((suite_name or "").upper())
    if not match:
        return None, None
    cipher = match.group(1).upper()
    bits = int(match.group(2)) if match.group(2) else None
    if cipher == "CHACHA20" and bits is None:
        bits = 256
    return cipher, bits


class TLSConfigScanner(BaseScanner):
    """
    Reports the host's TLS posture: which protocol versions are explicitly
    permitted, and which key exchange mechanisms the enabled cipher suites use.

    TLS is the largest single source of harvest-now-decrypt-later exposure,
    because session keys are established with algorithms Shor's algorithm
    breaks, and recorded traffic can be decrypted retroactively.
    """

    name = "tls_config"
    description = "TLS protocol and cipher suite quantum exposure"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_protocols(ctx):
            yield finding
        async for finding in self._scan_ciphers(ctx):
            yield finding

    async def _scan_protocols(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        rows = await ctx.windows_api.run_powershell(PS_SCHANNEL_PROTOCOLS)
        if not rows:
            return

        for row in rows:
            if not isinstance(row, dict):
                continue
            path = str(row.get("Path") or "")
            # Keys are of the form ...\Protocols\TLS 1.0\Server
            match = re.search(r"Protocols\\([^\\]+)\\(Server|Client)", path)
            if not match:
                continue
            protocol, role = match.group(1), match.group(2)
            if protocol not in _DEPRECATED_PROTOCOLS:
                continue

            enabled = row.get("Enabled")
            disabled_by_default = row.get("DisabledByDefault")
            # Explicitly enabled means Enabled=1, or DisabledByDefault=0 with
            # no contradicting Enabled value.
            explicitly_enabled = enabled in (1, "1") or (
                enabled is None and disabled_by_default in (0, "0")
            )
            if not explicitly_enabled:
                continue

            severity, reason = _DEPRECATED_PROTOCOLS[protocol]
            yield AgentFinding(
                finding_type="misconfiguration",
                severity=severity,
                title=f"{protocol} is explicitly enabled for the {role.lower()} role",
                description=(
                    f"The Schannel configuration enables {protocol} for the "
                    f"{role.lower()} role. This protocol version is {reason}.\n\n"
                    f"Beyond the classical weaknesses, older TLS versions negotiate "
                    f"key exchanges that offer no forward secrecy, so a single "
                    f"compromised private key retroactively exposes every session "
                    f"ever recorded under it. That is the same exposure shape as "
                    f"harvest-now-decrypt-later, without needing a quantum computer.\n\n"
                    f"Disable {protocol} and require TLS 1.2 or later."
                ),
                raw_data={
                    "protocol": protocol,
                    "role": role,
                    "registry_path": path,
                    "enabled": enabled,
                    "disabled_by_default": disabled_by_default,
                },
                mitre_tactic="Collection",
                mitre_technique="T1557",
                asset_path=path,
                confidence_score=1.0,
                tags=["tls", "deprecated_protocol", "cryptography"],
            )

    async def _scan_ciphers(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        rows = await ctx.windows_api.run_powershell(PS_SCHANNEL_CIPHERS)
        if not rows:
            return

        quantum_vulnerable_kex: dict[str, int] = {}
        weak_ciphers: list[dict[str, Any]] = []

        inspected = 0
        for row in rows:
            if not isinstance(row, dict):
                continue

            # A PowerShell cmdlet whose output does not enumerate per item can
            # produce a row whose fields are arrays, or a phantom all-null row.
            # Either would silently read as "nothing configured", so both are
            # rejected rather than counted as a clean result.
            raw_name = row.get("Name")
            if isinstance(raw_name, list) or not isinstance(raw_name, str):
                continue
            name = raw_name.strip()
            if not name:
                continue
            inspected += 1

            reported_bits = row.get("CipherLength")
            cipher, bits = cipher_for(
                name,
                str(row.get("Cipher") or ""),
                int(reported_bits) if isinstance(reported_bits, (int, float)) and reported_bits else None,
            )
            if cipher:
                assessment = assess_algorithm(f"{cipher}-{bits}" if bits else cipher)
                if assessment.classically_broken or cipher in ("NULL", "DES", "RC4", "RC2"):
                    weak_ciphers.append({"suite": name, "cipher": cipher, "bits": bits})

            kex = key_exchange_for(name, str(row.get("Exchange") or ""))
            if kex and not assess_algorithm(kex).is_quantum_safe:
                quantum_vulnerable_kex[kex] = quantum_vulnerable_kex.get(kex, 0) + 1

        if rows and inspected == 0:
            # Rows came back but none were parseable. Reporting nothing here
            # would be indistinguishable from a host with no TLS configured.
            logger.warning(
                "Received %d cipher suite row(s) but could not parse any; "
                "TLS coverage for this host is incomplete",
                len(rows),
            )

        if weak_ciphers:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title=f"Cryptographically weak TLS cipher suites are enabled ({len(weak_ciphers)})",
                description=(
                    f"{len(weak_ciphers)} enabled cipher suite(s) use ciphers that are "
                    f"already broken or too short:\n\n"
                    + "\n".join(f"  • {c['suite']} ({c['cipher']}-{c['bits']})" for c in weak_ciphers[:15])
                    + "\n\nThese need replacing now, independent of any post-quantum "
                    "timeline. Restrict the enabled suites to AES-256-GCM or "
                    "ChaCha20-Poly1305 with an ephemeral key exchange."
                ),
                raw_data={"weak_suites": weak_ciphers[:30]},
                mitre_tactic="Collection",
                mitre_technique="T1557",
                asset_path="Schannel cipher suites",
                confidence_score=1.0,
                tags=["tls", "weak_cipher", "classically_broken", "cryptography"],
            )

        if quantum_vulnerable_kex:
            total = sum(quantum_vulnerable_kex.values())
            breakdown = ", ".join(f"{k} ({v} suites)" for k, v in sorted(quantum_vulnerable_kex.items()))
            yield AgentFinding(
                finding_type="quantum_vulnerable_crypto",
                severity="medium",
                title=f"TLS key exchange relies on quantum-vulnerable algorithms ({total} suites)",
                description=(
                    f"Every enabled TLS cipher suite establishes session keys using an "
                    f"algorithm that Shor's algorithm breaks: {breakdown}.\n\n"
                    f"The symmetric cipher protecting the session is not the problem — "
                    f"AES-256 survives a quantum adversary with roughly 128 bits of "
                    f"security. The exposure is the handshake: an adversary recording "
                    f"traffic today can recover the session key later and decrypt it "
                    f"retroactively. Any data whose confidentiality must outlast the "
                    f"arrival of a cryptographically relevant quantum computer is "
                    f"already at risk.\n\n"
                    f"Windows does not yet offer a hybrid ML-KEM key exchange in "
                    f"Schannel, so this cannot be remediated by configuration alone. "
                    f"Track it as a migration dependency: plan for hybrid key exchange "
                    f"as platform support lands, and prioritize by how long the data "
                    f"protected by each service must stay confidential."
                ),
                raw_data={
                    "key_exchange_algorithms": quantum_vulnerable_kex,
                    "affected_suite_count": total,
                },
                mitre_tactic="Collection",
                mitre_technique="T1557",
                asset_path="Schannel cipher suites",
                confidence_score=1.0,
                tags=["tls", "quantum", "harvest_now_decrypt_later", "cryptography"],
            )

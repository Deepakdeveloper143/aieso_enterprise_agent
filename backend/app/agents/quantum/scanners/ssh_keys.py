from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
from typing import AsyncIterator, Iterator, Optional

from app.agents.quantum.scanners.base import BaseScanner, CryptoAsset, ScannerContext, asset_to_finding
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# OpenSSH public key type prefixes mapped to the algorithm names used by the
# classifier.
_SSH_KEY_TYPES: dict[str, str] = {
    "ssh-rsa": "RSA",
    "rsa-sha2-256": "RSA",
    "rsa-sha2-512": "RSA",
    "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "ECDSA-P256",
    "ecdsa-sha2-nistp384": "ECDSA-P384",
    "ecdsa-sha2-nistp521": "ECDSA-P521",
    "ssh-ed25519": "ED25519",
    "sk-ssh-ed25519@openssh.com": "ED25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-P256",
}

_PRIVATE_KEY_MARKERS: tuple[tuple[str, str], ...] = (
    ("-----BEGIN RSA PRIVATE KEY-----", "RSA"),
    ("-----BEGIN DSA PRIVATE KEY-----", "DSA"),
    ("-----BEGIN EC PRIVATE KEY-----", "ECDSA"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", ""),  # type is inside the blob
    ("-----BEGIN PRIVATE KEY-----", ""),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", ""),
)

_SSH_DIRS: tuple[str, ...] = (
    r"%USERPROFILE%\.ssh",
    r"%PROGRAMDATA%\ssh",
)

_MAX_KEY_BYTES = 64 * 1024
_PUBLIC_KEY_RE = re.compile(r"^(?P<type>[\w@.-]+)\s+(?P<blob>[A-Za-z0-9+/=]+)(\s+(?P<comment>.*))?$")


class SSHKeyScanner(BaseScanner):
    """
    Discovers SSH key material and classifies each key by algorithm.

    SSH keys are long-lived by convention — often the same key for years across
    many hosts — which makes them a durable authentication dependency and a
    priority for post-quantum planning.
    """

    name = "ssh_keys"
    description = "SSH key discovery and quantum risk classification"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for asset in await self.run_blocking(self._scan_sync):
            finding = asset_to_finding(asset)
            if finding is not None:
                yield finding

    def _scan_sync(self) -> list[CryptoAsset]:
        assets: list[CryptoAsset] = []
        seen: set[str] = set()

        for template in _SSH_DIRS:
            directory = os.path.expandvars(template)
            if "%" in directory or not os.path.isdir(directory):
                continue
            for path in self._candidate_files(directory):
                for asset in self._parse_file(path):
                    key = asset.fingerprint or f"{asset.location}:{asset.name}"
                    if key in seen:
                        continue
                    seen.add(key)
                    assets.append(asset)

        return assets

    @staticmethod
    def _candidate_files(directory: str) -> Iterator[str]:
        try:
            entries = os.listdir(directory)
        except (OSError, PermissionError):
            return
        for entry in entries:
            path = os.path.join(directory, entry)
            if not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > _MAX_KEY_BYTES:
                    continue
            except OSError:
                continue
            yield path

    def _parse_file(self, path: str) -> list[CryptoAsset]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except (OSError, PermissionError):
            return []

        filename = os.path.basename(path).lower()

        # known_hosts records the keys of servers this host trusts. They are
        # inventory, not local key material, and reporting one finding per
        # entry would swamp the queue on any developer machine.
        if filename == "known_hosts":
            return self._summarize_known_hosts(path, content)

        assets: list[CryptoAsset] = []
        for marker, algorithm in _PRIVATE_KEY_MARKERS:
            if marker in content:
                assets.append(
                    CryptoAsset(
                        asset_type="ssh_key",
                        name=os.path.basename(path),
                        algorithm=algorithm or self._openssh_private_type(content),
                        location=path,
                        fingerprint=hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(),
                        usage_context="ssh_authentication",
                        raw_metadata={
                            "key_kind": "private",
                            "encrypted": "ENCRYPTED" in marker or "bcrypt" in content,
                        },
                    )
                )
                break

        for line in content.splitlines():
            asset = self._parse_public_key_line(line, path)
            if asset is not None:
                assets.append(asset)

        return assets

    def _parse_public_key_line(self, line: str, path: str) -> Optional[CryptoAsset]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        match = _PUBLIC_KEY_RE.match(line)
        if match is None:
            return None

        key_type = match.group("type").lower()
        algorithm = _SSH_KEY_TYPES.get(key_type)
        if algorithm is None:
            return None

        blob = match.group("blob")
        key_size = self._rsa_key_size(blob) if algorithm == "RSA" else None

        try:
            fingerprint = hashlib.sha256(base64.b64decode(blob)).hexdigest()
        except Exception:
            fingerprint = hashlib.sha256(blob.encode()).hexdigest()

        return CryptoAsset(
            asset_type="ssh_key",
            name=(match.group("comment") or os.path.basename(path)).strip()[:200],
            algorithm=f"{algorithm}-{key_size}" if key_size else algorithm,
            key_size=key_size,
            location=path,
            fingerprint=fingerprint,
            usage_context="ssh_authentication",
            raw_metadata={"key_kind": "public", "ssh_key_type": key_type},
        )

    @staticmethod
    def _rsa_key_size(blob: str) -> Optional[int]:
        """
        Recover the RSA modulus size from an OpenSSH public key blob.

        The wire format is a sequence of length-prefixed fields: the key type,
        the exponent, then the modulus. The modulus length gives the key size,
        which matters because RSA-1024 and RSA-4096 carry very different risk.
        """
        try:
            raw = base64.b64decode(blob)
        except Exception:
            return None

        offset = 0

        def read_field() -> Optional[bytes]:
            nonlocal offset
            if offset + 4 > len(raw):
                return None
            length = int.from_bytes(raw[offset : offset + 4], "big")
            offset += 4
            if length > len(raw) - offset or length > 4096:
                return None
            value = raw[offset : offset + length]
            offset += length
            return value

        if read_field() is None:  # key type
            return None
        if read_field() is None:  # public exponent
            return None
        modulus = read_field()
        if modulus is None:
            return None

        # A leading zero byte is sign padding, not key material.
        modulus = modulus.lstrip(b"\x00")
        return len(modulus) * 8 or None

    @staticmethod
    def _openssh_private_type(content: str) -> str:
        for key_type, algorithm in _SSH_KEY_TYPES.items():
            if key_type in content:
                return algorithm
        return ""

    def _summarize_known_hosts(self, path: str, content: str) -> list[CryptoAsset]:
        """Aggregate trusted host keys into one asset per algorithm."""
        counts: dict[str, int] = {}
        for line in content.splitlines():
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            algorithm = _SSH_KEY_TYPES.get(parts[1].lower())
            if algorithm:
                counts[algorithm] = counts.get(algorithm, 0) + 1

        return [
            CryptoAsset(
                asset_type="ssh_key",
                name=f"{count} trusted host key(s) using {algorithm}",
                algorithm=algorithm,
                location=path,
                fingerprint=hashlib.sha256(f"{path}:{algorithm}".encode()).hexdigest(),
                usage_context="ssh_host_verification",
                raw_metadata={"key_kind": "known_host", "count": count},
            )
            for algorithm, count in sorted(counts.items())
        ]

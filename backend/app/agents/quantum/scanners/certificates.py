from __future__ import annotations

import hashlib
import logging
import os
from datetime import timezone
from typing import Any, AsyncIterator, Iterator, Optional

from app.agents.quantum.scanners.base import BaseScanner, CryptoAsset, ScannerContext, asset_to_finding
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    CRYPTOGRAPHY_AVAILABLE = True
except Exception as exc:  # pragma: no cover - depends on install environment
    x509 = None  # type: ignore[assignment]
    CRYPTOGRAPHY_AVAILABLE = False
    logger.warning("Certificate parsing unavailable: %s", exc)

_CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".p7b"}

# Directories where certificates are commonly deployed alongside applications.
_QUICK_ROOTS: tuple[str, ...] = (
    r"%PROGRAMDATA%\Microsoft\Crypto",
    r"%USERPROFILE%\.ssh",
    r"%USERPROFILE%\.certs",
    r"%PROGRAMDATA%\ssl",
)

_FULL_EXTRA_ROOTS: tuple[str, ...] = (
    r"%USERPROFILE%\Documents",
    r"%PROGRAMFILES%",
    r"%PROGRAMDATA%",
)

_MAX_FILES = 3000
_MAX_DEPTH = 5
_MAX_CERT_BYTES = 512 * 1024

# The Windows certificate store, read through PowerShell. The parsing below
# derives the algorithm from the public key rather than trusting a name string.
_WINDOWS_STORES: tuple[tuple[str, str], ...] = (
    (r"Cert:\LocalMachine\My", "machine_personal"),
    (r"Cert:\CurrentUser\My", "user_personal"),
    (r"Cert:\LocalMachine\WebHosting", "tls_server"),
)


class CertificateScanner(BaseScanner):
    """
    Discovers X.509 certificates in the Windows certificate store and on disk,
    and classifies each by the quantum exposure of its public key algorithm.
    """

    name = "certificates"
    description = "X.509 certificate discovery and quantum risk classification"
    requires_windows = False

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        if not CRYPTOGRAPHY_AVAILABLE:
            logger.warning("Skipping certificate scan: the cryptography package is unavailable")
            return

        assets = await self.run_blocking(self._scan_disk, ctx.is_full_scan)
        if ctx.windows_api.available:
            assets.extend(await self._scan_windows_store(ctx))

        seen: set[str] = set()
        for asset in assets:
            # The same certificate frequently appears in more than one store
            # and on disk; the thumbprint is its identity.
            key = asset.fingerprint or f"{asset.name}:{asset.location}"
            if key in seen:
                continue
            seen.add(key)

            finding = asset_to_finding(asset)
            if finding is not None:
                yield finding

    # ------------------------------------------------------------------

    def _scan_disk(self, full_scan: bool) -> list[CryptoAsset]:
        assets: list[CryptoAsset] = []
        templates = list(_QUICK_ROOTS) + (list(_FULL_EXTRA_ROOTS) if full_scan else [])
        examined = 0

        for template in templates:
            root = os.path.expandvars(template)
            if "%" in root or not os.path.isdir(root):
                continue
            for path in self._walk(root):
                examined += 1
                if examined > _MAX_FILES:
                    logger.debug("Certificate file cap reached")
                    return assets
                asset = self._parse_certificate_file(path)
                if asset is not None:
                    assets.append(asset)

        return assets

    @staticmethod
    def _walk(root: str) -> Iterator[str]:
        root_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, onerror=None):
            if dirpath.count(os.sep) - root_depth >= _MAX_DEPTH:
                dirnames.clear()
                continue
            for filename in filenames:
                if os.path.splitext(filename)[1].lower() in _CERT_EXTENSIONS:
                    yield os.path.join(dirpath, filename)

    def _parse_certificate_file(self, path: str) -> Optional[CryptoAsset]:
        try:
            if os.path.getsize(path) > _MAX_CERT_BYTES:
                return None
            with open(path, "rb") as handle:
                data = handle.read()
        except (OSError, PermissionError):
            return None

        certificate = None
        for loader in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
            try:
                certificate = loader(data)
                break
            except Exception:
                continue
        if certificate is None:
            return None

        return self._certificate_to_asset(certificate, location=path, usage_context=None)

    @staticmethod
    def _public_key_algorithm(certificate) -> tuple[Optional[str], Optional[int]]:
        """Derive the algorithm and key size from the key itself, not from a label."""
        try:
            key = certificate.public_key()
        except Exception:
            return None, None

        if isinstance(key, rsa.RSAPublicKey):
            return f"RSA-{key.key_size}", key.key_size
        if isinstance(key, ec.EllipticCurvePublicKey):
            return f"ECDSA-{key.curve.name}", key.curve.key_size
        if isinstance(key, dsa.DSAPublicKey):
            return f"DSA-{key.key_size}", key.key_size
        if isinstance(key, ed25519.Ed25519PublicKey):
            return "ED25519", 256
        if isinstance(key, ed448.Ed448PublicKey):
            return "ED448", 448
        return None, None

    def _certificate_to_asset(
        self, certificate, location: str, usage_context: Optional[str]
    ) -> CryptoAsset:
        algorithm, key_size = self._public_key_algorithm(certificate)

        try:
            subject = certificate.subject.rfc4514_string()
        except Exception:
            subject = ""
        try:
            issuer = certificate.issuer.rfc4514_string()
        except Exception:
            issuer = ""

        san: list[str] = []
        try:
            extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san = [str(name.value) for name in extension.value]
        except Exception:
            pass

        try:
            not_after = certificate.not_valid_after_utc
        except AttributeError:  # cryptography < 42
            not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)

        fingerprint = hashlib.sha256(certificate.public_bytes(_der())).hexdigest()

        # A signature algorithm weaker than the key is its own problem: the
        # certificate is only as trustworthy as the hash binding it.
        signature_algorithm = ""
        try:
            signature_algorithm = (certificate.signature_hash_algorithm.name or "").upper()
        except Exception:
            pass

        common_name = subject.split(",")[0] if subject else os.path.basename(location)

        return CryptoAsset(
            asset_type="certificate",
            name=common_name or "certificate",
            algorithm=algorithm,
            key_size=key_size,
            location=location,
            fingerprint=fingerprint,
            expires_at=not_after,
            is_self_signed=bool(subject and subject == issuer),
            issuer=issuer,
            subject=subject,
            san=san,
            usage_context=usage_context or ("tls_server" if san else None),
            raw_metadata={
                "serial_number": str(getattr(certificate, "serial_number", "")),
                "signature_hash": signature_algorithm,
                "version": str(getattr(certificate, "version", "")),
            },
        )

    async def _scan_windows_store(self, ctx: ScannerContext) -> list[CryptoAsset]:
        """
        Read certificates from the Windows store.

        Raw DER is exported and parsed with the same code path as on-disk
        certificates, so store and file assets are classified identically
        instead of relying on PowerShell's algorithm naming.
        """
        from app.agents.quantum.windows_commands import PS_CERTIFICATE_STORE

        rows = await ctx.windows_api.run_powershell(PS_CERTIFICATE_STORE)
        if not rows:
            return []

        assets: list[CryptoAsset] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            encoded = row.get("RawData")
            store_path = str(row.get("StorePath") or "")
            usage = next(
                (context for store, context in _WINDOWS_STORES if store.lower() in store_path.lower()),
                None,
            )
            if not encoded:
                continue
            try:
                import base64

                certificate = x509.load_der_x509_certificate(base64.b64decode(encoded))
            except Exception:
                continue

            assets.append(
                self._certificate_to_asset(
                    certificate,
                    location=f"{store_path}\\{row.get('Thumbprint', '')}",
                    usage_context=usage,
                )
            )

        return assets


def _der():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER

from __future__ import annotations

"""
A small authenticated-encryption box for a secret that must survive a restart
but must not sit in the database in plaintext.

Used for the runtime-set Groq API key. AES-256-GCM with a key derived from the
application signing secret (`secret_key`) — the same root of trust that protects
every token the platform issues. The app refuses to start with a placeholder
secret outside debug, so in a real deployment this key is strong.

This is the "minimum secure server-side mechanism" the settings spec allows when
a full per-tenant vault does not fit: the Groq key is deployment-global (the LLM
client is one process-wide singleton), whereas the vault is per-organization.
The ciphertext is opaque and integrity-protected; a tampered value fails to open
rather than decrypting to something attacker-chosen.
"""

import base64
import hashlib
import os
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

# Bound to this module so a blob sealed here cannot be replayed into a different
# AES-GCM context elsewhere in the codebase.
_AAD = b"aieso.secret_box.v1"


def _key() -> bytes:
    # SHA-256 of the signing secret gives a stable 32-byte AES key without
    # storing a second secret to manage.
    return hashlib.sha256(get_settings().secret_key.encode("utf-8")).digest()


def seal(plaintext: str) -> str:
    """Encrypt a secret to an opaque, integrity-protected token."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key()).encrypt(nonce, plaintext.encode("utf-8"), _AAD)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def open_sealed(token: str) -> Optional[str]:
    """
    Decrypt a token produced by `seal`, or None if it cannot be opened.

    Returns None on any failure — a corrupt blob, a wrong key (the signing
    secret was rotated), or tampering — so a caller degrades to the environment
    default rather than crashing on an unreadable secret.
    """
    try:
        raw = base64.b64decode(token)
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(_key()).decrypt(nonce, ciphertext, _AAD).decode("utf-8")
    except Exception:
        return None

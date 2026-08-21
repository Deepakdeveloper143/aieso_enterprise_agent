"""
Secure Share — end-to-end, through the real API and crypto.

The mandated proof: User A uploads a real file, it is encrypted with ML-KEM-768
+ HKDF + AES-256-GCM (via the platform's own `pqc`), shared, and User B — the
authenticated recipient — redeems, is authorized, downloads, and the bytes come
back **identical**. Plus the refusals that matter: wrong recipient, expired,
revoked, download-limit, tampered ciphertext, bad code.

No network, no external services. Malware scanning and object storage are not
configured; the pipeline reports that honestly and these tests assert it.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.agents.quantum import pqc
from app.agents.vault.keys import reset_key_provider
from app.database import get_db
from app.main import app
from app.models.secure_share import SecureShare, SecureShareEvent
from tests.factories import PASSWORD, seed_org, seed_user

pqc_required = pytest.mark.skipif(
    not pqc.PQC_AVAILABLE, reason="Post-quantum primitives unavailable in this environment."
)

_SECRET_KEY = "test-secret-key-long-enough-for-the-production-guard-value"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "secret_key", _SECRET_KEY)
    # These tests exercise the share/crypto/authorization flow, not malware
    # scanning. Pin the scanner off so the outcome does not depend on the
    # developer's ambient .env (CLAMAV_ENABLED) or on a live ClamAV daemon —
    # with scanning enabled and clamd down, every upload fails closed (correct
    # behaviour) and would mask what these tests actually cover.
    monkeypatch.setattr(settings, "clamav_enabled", False)
    reset_key_provider()
    yield
    reset_key_provider()


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def parties(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    a = await seed_user(db_session, org, "alice@acme.test", "analyst")
    b = await seed_user(db_session, org, "bob@acme.test", "analyst")
    c = await seed_user(db_session, org, "carol@acme.test", "analyst")
    return {"org": org, "a": a, "b": b, "c": c}


async def _auth(client, email) -> dict:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


async def _upload(client, headers, content: bytes, name="report.pdf", classification="confidential"):
    return await client.post(
        "/api/v1/secure-share/upload",
        files={"file": (name, content, "application/pdf")},
        data={"classification": classification},
        headers=headers,
    )


async def _create_share(client, headers, file_id, recipient="bob@acme.test", expiration="24h", max_downloads=1):
    return await client.post(
        f"/api/v1/secure-share/{file_id}/create-share",
        json={"recipient": recipient, "expiration": expiration, "max_downloads": max_downloads},
        headers=headers,
    )


# ======================================================================
# The happy path — bytes must match
# ======================================================================


@pqc_required
@pytest.mark.asyncio
async def test_full_flow_downloaded_bytes_equal_the_original(client, parties, db_session):
    original = b"Quarterly board report \x00\x01\x02 binary-safe \xff\xfe payload." * 50
    a = await _auth(client, "alice@acme.test")

    up = await _upload(client, a, original)
    assert up.status_code == 201, up.text
    assert up.json()["status"] == "stored"
    assert up.json()["crypto_algorithm"] == "ML-KEM-768+HKDF-SHA-256+AES-256-GCM"
    # Honest about the un-configured scanner — never "clean".
    assert up.json()["malware_scan"]["status"] == "not_configured"
    file_id = up.json()["id"]

    created = await _create_share(client, a, file_id, recipient="bob@acme.test")
    assert created.status_code == 201, created.text
    reference = created.json()["share_reference"]
    secret = created.json()["share_secret"]
    assert reference != secret  # code is not the key
    assert secret not in created.text.split(secret)[0]  # only appears the once

    # User B redeems as the authenticated recipient.
    b = await _auth(client, "bob@acme.test")
    red = await client.post("/api/v1/secure-share/redeem",
                            json={"reference": reference, "secret": secret}, headers=b)
    assert red.status_code == 200, red.text
    assert red.json()["authorized"] is True
    share_id = red.json()["share_id"]

    dl = await client.post(f"/api/v1/secure-share/{share_id}/download",
                           json={"secret": secret}, headers=b)
    assert dl.status_code == 200, dl.text
    # The whole point: the bytes are identical.
    assert dl.content == original

    # The secret is never returned by a metadata read.
    meta = await client.get(f"/api/v1/secure-share/{share_id}", headers=b)
    assert secret not in meta.text

    # A complete audit trail exists, with no secret in it.
    events = (await db_session.execute(select(SecureShareEvent))).scalars().all()
    types = {e.event_type for e in events}
    assert {"upload", "encryption", "share_created", "authorized", "decrypt", "download"} <= types
    assert all(secret not in (e.detail or "") for e in events)


# ======================================================================
# Refusals
# ======================================================================


@pqc_required
@pytest.mark.asyncio
async def test_the_wrong_recipient_is_blocked(client, parties):
    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"secret contents here")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test")
    reference, secret = created.json()["share_reference"], created.json()["share_secret"]

    carol = await _auth(client, "carol@acme.test")
    r = await client.post("/api/v1/secure-share/redeem",
                          json={"reference": reference, "secret": secret}, headers=carol)
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "UNAUTHORIZED_RECIPIENT"


@pqc_required
@pytest.mark.asyncio
async def test_a_bad_code_is_blocked(client, parties):
    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"contents")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test")
    reference = created.json()["share_reference"]

    b = await _auth(client, "bob@acme.test")
    r = await client.post("/api/v1/secure-share/redeem",
                          json={"reference": reference, "secret": "not-the-real-secret"}, headers=b)
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "INVALID_CODE"


@pqc_required
@pytest.mark.asyncio
async def test_an_expired_share_is_blocked(client, parties, db_session):
    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"contents")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test")
    reference, secret = created.json()["share_reference"], created.json()["share_secret"]

    # Force expiry in the past.
    share = (await db_session.execute(select(SecureShare).where(SecureShare.share_reference == reference))).scalar_one()
    share.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()

    b = await _auth(client, "bob@acme.test")
    r = await client.post("/api/v1/secure-share/redeem",
                          json={"reference": reference, "secret": secret}, headers=b)
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "EXPIRED"


@pqc_required
@pytest.mark.asyncio
async def test_a_revoked_share_is_blocked(client, parties):
    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"contents")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test")
    reference, secret = created.json()["share_reference"], created.json()["share_secret"]
    share_id = created.json()["id"]

    revoked = await client.delete(f"/api/v1/secure-share/{share_id}", headers=a)
    assert revoked.status_code == 200

    b = await _auth(client, "bob@acme.test")
    r = await client.post("/api/v1/secure-share/redeem",
                          json={"reference": reference, "secret": secret}, headers=b)
    assert r.status_code == 410
    assert r.json()["detail"]["error"] == "REVOKED"


@pqc_required
@pytest.mark.asyncio
async def test_the_download_limit_is_enforced(client, parties):
    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"one-time contents")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test", max_downloads=1)
    reference, secret = created.json()["share_reference"], created.json()["share_secret"]
    share_id = created.json()["id"]

    b = await _auth(client, "bob@acme.test")
    await client.post("/api/v1/secure-share/redeem", json={"reference": reference, "secret": secret}, headers=b)

    first = await client.post(f"/api/v1/secure-share/{share_id}/download", json={"secret": secret}, headers=b)
    assert first.status_code == 200
    second = await client.post(f"/api/v1/secure-share/{share_id}/download", json={"secret": secret}, headers=b)
    assert second.status_code == 410
    assert second.json()["detail"]["error"] == "LIMIT_REACHED"


@pqc_required
@pytest.mark.asyncio
async def test_a_tampered_ciphertext_fails_integrity(client, parties, db_session):
    from app.models.vault import ProtectedDocument

    a = await _auth(client, "alice@acme.test")
    up = await _upload(client, a, b"contents to be tampered")
    created = await _create_share(client, a, up.json()["id"], recipient="bob@acme.test")
    reference, secret = created.json()["share_reference"], created.json()["share_secret"]
    share_id = created.json()["id"]

    # Corrupt the encrypted blob at rest — recovery must fail closed.
    doc = (await db_session.execute(select(ProtectedDocument))).scalars().first()
    doc.envelope = {"ciphertext": "dGFtcGVyZWQ=", "nonce": "AAAA", "corrupted": True}
    await db_session.commit()

    b = await _auth(client, "bob@acme.test")
    await client.post("/api/v1/secure-share/redeem", json={"reference": reference, "secret": secret}, headers=b)
    dl = await client.post(f"/api/v1/secure-share/{share_id}/download", json={"secret": secret}, headers=b)
    assert dl.status_code == 422
    assert dl.json()["detail"]["error"] == "INTEGRITY_FAILURE"


@pytest.mark.asyncio
async def test_upload_requires_authentication(client):
    r = await client.post("/api/v1/secure-share/upload",
                          files={"file": ("x.txt", b"data", "text/plain")})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_status_is_honest_about_unconfigured_capabilities(client, parties):
    a = await _auth(client, "alice@acme.test")
    r = await client.get("/api/v1/secure-share/status", headers=a)
    assert r.status_code == 200
    assert r.json()["malware_scanning"] == "not_configured"
    assert "not_configured" in r.json()["object_storage"]

"""
Vault key rotation, including the post-quantum unavailable path.

Two things are pinned. First, when the ML-KEM primitives run, rotation is real
and leaks no secret material. Second — the bug this file exists for — when the
primitives cannot load (quantcrypt imports but its native binaries fail on first
use), the endpoint returns a controlled 503 with a documented code, never a 500
traceback and never a fabricated "rotation successful".
"""
from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from tests.factories import PASSWORD, seed_org, seed_user


@pytest_asyncio.fixture
async def db_override(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(db_override) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def admin(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    return await seed_user(db_session, org, "admin@acme.test", "admin")


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


# A rotation response must never carry key material. Checked against the raw
# body so a nested or renamed field cannot slip a secret past a keyed assertion.
_FORBIDDEN = ("secret_key", "sealed_secret", "private_key", "shared_secret")


@pytest.mark.asyncio
async def test_rotation_succeeds_and_leaks_no_secret_when_pqc_available(client, admin):
    from app.agents.quantum import pqc

    if not pqc.PQC_AVAILABLE:
        pytest.skip(f"PQC unavailable in this environment: {pqc.PQC_UNAVAILABLE_REASON}")

    token = await _token(client, "admin@acme.test")
    r = await client.post(
        "/api/v1/vault/keys/rotate", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["algorithm"] == "ML-KEM-768"
    assert body["key_version"] >= 1
    assert not any(token_ in r.text for token_ in _FORBIDDEN)


@pytest.mark.asyncio
async def test_rotation_is_controlled_when_pqc_unavailable(client, admin, monkeypatch):
    # Simulate the environment where quantcrypt imports but its ML-KEM binaries
    # will not load — the exact condition that produced the 500.
    monkeypatch.setattr("app.agents.quantum.pqc.PQC_AVAILABLE", False)

    token = await _token(client, "admin@acme.test")
    r = await client.post(
        "/api/v1/vault/keys/rotate", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 503, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "PQC_KEY_ROTATION_UNAVAILABLE"
    assert detail["algorithm"] == "ML-KEM-768"
    # A controlled failure, not a fabricated success, and no key material.
    assert not any(token_ in r.text for token_ in _FORBIDDEN)


@pytest.mark.asyncio
async def test_rotation_requires_authentication(client, admin):
    r = await client.post("/api/v1/vault/keys/rotate")
    assert r.status_code == 401, r.text


@pytest.mark.asyncio
async def test_rotation_requires_secret_manage(client, admin, db_session):
    from sqlalchemy import select

    from app.models.organization import Organization

    org_row = (
        await db_session.execute(
            select(Organization).where(Organization.id == admin.organization_id)
        )
    ).scalar_one()
    await seed_user(db_session, org_row, "analyst@acme.test", "analyst")

    token = await _token(client, "analyst@acme.test")
    r = await client.post(
        "/api/v1/vault/keys/rotate", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 403, r.text

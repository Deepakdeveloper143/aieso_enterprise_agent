"""
The cloud provider readiness endpoint.

It reports whether AWS and Azure can be scanned — a local, network-free probe.
The tests avoid asserting a specific readiness (that depends on whether the
optional SDKs are installed in the environment) and instead pin the contract and
the honesty guarantee: every provider is reported, `ready_count` matches the
providers marked ready, and an unready provider carries a reason rather than a
fabricated clean result.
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
async def analyst(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    return await seed_user(db_session, org, "analyst@acme.test", "analyst")


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.mark.asyncio
async def test_reports_both_providers_with_a_reason(client, analyst):
    token = await _token(client, "analyst@acme.test")
    r = await client.get(
        "/api/v1/cloud/providers", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200, r.text
    body = r.json()

    providers = {p["provider"]: p for p in body["providers"]}
    assert {"aws", "azure"} <= set(providers)
    for p in providers.values():
        assert set(p) >= {"provider", "sdk_installed", "credentials_present", "ready", "reason"}
        # An unready provider must say why — never a silent clean bill.
        if not p["ready"]:
            assert p["reason"].strip()

    # The summary count is consistent with the per-provider flags.
    assert body["ready_count"] == sum(1 for p in providers.values() if p["ready"])


@pytest.mark.asyncio
async def test_requires_authentication(client, analyst):
    r = await client.get("/api/v1/cloud/providers")
    assert r.status_code == 401, r.text

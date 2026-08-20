from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from app.models.organization import Organization
from app.models.user import User
from tests.factories import PASSWORD, seed_org, seed_user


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
async def org_a(db_session) -> Organization:
    return await seed_org(db_session, "Acme Corp", "acme")


@pytest_asyncio.fixture
async def analyst(db_session, org_a) -> User:
    return await seed_user(db_session, org_a, "analyst@acme.test", "analyst")


async def login(client: AsyncClient, email: str, password: str = PASSWORD):
    return await client.post("/api/v1/auth/login", json={"email": email, "password": password})


async def auth_header(client: AsyncClient, email: str) -> dict:
    response = await login(client, email)
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


# ----------------------------------------------------------------------
# Login
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_login_returns_tokens_and_permissions(client, analyst):
    response = await login(client, "analyst@acme.test")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["token_type"] == "bearer"
    assert body["access_token"] and body["refresh_token"]
    assert body["expires_in"] > 0
    assert body["user"]["role"] == "analyst"
    assert "scan:run" in body["user"]["permissions"]
    assert "user:manage" not in body["user"]["permissions"]


@pytest.mark.asyncio
async def test_wrong_password_is_rejected(client, analyst):
    response = await login(client, "analyst@acme.test", "not-the-password")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_unknown_and_known_accounts_give_identical_errors(client, analyst):
    """Differing responses would let an attacker enumerate valid accounts."""
    unknown = await login(client, "nobody@acme.test", "whatever")
    known = await login(client, "analyst@acme.test", "wrong-password")

    assert unknown.status_code == known.status_code == 401
    assert unknown.json()["detail"] == known.json()["detail"]


@pytest.mark.asyncio
async def test_account_locks_after_repeated_failures(client, analyst):
    for _ in range(5):
        assert (await login(client, "analyst@acme.test", "wrong")).status_code == 401

    locked = await login(client, "analyst@acme.test", "wrong")
    assert locked.status_code == 423

    # The correct password must not work either while the lock is in force.
    still_locked = await login(client, "analyst@acme.test")
    assert still_locked.status_code == 423


@pytest.mark.asyncio
async def test_successful_login_clears_the_failure_counter(client, analyst, db_session):
    for _ in range(3):
        await login(client, "analyst@acme.test", "wrong")

    assert (await login(client, "analyst@acme.test")).status_code == 200
    await db_session.refresh(analyst)
    assert analyst.failed_login_count == 0
    assert analyst.last_login_at is not None


@pytest.mark.asyncio
async def test_deactivated_account_cannot_sign_in(client, analyst, db_session):
    analyst.is_active = False
    await db_session.flush()
    assert (await login(client, "analyst@acme.test")).status_code == 401


# ----------------------------------------------------------------------
# Authentication enforcement
# ----------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/api/v1/findings"),
        ("get", "/api/v1/approvals"),
        ("get", "/api/v1/scans"),
        ("get", "/api/v1/agents"),
        ("post", "/api/v1/scans/run"),
        ("post", "/api/v1/agents/dispatch"),
    ],
)
async def test_endpoints_reject_anonymous_requests(client, method, path):
    response = await getattr(client, method)(path, **({"json": {}} if method == "post" else {}))
    assert response.status_code == 401, f"{method.upper()} {path} was reachable without a token"


@pytest.mark.asyncio
async def test_garbage_token_is_rejected(client, analyst):
    response = await client.get(
        "/api/v1/findings", headers={"Authorization": "Bearer not-a-real-token"}
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_is_not_accepted_as_a_bearer_token(client, analyst):
    tokens = (await login(client, "analyst@acme.test")).json()
    response = await client.get(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_deactivation_takes_effect_on_the_next_request(client, analyst, db_session):
    """A live token must stop working the moment the account is disabled."""
    headers = await auth_header(client, "analyst@acme.test")
    assert (await client.get("/api/v1/findings", headers=headers)).status_code == 200

    analyst.is_active = False
    await db_session.flush()

    assert (await client.get("/api/v1/findings", headers=headers)).status_code == 401


@pytest.mark.asyncio
async def test_role_change_invalidates_existing_tokens(client, analyst, db_session):
    """A demotion must not leave the old role usable until the token expires."""
    headers = await auth_header(client, "analyst@acme.test")
    analyst.role = "readonly"
    await db_session.flush()

    response = await client.get("/api/v1/findings", headers=headers)
    assert response.status_code == 401
    assert "sign in again" in response.json()["detail"]


# ----------------------------------------------------------------------
# Refresh rotation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_refresh_issues_a_new_pair(client, analyst):
    tokens = (await login(client, "analyst@acme.test")).json()
    response = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert response.status_code == 200, response.text
    refreshed = response.json()
    assert refreshed["refresh_token"] != tokens["refresh_token"], "the token must rotate"


@pytest.mark.asyncio
async def test_rotated_refresh_token_cannot_be_reused(client, analyst):
    tokens = (await login(client, "analyst@acme.test")).json()
    original = tokens["refresh_token"]

    assert (await client.post("/api/v1/auth/refresh", json={"refresh_token": original})).status_code == 200

    replay = await client.post("/api/v1/auth/refresh", json={"refresh_token": original})
    assert replay.status_code == 401


@pytest.mark.asyncio
async def test_replay_revokes_the_whole_token_family(client, analyst):
    """
    Replaying a rotated token means it was captured, so every session for that
    user is revoked rather than only the replayed one.
    """
    tokens = (await login(client, "analyst@acme.test")).json()
    original = tokens["refresh_token"]

    rotated = (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": original})
    ).json()

    await client.post("/api/v1/auth/refresh", json={"refresh_token": original})

    # The legitimate client's current token is now revoked too.
    after = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": rotated["refresh_token"]}
    )
    assert after.status_code == 401


@pytest.mark.asyncio
async def test_logout_revokes_the_refresh_token(client, analyst):
    tokens = (await login(client, "analyst@acme.test")).json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    logout = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=headers,
    )
    assert logout.status_code == 200

    reuse = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert reuse.status_code == 401


@pytest.mark.asyncio
async def test_password_change_revokes_all_sessions(client, analyst):
    tokens = (await login(client, "analyst@acme.test")).json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "a-brand-new-long-password"},
        headers=headers,
    )
    assert response.status_code == 200

    stale = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert stale.status_code == 401
    assert (await login(client, "analyst@acme.test", "a-brand-new-long-password")).status_code == 200


@pytest.mark.asyncio
async def test_change_password_requires_the_current_one(client, analyst):
    headers = await auth_header(client, "analyst@acme.test")
    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "wrong", "new_password": "another-long-password"},
        headers=headers,
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_me_returns_the_authenticated_identity(client, analyst):
    headers = await auth_header(client, "analyst@acme.test")
    body = (await client.get("/api/v1/auth/me", headers=headers)).json()
    assert body["email"] == "analyst@acme.test"
    assert body["role"] == "analyst"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email",
    ["admin@corp.internal", "soc@company.local", "user@acme.test"],
)
async def test_internal_domains_are_accepted(client, db_session, org_a, email):
    """
    On-premise deployments authenticate against internal domains. Rejecting
    them as invalid would lock those customers out entirely.
    """
    await seed_user(db_session, org_a, email, "analyst")
    assert (await login(client, email)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("email", ["not-an-email", "@nodomain.com", "no-at-sign.com", "a@b"])
async def test_malformed_emails_are_still_rejected(client, email):
    response = await login(client, email)
    assert response.status_code == 422

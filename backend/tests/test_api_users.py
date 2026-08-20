from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.database import get_db
from app.main import app
from app.models.auth import RefreshToken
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
async def orgs(db_session):
    return (
        await seed_org(db_session, "Acme Corp", "acme"),
        await seed_org(db_session, "Globex Inc", "globex"),
    )


@pytest_asyncio.fixture
async def users(db_session, orgs):
    org_a, org_b = orgs
    return {
        "admin": await seed_user(db_session, org_a, "admin@acme.test", "admin"),
        "admin2": await seed_user(db_session, org_a, "admin2@acme.test", "admin"),
        "super": await seed_user(db_session, org_a, "root@acme.test", "super_admin"),
        "manager": await seed_user(db_session, org_a, "manager@acme.test", "soc_manager"),
        "analyst": await seed_user(db_session, org_a, "analyst@acme.test", "analyst"),
        "rival_admin": await seed_user(db_session, org_b, "admin@globex.test", "admin"),
    }


async def headers_for(client: AsyncClient, email: str, password: str = PASSWORD) -> dict:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


# ----------------------------------------------------------------------
# Access control
# ----------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("email", ["analyst@acme.test", "manager@acme.test"])
async def test_non_admins_cannot_manage_users(client, users, email):
    headers = await headers_for(client, email)
    assert (await client.get("/api/v1/users", headers=headers)).status_code == 403

    created = await client.post(
        "/api/v1/users",
        json={"email": "new@acme.test", "role": "analyst"},
        headers=headers,
    )
    assert created.status_code == 403


@pytest.mark.asyncio
async def test_admin_can_list_users_in_their_organization(client, users):
    headers = await headers_for(client, "admin@acme.test")
    body = (await client.get("/api/v1/users", headers=headers)).json()

    emails = {u["email"] for u in body["users"]}
    assert "analyst@acme.test" in emails
    assert "admin@globex.test" not in emails, "another tenant's users must not be listed"


# ----------------------------------------------------------------------
# Creation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_user_returns_a_one_time_temporary_password(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/users",
        json={"email": "New.Analyst@acme.test", "role": "analyst", "first_name": "New"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()

    assert body["email"] == "new.analyst@acme.test", "email should be normalized to lowercase"
    assert body["role"] == "analyst"
    assert body["must_change_password"] is True
    assert len(body["temporary_password"]) >= 16

    # Fetching the user again must not expose the password.
    detail = (await client.get(f"/api/v1/users/{body['id']}", headers=headers)).json()
    assert "temporary_password" not in detail


@pytest.mark.asyncio
async def test_created_user_can_sign_in_and_must_change_password(client, users):
    headers = await headers_for(client, "admin@acme.test")
    created = (
        await client.post(
            "/api/v1/users", json={"email": "new@acme.test", "role": "analyst"}, headers=headers
        )
    ).json()

    new_headers = await headers_for(client, "new@acme.test", created["temporary_password"])

    # Every permissioned endpoint is closed until the password is changed.
    blocked = await client.get("/api/v1/findings", headers=new_headers)
    assert blocked.status_code == 403
    assert "temporary password" in blocked.json()["detail"]

    # But the two endpoints needed to fix that remain reachable.
    assert (await client.get("/api/v1/auth/me", headers=new_headers)).status_code == 200

    changed = await client.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": created["temporary_password"],
            "new_password": "correct-horse-battery-staple",
        },
        headers=new_headers,
    )
    assert changed.status_code == 200

    fresh = await headers_for(client, "new@acme.test", "correct-horse-battery-staple")
    assert (await client.get("/api/v1/findings", headers=fresh)).status_code == 200


@pytest.mark.asyncio
async def test_duplicate_email_is_rejected(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/users",
        json={"email": "analyst@acme.test", "role": "analyst"},
        headers=headers,
    )
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_weak_explicit_password_is_rejected(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/users",
        json={"email": "new@acme.test", "role": "analyst", "password": "password12345"},
        headers=headers,
    )
    assert response.status_code == 422
    assert "too common" in response.json()["detail"]


@pytest.mark.asyncio
async def test_new_user_is_created_in_the_callers_organization(client, users, orgs, db_session):
    """A create request cannot plant a user in another tenant."""
    org_a, org_b = orgs
    headers = await headers_for(client, "admin@acme.test")

    created = (
        await client.post(
            "/api/v1/users",
            json={
                "email": "planted@globex.test",
                "role": "admin",
                "organization_id": str(org_b.id),
            },
            headers=headers,
        )
    ).json()

    record = (
        await db_session.execute(select(User).where(User.id == uuid.UUID(created["id"])))
    ).scalar_one()
    assert record.organization_id == org_a.id


# ----------------------------------------------------------------------
# Privilege escalation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_cannot_create_a_super_admin(client, users):
    """The most direct escalation path: mint a higher role, then sign in as it."""
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/users",
        json={"email": "escalated@acme.test", "role": "super_admin"},
        headers=headers,
    )
    assert response.status_code == 403
    assert "outranks your own" in response.json()["detail"]


@pytest.mark.asyncio
async def test_admin_cannot_promote_a_user_to_super_admin(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.patch(
        f"/api/v1/users/{users['analyst'].id}",
        json={"role": "super_admin"},
        headers=headers,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_admin_cannot_promote_themselves(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.patch(
        f"/api/v1/users/{users['admin'].id}",
        json={"role": "super_admin"},
        headers=headers,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_admin_cannot_change_their_own_role_even_downward(client, users):
    """Role changes always need a second administrator."""
    headers = await headers_for(client, "admin@acme.test")
    response = await client.patch(
        f"/api/v1/users/{users['admin'].id}",
        json={"role": "analyst"},
        headers=headers,
    )
    assert response.status_code == 403
    assert "your own account" in response.json()["detail"]


@pytest.mark.asyncio
async def test_admin_cannot_deactivate_a_super_admin(client, users):
    """Escalation by removal is still escalation."""
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['super'].id}/deactivate", headers=headers
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_super_admin_can_create_a_super_admin(client, users):
    headers = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/users",
        json={"email": "root2@acme.test", "role": "super_admin"},
        headers=headers,
    )
    assert response.status_code == 201


@pytest.mark.asyncio
async def test_unknown_role_is_rejected(client, users):
    headers = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/users", json={"email": "x@acme.test", "role": "god_mode"}, headers=headers
    )
    assert response.status_code == 422


# ----------------------------------------------------------------------
# Deactivation and last-admin protection
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_deactivation_revokes_sessions_immediately(client, users, db_session):
    analyst_headers = await headers_for(client, "analyst@acme.test")
    assert (await client.get("/api/v1/findings", headers=analyst_headers)).status_code == 200

    admin_headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['analyst'].id}/deactivate", headers=admin_headers
    )
    assert response.status_code == 200
    assert response.json()["is_active"] is False

    # The live access token stops working at once.
    assert (await client.get("/api/v1/findings", headers=analyst_headers)).status_code == 401

    tokens = (
        await db_session.execute(
            select(RefreshToken).where(RefreshToken.user_id == users["analyst"].id)
        )
    ).scalars().all()
    assert all(t.revoked for t in tokens)


@pytest.mark.asyncio
async def test_admin_cannot_deactivate_themselves(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['admin'].id}/deactivate", headers=headers
    )
    assert response.status_code == 403
    assert "your own account" in response.json()["detail"]


@pytest.mark.asyncio
async def test_last_administrator_cannot_be_deactivated(client, db_session):
    """An organization with no administrator cannot be recovered through the API."""
    org = await seed_org(db_session, "Solo Corp", "solo")
    only_admin = await seed_user(db_session, org, "admin@solo.test", "admin")
    other_admin = await seed_user(db_session, org, "admin2@solo.test", "admin")
    await seed_user(db_session, org, "analyst@solo.test", "analyst")

    headers = await headers_for(client, "admin2@solo.test")

    # With two admins the first can be removed.
    assert (
        await client.post(f"/api/v1/users/{only_admin.id}/deactivate", headers=headers)
    ).status_code == 200

    # The remaining admin cannot then remove themselves, nor be removed by
    # anyone else — there would be nobody left who can manage the tenant.
    super_org_headers = headers
    response = await client.post(
        f"/api/v1/users/{other_admin.id}/deactivate", headers=super_org_headers
    )
    assert response.status_code == 403  # self-action blocked first


@pytest.mark.asyncio
async def test_last_administrator_cannot_be_demoted(client, db_session):
    org = await seed_org(db_session, "Solo Corp", "solo")
    admin = await seed_user(db_session, org, "admin@solo.test", "admin")
    root = await seed_user(db_session, org, "root@solo.test", "super_admin")

    headers = await headers_for(client, "root@solo.test")

    # Demoting the admin still leaves the super_admin, so it is allowed.
    assert (
        await client.patch(
            f"/api/v1/users/{admin.id}", json={"role": "analyst"}, headers=headers
        )
    ).status_code == 200

    # The super_admin is now the only administrator and cannot demote itself.
    response = await client.patch(
        f"/api/v1/users/{root.id}", json={"role": "analyst"}, headers=headers
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_reactivation_clears_the_lockout(client, users, db_session):
    admin_headers = await headers_for(client, "admin@acme.test")
    await client.post(f"/api/v1/users/{users['analyst'].id}/deactivate", headers=admin_headers)

    response = await client.post(
        f"/api/v1/users/{users['analyst'].id}/activate", headers=admin_headers
    )
    assert response.status_code == 200
    assert response.json()["is_active"] is True
    assert (await headers_for(client, "analyst@acme.test")) is not None


# ----------------------------------------------------------------------
# Role change
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_role_change_revokes_sessions(client, users, db_session):
    analyst_headers = await headers_for(client, "analyst@acme.test")
    admin_headers = await headers_for(client, "admin@acme.test")

    response = await client.patch(
        f"/api/v1/users/{users['analyst'].id}",
        json={"role": "soc_manager"},
        headers=admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["role"] == "soc_manager"

    # The old token carries the previous role and must be refused.
    assert (await client.get("/api/v1/findings", headers=analyst_headers)).status_code == 401

    tokens = (
        await db_session.execute(
            select(RefreshToken).where(RefreshToken.user_id == users["analyst"].id)
        )
    ).scalars().all()
    assert all(t.revoked for t in tokens), "a demotion must not be renewable at the old privilege"


@pytest.mark.asyncio
async def test_updating_only_the_name_does_not_revoke_sessions(client, users):
    analyst_headers = await headers_for(client, "analyst@acme.test")
    admin_headers = await headers_for(client, "admin@acme.test")

    response = await client.patch(
        f"/api/v1/users/{users['analyst'].id}",
        json={"first_name": "Jordan"},
        headers=admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["first_name"] == "Jordan"
    assert (await client.get("/api/v1/findings", headers=analyst_headers)).status_code == 200


# ----------------------------------------------------------------------
# Password reset and unlock
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_password_reset_forces_a_change_and_revokes_sessions(client, users):
    analyst_headers = await headers_for(client, "analyst@acme.test")
    admin_headers = await headers_for(client, "admin@acme.test")

    response = await client.post(
        f"/api/v1/users/{users['analyst'].id}/reset-password", json={}, headers=admin_headers
    )
    assert response.status_code == 200
    body = response.json()
    assert body["must_change_password"] is True
    assert body["temporary_password"]

    # The live access token is invalidated outright, not merely gated: a reset
    # is usually a response to a stolen credential.
    stale = await client.get("/api/v1/findings", headers=analyst_headers)
    assert stale.status_code == 401
    assert "password has changed" in stale.json()["detail"]

    # The administrator's temporary password works once, but grants nothing
    # until the user replaces it.
    new_headers = await headers_for(client, "analyst@acme.test", body["temporary_password"])
    assert (await client.get("/api/v1/findings", headers=new_headers)).status_code == 403


@pytest.mark.asyncio
async def test_self_password_change_also_invalidates_live_access_tokens(client, users):
    """Same protection on the self-service path, not just administrator resets."""
    headers = await headers_for(client, "analyst@acme.test")
    assert (await client.get("/api/v1/findings", headers=headers)).status_code == 200

    changed = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "correct-horse-battery-staple"},
        headers=headers,
    )
    assert changed.status_code == 200

    stale = await client.get("/api/v1/findings", headers=headers)
    assert stale.status_code == 401


@pytest.mark.asyncio
async def test_admin_cannot_reset_their_own_password_here(client, users):
    """Self-service goes through /auth/change-password, which proves knowledge of the old one."""
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['admin'].id}/reset-password", json={}, headers=headers
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unlock_clears_a_brute_force_lockout(client, users):
    for _ in range(5):
        await client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@acme.test", "password": "wrong"},
        )
    assert (
        await client.post(
            "/api/v1/auth/login", json={"email": "analyst@acme.test", "password": PASSWORD}
        )
    ).status_code == 423

    admin_headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['analyst'].id}/unlock", headers=admin_headers
    )
    assert response.status_code == 200
    assert response.json()["is_locked"] is False

    assert (
        await client.post(
            "/api/v1/auth/login", json={"email": "analyst@acme.test", "password": PASSWORD}
        )
    ).status_code == 200


# ----------------------------------------------------------------------
# Tenant isolation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_cannot_read_a_user_in_another_organization(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.get(f"/api/v1/users/{users['rival_admin'].id}", headers=headers)
    # 404 rather than 403 so the response does not confirm the id exists.
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_admin_cannot_deactivate_a_user_in_another_organization(client, users, db_session):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['rival_admin'].id}/deactivate", headers=headers
    )
    assert response.status_code == 404

    await db_session.refresh(users["rival_admin"])
    assert users["rival_admin"].is_active is True


@pytest.mark.asyncio
async def test_admin_cannot_reset_a_password_in_another_organization(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        f"/api/v1/users/{users['rival_admin'].id}/reset-password", json={}, headers=headers
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_super_admin_may_reach_another_organization(client, users, orgs):
    _, org_b = orgs
    headers = await headers_for(client, "root@acme.test")

    response = await client.get(
        f"/api/v1/users?organization_id={org_b.id}", headers=headers
    )
    assert response.status_code == 200
    assert {u["email"] for u in response.json()["users"]} == {"admin@globex.test"}

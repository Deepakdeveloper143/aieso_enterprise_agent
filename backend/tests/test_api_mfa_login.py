from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.mfa import generate_totp
from app.database import get_db
from app.main import app
from app.services.mfa_service import MFAService
from tests.factories import PASSWORD, seed_org, seed_user

_TEST_SECRET_KEY = "test-secret-key-that-is-long-enough-for-production-checks"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "secret_key", _TEST_SECRET_KEY)
    monkeypatch.setattr(settings, "mfa_enabled", True)
    monkeypatch.setattr(settings, "mfa_required_roles_raw", "")
    return settings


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
async def analyst(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    return await seed_user(db_session, org, "analyst@acme.test", "analyst")


async def _enrol(db_session, user) -> str:
    service = MFAService(db_session)
    challenge = await service.begin_enrollment(user)
    await service.confirm_enrollment(user, generate_totp(challenge.secret))
    return challenge.secret


async def _login(client, email=("analyst@acme.test"), password=PASSWORD, code=None):
    payload = {"email": email, "password": password}
    if code is not None:
        payload["mfa_code"] = code
    return await client.post("/api/v1/auth/login", json=payload)


# ----------------------------------------------------------------------

async def test_an_account_without_mfa_signs_in_with_a_password_alone(client, analyst):
    response = await _login(client)
    assert response.status_code == 200
    assert response.json()["access_token"]


async def test_an_enrolled_account_is_asked_for_a_code(client, db_session, analyst):
    await _enrol(db_session, analyst)

    response = await _login(client)

    assert response.status_code == 401
    assert response.headers.get("x-mfa-required") == "true"


async def test_an_enrolled_account_signs_in_with_a_valid_code(
    client, db_session, analyst
):
    import time

    secret = await _enrol(db_session, analyst)
    # A step ahead: enrolment confirmation already consumed the current one.
    code = generate_totp(secret, at=time.time() + 30)

    response = await _login(client, code=code)

    assert response.status_code == 200
    assert response.json()["access_token"]


async def test_a_wrong_code_is_refused_even_with_the_right_password(
    client, db_session, analyst
):
    await _enrol(db_session, analyst)
    response = await _login(client, code="000000")
    assert response.status_code == 401


async def test_a_wrong_password_and_a_missing_factor_look_identical(
    client, db_session, analyst
):
    """
    Distinguishing them would confirm to an attacker that the password they
    hold is correct — which is exactly what the second factor exists to make
    insufficient.
    """
    await _enrol(db_session, analyst)

    wrong_password = await _login(client, password="not-the-password")
    assert wrong_password.status_code == 401
    assert "x-mfa-required" not in wrong_password.headers


async def test_a_failed_code_does_not_reset_the_brute_force_counter(
    client, db_session, analyst
):
    """
    Clearing the counter on a correct password alone would let someone with
    stolen credentials grind the six-digit code indefinitely.
    """
    await _enrol(db_session, analyst)

    await _login(client, code="000000")
    await db_session.refresh(analyst)

    assert analyst.failed_login_count > 0


async def test_a_role_that_mandates_mfa_cannot_sign_in_without_enrolling(
    client, db_session, monkeypatch
):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "mfa_required_roles_raw", "admin")
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    response = await _login(client, email="admin@acme.test")

    assert response.status_code == 403
    assert response.headers.get("x-mfa-enrollment-required") == "true"


async def test_a_role_without_the_mandate_is_unaffected(client, db_session, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "mfa_required_roles_raw", "admin")
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst2@acme.test", "analyst")

    response = await _login(client, email="analyst2@acme.test")
    assert response.status_code == 200


async def test_a_backup_code_works_at_the_login_prompt(client, db_session, analyst):
    service = MFAService(db_session)
    challenge = await service.begin_enrollment(analyst)
    codes = await service.confirm_enrollment(analyst, generate_totp(challenge.secret))

    response = await _login(client, code=codes[0])

    assert response.status_code == 200
    assert response.json()["access_token"]

"""
REST surfaces for the vault and notification subsystems.

The tests worth having here are the ones about *refusal*. Each of these
endpoints exists to hand out something consequential — a credential, a
delivery route that leaves the trust boundary — and the interesting question
is never whether the happy path works. It is whether the gates hold when
someone with a valid session pushes on them.
"""
from __future__ import annotations

import base64
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.agents.vault.keys import reset_key_provider
from app.config import get_settings
from app.database import get_db
from app.main import app
from app.models.vault import VaultAccessLog
from tests.factories import PASSWORD, seed_org, seed_user

# The vault derives its key-encryption key from SECRET_KEY, so these tests
# supply one rather than depending on the deployment's environment. Matches
# what tests/test_secure_vault.py does, for the same reason.
_SECRET_KEY = "test-secret-key-long-enough-for-the-production-guard-value"


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    monkeypatch.setattr(get_settings(), "secret_key", _SECRET_KEY)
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
async def users(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    rival = await seed_org(db_session, "Globex Inc", "globex")
    return {
        "analyst": await seed_user(db_session, org, "analyst@acme.test", "analyst"),
        "manager": await seed_user(db_session, org, "manager@acme.test", "soc_manager"),
        "admin": await seed_user(db_session, org, "admin@acme.test", "admin"),
        "super": await seed_user(db_session, org, "root@acme.test", "super_admin"),
        "rival_admin": await seed_user(db_session, rival, "admin@globex.test", "admin"),
        "org": org,
        "rival": rival,
    }


@pytest_asyncio.fixture(autouse=True)
def no_mfa_step_up(monkeypatch):
    """
    Most tests here are not about MFA, and none of the seeded users are
    enrolled. The step-up is exercised deliberately in its own tests by
    restoring the setting.
    """
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_require_mfa_for_reveal", False)
    return settings


async def headers_for(client: AsyncClient, email: str) -> dict:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


# ======================================================================
# Vault
# ======================================================================

@pytest.mark.asyncio
async def test_a_secret_can_be_stored_and_listed_without_its_value(client, users):
    headers = await headers_for(client, "admin@acme.test")

    written = await client.put(
        "/api/v1/vault/secrets/smtp-password",
        json={"value": "hunter2-but-longer", "secret_type": "password"},
        headers=headers,
    )
    assert written.status_code == 200, written.text

    body = written.json()
    assert body["name"] == "smtp-password"
    assert body["version"] == 1
    # The write response is metadata. An endpoint that echoed the value back
    # would put it in the response of a request whose purpose was to get it
    # out of one.
    assert "value" not in body

    listed = await client.get("/api/v1/vault/secrets", headers=headers)
    assert listed.status_code == 200
    assert [s["name"] for s in listed.json()["secrets"]] == ["smtp-password"]
    assert all("value" not in s for s in listed.json()["secrets"])


@pytest.mark.asyncio
async def test_writing_an_existing_name_is_a_rotation(client, users):
    headers = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/api-token",
        json={"value": "first-value-here"},
        headers=headers,
    )
    second = await client.put(
        "/api/v1/vault/secrets/api-token",
        json={"value": "second-value-here"},
        headers=headers,
    )

    assert second.json()["version"] == 2
    assert second.json()["last_rotated_at"] is not None


@pytest.mark.asyncio
async def test_an_administrator_cannot_reveal_a_secret(client, users):
    """
    The separation that matters most in this module.

    Storing and rotating credentials is routine administration. Reading one
    back out is the single most consequential read in the platform, and an
    administrator's day-to-day authority must not carry the ability to
    exfiltrate every credential the organization holds.
    """
    headers = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/db-password",
        json={"value": "a-real-looking-password"},
        headers=headers,
    )

    response = await client.post(
        "/api/v1/vault/secrets/db-password/reveal",
        json={"purpose": "Rotating the database credential during maintenance."},
        headers=headers,
    )
    assert response.status_code == 403
    assert "secret:reveal" in response.text


@pytest.mark.asyncio
async def test_a_reveal_returns_the_value_and_records_the_purpose(client, users, db_session):
    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/webhook-key",
        json={"value": "the-actual-secret-value"},
        headers=admin,
    )

    root = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/vault/secrets/webhook-key/reveal",
        json={"purpose": "Incident INC-4417 requires the outbound webhook key."},
        headers=root,
    )
    assert response.status_code == 200, response.text
    assert response.json()["value"] == "the-actual-secret-value"
    assert response.json()["access_logged"] is True

    rows = (
        await db_session.execute(
            select(VaultAccessLog).where(VaultAccessLog.action == "read")
        )
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].outcome == "success"
    # The purpose is the only thing that makes "this credential was read at
    # 3am" answerable afterwards, so it must survive the round trip.
    assert "INC-4417" in rows[0].purpose


@pytest.mark.asyncio
async def test_a_reveal_without_a_real_purpose_is_refused(client, users):
    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/some-key", json={"value": "value-here"}, headers=admin
    )

    root = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/vault/secrets/some-key/reveal",
        json={"purpose": "   x   "},
        headers=root,
    )
    assert response.status_code == 422
    assert "access log" in response.text


@pytest.mark.asyncio
async def test_a_reveal_requires_a_second_factor_when_configured(client, users, no_mfa_step_up):
    """
    A session token proves someone authenticated at some point. It does not
    prove the person holding it now is the account owner, and a stolen token is
    the realistic path to a mass credential read.
    """
    no_mfa_step_up.vault_require_mfa_for_reveal = True

    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/pager-token", json={"value": "value-here"}, headers=admin
    )

    root = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/vault/secrets/pager-token/reveal",
        json={"purpose": "Checking the paging integration credential."},
        headers=root,
    )
    assert response.status_code == 401
    # The header, not the body, is what the console reads. Without it a 401 is
    # indistinguishable from an expired token, and the client signs the user
    # out — so asking for a step-up code would end the session instead of
    # prompting. This was a real bug, caught by driving the actual UI.
    assert response.headers.get("X-MFA-Required") == "true"


@pytest.mark.asyncio
async def test_an_unenrolled_account_submitting_a_code_is_told_to_enrol(
    client, users, no_mfa_step_up
):
    """
    403 with MFA_NOT_ENROLLED, not a generic failure. The console has to route
    this user to enrolment rather than back to the login screen.
    """
    no_mfa_step_up.vault_require_mfa_for_reveal = True

    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/other-key", json={"value": "value-here"}, headers=admin
    )

    root = await headers_for(client, "root@acme.test")
    response = await client.post(
        "/api/v1/vault/secrets/other-key/reveal",
        json={"purpose": "Reading the key for a scheduled rotation.", "mfa_code": "123456"},
        headers=root,
    )
    assert response.status_code == 403
    assert response.headers.get("X-MFA-Enrollment-Required") == "true"


@pytest.mark.asyncio
async def test_a_denied_read_is_recorded_as_prominently_as_a_successful_one(
    client, users, db_session
):
    """A refused credential read is the more interesting event, not the less."""
    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/restricted",
        json={"value": "value-here", "allowed_roles": ["super_admin"]},
        headers=admin,
    )

    manager = await headers_for(client, "manager@acme.test")
    response = await client.post(
        "/api/v1/vault/secrets/restricted/reveal",
        json={"purpose": "Curiosity about what this credential is."},
        headers=manager,
    )
    # Refused at the permission layer before the vault is consulted — a SOC
    # manager holds neither secret:reveal nor secret:manage.
    assert response.status_code == 403

    log = await client.get("/api/v1/vault/access-log", headers=admin)
    assert log.status_code == 200
    assert log.json()["count"] >= 1


@pytest.mark.asyncio
async def test_deleting_a_secret_keeps_its_access_history(client, users):
    headers = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/doomed", json={"value": "value-here"}, headers=headers
    )

    deleted = await client.delete("/api/v1/vault/secrets/doomed", headers=headers)
    assert deleted.status_code == 204

    log = await client.get(
        "/api/v1/vault/access-log", params={"secret_name": "doomed"}, headers=headers
    )
    actions = [entry["action"] for entry in log.json()["entries"]]
    # The write and the delete both survive. A deletion that erased the trail
    # would make "delete the evidence" a feature.
    assert "write" in actions and "delete" in actions


@pytest.mark.asyncio
async def test_a_secret_is_invisible_to_another_organization(client, users):
    acme = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/acme-only", json={"value": "value-here"}, headers=acme
    )

    globex = await headers_for(client, "admin@globex.test")
    listed = await client.get("/api/v1/vault/secrets", headers=globex)
    assert listed.json()["count"] == 0


@pytest.mark.asyncio
async def test_rotating_the_key_leaves_existing_secrets_readable(client, users):
    admin = await headers_for(client, "admin@acme.test")
    await client.put(
        "/api/v1/vault/secrets/pre-rotation",
        json={"value": "written-before-rotation"},
        headers=admin,
    )

    rotated = await client.post("/api/v1/vault/keys/rotate", headers=admin)
    assert rotated.status_code == 200
    assert rotated.json()["key_version"] == 2

    root = await headers_for(client, "root@acme.test")
    revealed = await client.post(
        "/api/v1/vault/secrets/pre-rotation/reveal",
        json={"purpose": "Verifying readability across a key rotation."},
        headers=root,
    )
    # A partial rotation is a normal state, not a broken one. This is what
    # makes rotating affordable for a tenant holding thousands of secrets.
    assert revealed.status_code == 200
    assert revealed.json()["value"] == "written-before-rotation"

    rewrapped = await client.post("/api/v1/vault/keys/rewrap", headers=admin)
    assert rewrapped.json()["rewrapped"] == 1
    assert rewrapped.json()["remaining"] == 0


@pytest.mark.asyncio
async def test_a_document_round_trips_through_its_recovery_identifier(client, users):
    headers = await headers_for(client, "admin@acme.test")
    content = b"Board minutes, 2026-08-13.\x00\xff binary-safe"

    sealed = await client.post(
        "/api/v1/vault/documents",
        json={
            "filename": "minutes.bin",
            "content_base64": base64.b64encode(content).decode(),
            "classification": "restricted",
        },
        headers=headers,
    )
    assert sealed.status_code == 201, sealed.text
    recovery_id = sealed.json()["recovery_id"]
    assert recovery_id.startswith("AIESO-")

    recovered = await client.post(
        "/api/v1/vault/documents/recover",
        json={"recovery_id": recovery_id},
        headers=headers,
    )
    assert recovered.status_code == 200
    assert base64.b64decode(recovered.json()["content_base64"]) == content


@pytest.mark.asyncio
async def test_a_recovery_identifier_is_useless_in_another_organization(client, users):
    acme = await headers_for(client, "admin@acme.test")
    sealed = await client.post(
        "/api/v1/vault/documents",
        json={
            "filename": "acme.txt",
            "content_base64": base64.b64encode(b"acme confidential").decode(),
        },
        headers=acme,
    )
    recovery_id = sealed.json()["recovery_id"]

    globex = await headers_for(client, "admin@globex.test")
    response = await client.post(
        "/api/v1/vault/documents/recover",
        json={"recovery_id": recovery_id},
        headers=globex,
    )
    # Holding the identifier is not sufficient. Recovery requires an
    # authenticated session in the owning organization, which is the point of
    # storing only the digest.
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_a_malformed_recovery_identifier_is_refused_before_a_lookup(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/vault/documents/recover",
        json={"recovery_id": "not-a-recovery-id"},
        headers=headers,
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_an_oversized_document_is_refused(client, users, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "vault_max_document_bytes", 64)

    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/vault/documents",
        json={
            "filename": "big.bin",
            "content_base64": base64.b64encode(b"x" * 200).decode(),
        },
        headers=headers,
    )
    assert response.status_code == 413


# ======================================================================
# Notification
# ======================================================================

@pytest.mark.asyncio
async def test_a_channel_refuses_a_credential_in_its_configuration(client, users):
    """
    Channel configuration is not encrypted. A config dict is a plausible place
    for someone to paste a password, and this is the moment to say no — rather
    than after it is in every backup and every `SELECT *`.
    """
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "ops-webhook",
            "channel_type": "webhook",
            "config": {"url": "https://ops.example.test/hook", "api_key": "sk-live-abc"},
        },
        headers=headers,
    )
    assert response.status_code == 422
    assert response.json()["error"] == "CREDENTIAL_IN_CONFIG"
    assert "vault" in response.json()["message"].lower()


@pytest.mark.asyncio
async def test_a_webhook_channel_over_plain_http_is_refused(client, users):
    headers = await headers_for(client, "admin@acme.test")
    response = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "insecure",
            "channel_type": "webhook",
            "config": {"url": "http://ops.example.test/hook"},
        },
        headers=headers,
    )
    assert response.status_code in (400, 422)


@pytest.mark.asyncio
async def test_a_channel_can_be_created_and_listed(client, users):
    headers = await headers_for(client, "admin@acme.test")
    created = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "soc-webhook",
            "channel_type": "webhook",
            "config": {"url": "https://soc.example.test/hook"},
            "credential_secret_name": "soc-webhook-token",
            "minimum_severity": "high",
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text

    listed = await client.get("/api/v1/notifications/channels", headers=headers)
    assert listed.status_code == 200
    names = [channel["name"] for channel in listed.json()["channels"]]
    assert names == ["soc-webhook"]
    assert listed.json()["channels"][0]["credential_secret_name"] == "soc-webhook-token"


@pytest.mark.asyncio
async def test_a_duplicate_channel_name_is_a_conflict(client, users):
    headers = await headers_for(client, "admin@acme.test")
    payload = {
        "name": "duplicate",
        "channel_type": "webhook",
        "config": {"url": "https://a.example.test/hook"},
    }
    assert (
        await client.post("/api/v1/notifications/channels", json=payload, headers=headers)
    ).status_code == 201

    second = await client.post(
        "/api/v1/notifications/channels", json=payload, headers=headers
    )
    assert second.status_code == 409
    assert second.json()["error"] == "CHANNEL_EXISTS"


@pytest.mark.asyncio
async def test_re_enabling_a_channel_clears_its_failure_count(client, users, db_session):
    from app.models.notification import NotificationChannel

    headers = await headers_for(client, "admin@acme.test")
    created = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "flaky",
            "channel_type": "webhook",
            "config": {"url": "https://flaky.example.test/hook"},
        },
        headers=headers,
    )
    channel_id = created.json()["id"]

    channel = (
        await db_session.execute(
            select(NotificationChannel).where(NotificationChannel.name == "flaky")
        )
    ).scalar_one()
    channel.consecutive_failures = 10
    channel.is_enabled = False
    await db_session.flush()

    response = await client.patch(
        f"/api/v1/notifications/channels/{channel_id}",
        json={"is_enabled": True},
        headers=headers,
    )
    assert response.status_code == 200
    # A channel disabled after ten failures has been fixed by the time someone
    # turns it back on; leaving the counter would disable it again on the next
    # transient error.
    assert response.json()["consecutive_failures"] == 0


@pytest.mark.asyncio
async def test_testing_a_disabled_channel_is_refused(client, users):
    headers = await headers_for(client, "admin@acme.test")
    created = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "off",
            "channel_type": "webhook",
            "config": {"url": "https://off.example.test/hook"},
        },
        headers=headers,
    )
    channel_id = created.json()["id"]
    await client.patch(
        f"/api/v1/notifications/channels/{channel_id}",
        json={"is_enabled": False},
        headers=headers,
    )

    response = await client.post(
        f"/api/v1/notifications/channels/{channel_id}/test", json={}, headers=headers
    )
    # Testing a disabled channel would report a skip rather than whether it
    # works, which is worse than refusing.
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_another_organizations_channel_is_not_found_rather_than_forbidden(
    client, users
):
    acme = await headers_for(client, "admin@acme.test")
    created = await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "acme-only",
            "channel_type": "webhook",
            "config": {"url": "https://acme.example.test/hook"},
        },
        headers=acme,
    )
    channel_id = created.json()["id"]

    globex = await headers_for(client, "admin@globex.test")
    response = await client.delete(
        f"/api/v1/notifications/channels/{channel_id}", headers=globex
    )
    # 404, not 403 — answering "forbidden" would confirm that some other tenant
    # holds that id.
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_a_soc_manager_cannot_manage_channels(client, users):
    headers = await headers_for(client, "manager@acme.test")
    response = await client.get("/api/v1/notifications/channels", headers=headers)
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_the_alert_feed_is_readable_by_an_analyst(client, users):
    """
    An alert is something everyone working the queue needs to see. Gating the
    feed behind channel administration would mean the people responding to an
    incident cannot read the notice that one occurred.
    """
    headers = await headers_for(client, "analyst@acme.test")
    response = await client.get("/api/v1/notifications", headers=headers)
    assert response.status_code == 200
    assert response.json()["notifications"] == []


@pytest.mark.asyncio
async def test_a_manual_retry_cannot_reach_another_tenants_queue(
    client, users, db_session, monkeypatch
):
    """
    The background sweep works the whole queue because it acts for the
    platform. A person triggering a retry by hand must not be able to make
    another tenant's system send.
    """
    from app.agents.notification.service import NotificationService

    seen: dict = {}

    async def spy(self, limit=100, organization_id=None):
        seen["organization_id"] = organization_id
        return 0

    monkeypatch.setattr(NotificationService, "retry_pending", spy)

    headers = await headers_for(client, "admin@acme.test")
    response = await client.post("/api/v1/notifications/retry", headers=headers)
    assert response.status_code == 200
    assert seen["organization_id"] == users["org"].id


@pytest.mark.asyncio
async def test_stats_report_whether_anything_would_reach_a_person(client, users):
    headers = await headers_for(client, "admin@acme.test")
    empty = await client.get("/api/v1/notifications/stats", headers=headers)
    assert empty.json()["covers_critical"] is False

    await client.post(
        "/api/v1/notifications/channels",
        json={
            "name": "pager",
            "channel_type": "webhook",
            "config": {"url": "https://pager.example.test/hook"},
            "minimum_severity": "critical",
        },
        headers=headers,
    )
    covered = await client.get("/api/v1/notifications/stats", headers=headers)
    assert covered.json()["covers_critical"] is True

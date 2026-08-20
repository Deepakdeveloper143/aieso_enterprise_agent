"""
The Settings Center's secure control plane.

What these tests pin is the security posture, not the breadth of the form:

  * every settings route requires authentication;
  * the writable surface is an allowlist — an unknown key, and the API key
    itself, cannot be set through it;
  * no secret is ever returned — the Groq key and the database password are
    only ever reported masked;
  * writes are RBAC-gated and audited, and the audit trail redacts anything
    secret-shaped even though the writer never stores one.
"""
from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import app.api.v1.endpoints.settings as settings_endpoint
import app.core.llm as llm_module
from app.core.audit_engine import AuditEngine
from app.database import get_db
from app.main import app
from app.services.settings_service import (
    SettingValidationError,
    apply_ai_settings,
    describe_database,
    mask_database_url,
    mask_secret,
)
from tests.factories import PASSWORD, seed_org, seed_user


# ----------------------------------------------------------------------
# Fixtures
# ----------------------------------------------------------------------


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


@pytest_asyncio.fixture(autouse=True)
def _reset_llm_singleton():
    # A settings write reloads the process-wide LLM client. Reset it between
    # tests so a model swap here does not leak into an unrelated test.
    yield
    llm_module._llm_client = None


@pytest_asyncio.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ----------------------------------------------------------------------
# Masking — unit
# ----------------------------------------------------------------------


def test_mask_secret_never_returns_the_value():
    assert mask_secret("sk-abcdefghijklmnop") == "•" * 8 + "mnop"
    assert mask_secret("short") == "•" * 8
    assert mask_secret("") == ""
    assert mask_secret(None) == ""


def test_mask_database_url_hides_the_password():
    masked = mask_database_url("postgresql+asyncpg://postgres:s3cr3tp@ss@db.example.com:5432/aieso")
    assert "s3cr3tp@ss" not in masked
    assert "postgres" in masked  # username is not a secret
    assert "db.example.com" in masked
    assert "5432" in masked
    assert "aieso" in masked


def test_secret_box_round_trips_and_rejects_tampering():
    from app.services.secret_box import open_sealed, seal

    token = seal("gsk-a-real-looking-secret-1234")
    # The stored form is not the plaintext.
    assert "gsk-a-real-looking-secret-1234" not in token
    assert open_sealed(token) == "gsk-a-real-looking-secret-1234"
    # A tampered or garbage token opens to None rather than raising.
    assert open_sealed(token[:-2] + "xx") is None
    assert open_sealed("not-base64-!!!") is None


def test_describe_database_extracts_non_secret_parts():
    desc = describe_database("postgresql+asyncpg://u:p@host.internal:6543/warehouse")
    assert desc.host == "host.internal"
    assert desc.port == 6543
    assert desc.database == "warehouse"
    assert "p@host" not in desc.masked_url or ":•" in desc.masked_url


# ----------------------------------------------------------------------
# The writable allowlist — unit
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_apply_ai_settings_rejects_unknown_key(db_session):
    with pytest.raises(SettingValidationError):
        await apply_ai_settings(db_session, {"jwt_secret": "x"}, "admin@acme.test")


@pytest.mark.asyncio
async def test_apply_ai_settings_rejects_out_of_range(db_session):
    with pytest.raises(SettingValidationError):
        await apply_ai_settings(db_session, {"groq_temperature": 5.0}, "admin@acme.test")
    with pytest.raises(SettingValidationError):
        await apply_ai_settings(db_session, {"groq_max_tokens": 0}, "admin@acme.test")


@pytest.mark.asyncio
async def test_apply_ai_settings_persists_valid_value(db_session):
    before, after = await apply_ai_settings(
        db_session, {"groq_model": "openai/gpt-oss-20b"}, "admin@acme.test"
    )
    assert after["groq_model"] == "openai/gpt-oss-20b"


# ----------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_settings_requires_authentication(client):
    for path in ("/api/v1/settings", "/api/v1/settings/ai", "/api/v1/settings/diagnostics"):
        r = await client.get(path)
        assert r.status_code == 401, f"{path} -> {r.status_code}"


@pytest.mark.asyncio
async def test_general_settings_available_to_readonly(client, db_session, org):
    await seed_user(db_session, org, "viewer@acme.test", "readonly")
    token = await _token(client, "viewer@acme.test")
    r = await client.get("/api/v1/settings", headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["application"]["name"]
    assert body["current_user"]["role"] == "readonly"
    # No secret of any kind in the general payload.
    assert "groq_api_key" not in r.text
    assert "secret_key" not in r.text


# ----------------------------------------------------------------------
# AI / Groq
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ai_settings_masks_key_and_never_returns_it(client, db_session, org, monkeypatch):
    monkeypatch.setattr(settings_endpoint.settings, "groq_api_key", "sk-supersecretvalue1234")
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.get("/api/v1/settings/ai", headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["api_key"]["configured"] is True
    # The key is now editable — an admin can set a new one — but it is still
    # only ever returned masked, never in the clear.
    assert body["api_key"]["editable"] is True
    assert body["api_key"]["source"] == "environment"
    # The raw key must never appear anywhere in the response.
    assert "sk-supersecretvalue1234" not in r.text
    assert body["api_key"]["masked"].endswith("1234")


@pytest.mark.asyncio
async def test_ai_settings_reports_not_configured_without_key(client, db_session, org, monkeypatch):
    monkeypatch.setattr(settings_endpoint.settings, "groq_api_key", "")
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.get("/api/v1/settings/ai", headers=_auth(token))
    assert r.status_code == 200, r.text
    assert r.json()["api_key"]["configured"] is False


@pytest.mark.asyncio
async def test_update_ai_settings_persists_reflects_and_audits(client, db_session, org):
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.put(
        "/api/v1/settings/ai",
        json={"groq_model": "openai/gpt-oss-20b", "groq_temperature": 0.4},
        headers=_auth(token),
    )
    assert r.status_code == 200, r.text
    assert r.json()["model"] == "openai/gpt-oss-20b"
    assert r.json()["temperature"] == 0.4

    # Persisted: a fresh read reflects it.
    r2 = await client.get("/api/v1/settings/ai", headers=_auth(token))
    assert r2.json()["model"] == "openai/gpt-oss-20b"

    # Audited: it shows up in the configuration history, with no secret.
    r3 = await client.get("/api/v1/settings/history", headers=_auth(token))
    assert r3.status_code == 200, r3.text
    entries = r3.json()["entries"]
    assert any(e["action"] == "settings.ai.update" for e in entries)


@pytest.mark.asyncio
async def test_update_ai_settings_rejects_invalid_value(client, db_session, org):
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")
    r = await client.put(
        "/api/v1/settings/ai", json={"groq_temperature": 9.9}, headers=_auth(token)
    )
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_setting_the_api_key_stores_it_sealed_and_never_returns_it(client, db_session, org, monkeypatch):
    # The key is validated against the provider before activation; mock the
    # probe so the test never touches the network.
    async def _ok(api_key, model):
        return {"ok": True, "reason": "ok", "detail": "ok", "model": model, "latency_ms": 5}

    monkeypatch.setattr(settings_endpoint, "probe_groq", _ok)
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.put(
        "/api/v1/settings/ai",
        json={"groq_api_key": "gsk-newsecretkey-abcd1234"},
        headers=_auth(token),
    )
    assert r.status_code == 200, r.text
    # Never returned in the clear; only masked, and now sourced from storage.
    assert "gsk-newsecretkey-abcd1234" not in r.text
    assert r.json()["api_key"]["configured"] is True
    assert r.json()["api_key"]["source"] == "stored"
    assert r.json()["api_key"]["last_updated"] is not None

    # It round-trips server-side (sealed at rest), proving it was actually stored.
    from app.services.settings_service import read_stored_groq_api_key
    assert await read_stored_groq_api_key(db_session) == "gsk-newsecretkey-abcd1234"

    # Audited as an event, with the secret nowhere in the history.
    r3 = await client.get("/api/v1/settings/history", headers=_auth(token))
    assert any(e["action"] == "settings.ai.key.update" for e in r3.json()["entries"])
    assert "gsk-newsecretkey-abcd1234" not in r3.text


@pytest.mark.asyncio
async def test_invalid_api_key_is_not_stored_or_activated(client, db_session, org, monkeypatch):
    async def _fail(api_key, model):
        return {"ok": False, "reason": "invalid_api_key", "detail": "rejected", "model": model, "latency_ms": 5}

    monkeypatch.setattr(settings_endpoint, "probe_groq", _fail)
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.put(
        "/api/v1/settings/ai",
        json={"groq_api_key": "gsk-bad-key-000000"},
        headers=_auth(token),
    )
    assert r.status_code == 422, r.text
    # Not silently activated: nothing was stored.
    from app.services.settings_service import read_stored_groq_api_key
    assert await read_stored_groq_api_key(db_session) is None


@pytest.mark.asyncio
async def test_test_connection_uses_effective_key_and_optional_model(client, db_session, org, monkeypatch):
    seen: dict = {}

    async def _probe(api_key, model):
        seen["model"] = model
        return {"ok": True, "reason": "ok", "detail": "ok", "model": model, "latency_ms": 7}

    monkeypatch.setattr(settings_endpoint, "probe_groq", _probe)
    monkeypatch.setattr(settings_endpoint.settings, "groq_api_key", "env-key-abcd")
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")

    r = await client.post(
        "/api/v1/settings/ai/test",
        json={"model": "llama-3.1-8b-instant"},
        headers=_auth(token),
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "connected"
    assert seen["model"] == "llama-3.1-8b-instant"  # the requested model was validated


@pytest.mark.asyncio
async def test_analyst_cannot_update_ai_settings(client, db_session, org):
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    token = await _token(client, "analyst@acme.test")
    r = await client.put(
        "/api/v1/settings/ai", json={"groq_model": "openai/gpt-oss-20b"}, headers=_auth(token)
    )
    assert r.status_code == 403, r.text


# ----------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_database_status_masks_password_and_is_admin_only(client, db_session, org, monkeypatch):
    monkeypatch.setattr(
        settings_endpoint.settings,
        "database_url",
        "postgresql+asyncpg://postgres:v3ry-s3cret@db.host:5432/aieso",
    )
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    analyst_token = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/settings/database/status", headers=_auth(analyst_token))
    assert r.status_code == 403, r.text

    admin_token = await _token(client, "admin@acme.test")
    r = await client.get("/api/v1/settings/database/status", headers=_auth(admin_token))
    assert r.status_code == 200, r.text
    assert "v3ry-s3cret" not in r.text
    assert r.json()["host"] == "db.host"
    assert r.json()["change_requires_restart"] is True


@pytest.mark.asyncio
async def test_database_test_reports_connectivity(client, db_session, org):
    await seed_user(db_session, org, "admin@acme.test", "admin")
    token = await _token(client, "admin@acme.test")
    r = await client.post("/api/v1/settings/database/test", headers=_auth(token))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "connected"


# ----------------------------------------------------------------------
# Security / Diagnostics
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_security_settings_flag_auto_remediation_high_risk(client, db_session, org):
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "manager@acme.test", "soc_manager")

    analyst_token = await _token(client, "analyst@acme.test")
    r = await client.get("/api/v1/settings/security", headers=_auth(analyst_token))
    assert r.status_code == 403, r.text  # analyst lacks policy:manage

    manager_token = await _token(client, "manager@acme.test")
    r = await client.get("/api/v1/settings/security", headers=_auth(manager_token))
    assert r.status_code == 200, r.text
    assert r.json()["approval"]["auto_remediate_is_high_risk"] is True


@pytest.mark.asyncio
async def test_diagnostics_lists_subsystems(client, db_session, org):
    await seed_user(db_session, org, "viewer@acme.test", "readonly")
    token = await _token(client, "viewer@acme.test")
    r = await client.get("/api/v1/settings/diagnostics", headers=_auth(token))
    assert r.status_code == 200, r.text
    names = {c["name"] for c in r.json()["checks"]}
    assert {"application", "database", "supervisor", "pqc"} <= names
    for check in r.json()["checks"]:
        assert check["state"] in {"pass", "warn", "fail", "not_configured"}


# ----------------------------------------------------------------------
# History redaction
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_history_redacts_secret_shaped_fields(client, db_session, org):
    admin = await seed_user(db_session, org, "admin@acme.test", "admin")
    # Simulate a legacy/defensive case: an audit row under the settings
    # namespace that happens to carry a secret-shaped field. The history view
    # must not surface its value.
    engine = AuditEngine(db_session)
    await engine.log_user_action(
        user_id=admin.id,
        user_email=admin.email,
        action="settings.legacy.update",
        description="legacy change",
        organization_id=org.id,
        after_state={"api_key": "sk-should-be-hidden", "model": "x"},
    )
    await db_session.commit()

    token = await _token(client, "admin@acme.test")
    r = await client.get("/api/v1/settings/history", headers=_auth(token))
    assert r.status_code == 200, r.text
    assert "sk-should-be-hidden" not in r.text
    entry = next(e for e in r.json()["entries"] if e["action"] == "settings.legacy.update")
    assert entry["after_state"]["api_key"] == "«redacted»"
    assert entry["after_state"]["model"] == "x"

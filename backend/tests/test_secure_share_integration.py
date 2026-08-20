"""
Secure Share — dashboard metrics + Security Copilot integration.

The Copilot may *explain* real, safe share metadata; it can neither authorize
nor decrypt, and the data it receives never contains a key, secret, or share
code. Intent routing sends share questions to the share tool without hijacking
unrelated ones, and the metrics endpoint reports real counts.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.api.deps import CurrentUser
from app.database import get_db
from app.main import app
from app.models.secure_share import SecureFile, SecureShare, SecureShareEvent
from app.services.assistant.intent import route
from app.services.assistant.tools import SecurityToolbox
from tests.factories import PASSWORD, seed_org, seed_user


@pytest.mark.parametrize("q", [
    "show my secure shares",
    "who received my file",
    "why was my secure share blocked",
    "when does my share expire",
])
def test_share_questions_route_to_the_share_tool(q):
    intent = route(q)
    assert intent.name == "secure_share"
    assert intent.tool_calls == [("secure_share_summary", {})]


@pytest.mark.parametrize("q", ["show critical findings", "what needs approval", "recent scans"])
def test_unrelated_questions_are_not_hijacked(q):
    assert route(q).name != "secure_share"


async def _seed(db):
    org = await seed_org(db, "Acme", "acme")
    owner = await seed_user(db, org, "owner@acme.test", "analyst")
    now = datetime.now(timezone.utc)
    f = SecureFile(owner_user_id=owner.id, organization_id=org.id, original_filename="r.pdf",
                   content_type="application/pdf", size_bytes=10, classification="confidential", status="stored")
    db.add(f)
    await db.flush()
    db.add_all([
        SecureShare(secure_file_id=f.id, organization_id=org.id, created_by=owner.id,
                    recipient_email="bob@acme.test", share_reference="AAAA-BBBB-CCCC",
                    token_hash="hash-not-a-secret", status="active",
                    expires_at=now + timedelta(hours=1), max_downloads=1),
        SecureShareEvent(organization_id=org.id, event_type="denied", outcome="blocked",
                         detail="UNAUTHORIZED_RECIPIENT"),
    ])
    await db.flush()
    return org, owner, f


@pytest.mark.asyncio
async def test_the_copilot_tool_returns_safe_metadata_only(db_session):
    org, owner, _ = await _seed(db_session)
    current = CurrentUser(id=owner.id, organization_id=org.id, email=owner.email, role=owner.role)

    result = await SecurityToolbox(db_session, current).run("secure_share_summary")
    assert result.succeeded
    assert result.data["metrics"]["total_shares"] == 1
    assert result.data["metrics"]["active_shares"] == 1
    assert result.data["metrics"]["blocked_attempts"] == 1
    assert result.data["metrics"]["pqc_ready"] in (True, False)
    # The blocked attempt's reason is available so the Copilot can explain it.
    assert any(b["reason"] == "UNAUTHORIZED_RECIPIENT" for b in result.data["recent_blocked"])
    # No secret, key, or token anywhere in what the Copilot receives.
    blob = str(result.data)
    for forbidden in ("token_hash", "hash-not-a-secret", "secret_key", "private"):
        assert forbidden not in blob


# ----------------------------------------------------------------------
# Metrics endpoint
# ----------------------------------------------------------------------


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_metrics_endpoint_reports_real_counts(client, db_session):
    org, owner, _ = await _seed(db_session)
    await db_session.commit()
    r = await client.post("/api/v1/auth/login", json={"email": "owner@acme.test", "password": PASSWORD})
    token = r.json()["access_token"]
    m = await client.get("/api/v1/secure-share/metrics", headers={"Authorization": f"Bearer {token}"})
    assert m.status_code == 200, m.text
    assert m.json()["files_shared"] == 1
    assert m.json()["active_shares"] == 1
    assert m.json()["blocked_attempts"] == 1


@pytest.mark.asyncio
async def test_metrics_endpoint_requires_authentication(client):
    r = await client.get("/api/v1/secure-share/metrics")
    assert r.status_code == 401

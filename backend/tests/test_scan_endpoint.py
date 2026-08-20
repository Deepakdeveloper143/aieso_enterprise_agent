"""
The scan endpoint's failure semantics.

One guarantee matters more than the happy path here: **a crashed scanner must
never be reported as a clean scan.** `BaseAgent.run` returns whatever an agent
yielded before it failed, which would make `/scans/run` answer 201 with zero
findings — indistinguishable from a host that is genuinely clean. For a
security tool that is the worst possible ambiguity, so the dispatch is strict
and a failure surfaces as 502. These tests pin that.
"""
from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.supervisor import get_supervisor
from app.database import get_db
from app.main import app
from tests.factories import PASSWORD, seed_org, seed_user


class HealthyScanAgent(BaseAgent):
    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="misconfiguration",
            severity="high",
            title="Firewall disabled on the public profile",
            description="The Windows Firewall is off for the public network profile.",
            asset_path="HKLM\\...\\PublicProfile",
            confidence_score=0.95,
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class CrashingScanAgent(BaseAgent):
    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        # A real agent reads the host through Windows APIs / WMI / PowerShell;
        # those fail in open-ended ways. This stands in for any of them.
        raise RuntimeError("WMI query failed: the host is unreachable")
        yield  # pragma: no cover — makes this an async generator

    async def health_check(self) -> dict:
        return {"healthy": True}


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


def _register(agent: BaseAgent):
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(agent)
    return supervisor


@pytest.mark.asyncio
async def test_a_healthy_scan_persists_findings(client, analyst):
    _register(HealthyScanAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/run",
            json={"agent_type": "security", "scan_type": "quick"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        # A real finding went through the pipeline.
        assert body["findings_ingested"] >= 1
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_crashed_agent_is_a_502_not_a_clean_scan(client, analyst):
    """
    The assertion this whole file exists for. The request was valid; the thing
    it depended on failed — so 502, and never a 201 that reads as 'nothing
    wrong here'.
    """
    _register(CrashingScanAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/run",
            json={"agent_type": "security", "scan_type": "quick"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 502, r.text
        assert "no conclusion can be drawn" in r.json()["detail"]
        # The failure reason reaches the caller, not just the log.
        assert "unreachable" in r.json()["detail"]
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_an_unknown_agent_type_is_a_404(client, analyst):
    _register(HealthyScanAgent())  # only 'security' is registered
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.post(
            "/api/v1/scans/run",
            json={"agent_type": "nonexistent", "scan_type": "quick"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 404, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_run_a_scan(client, analyst, db_session):
    _register(HealthyScanAgent())
    try:
        org = analyst.organization_id
        # Reuse the org the analyst belongs to for a readonly peer.
        from app.models.organization import Organization
        from sqlalchemy import select

        org_row = (
            await db_session.execute(select(Organization).where(Organization.id == org))
        ).scalar_one()
        await seed_user(db_session, org_row, "readonly@acme.test", "readonly")

        token = await _token(client, "readonly@acme.test")
        r = await client.post(
            "/api/v1/scans/run",
            json={"agent_type": "security", "scan_type": "quick"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 403, r.text
    finally:
        get_supervisor()._registry.clear()

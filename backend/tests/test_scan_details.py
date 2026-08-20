"""
GET /api/v1/scans/{scan_id} — the real result of one scan.

The View action in the UI depends on this: it must return the *selected* scan's
real metadata, the agent that actually ran, and the findings that scan produced
(queried by scan_id, never the global table) — enforcing the org boundary so one
tenant can never read another's scan.
"""
from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.supervisor import get_supervisor
from app.database import get_db
from app.main import app
from tests.factories import PASSWORD, seed_org, seed_user


class TwoFindingAgent(BaseAgent):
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
        yield AgentFinding(
            finding_type="vulnerability",
            severity="critical",
            title="Unpatched remote code execution",
            description="A critical RCE affects an installed package.",
            asset_path="C:\\app\\pkg",
            confidence_score=0.9,
        )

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


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _register(agent: BaseAgent):
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(agent)
    return supervisor


async def _run_scan(client: AsyncClient, token: str) -> str:
    r = await client.post(
        "/api/v1/scans/run",
        json={"agent_type": "security", "scan_type": "quick"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 201, r.text
    return r.json()["scan_id"]


@pytest.mark.asyncio
async def test_scan_details_returns_the_selected_scans_real_result(client, db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    _register(TwoFindingAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        scan_id = await _run_scan(client, token)

        r = await client.get(
            f"/api/v1/scans/{scan_id}", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200, r.text
        d = r.json()

        # The exact selected scan.
        assert d["scan_id"] == scan_id
        assert d["status"] == "completed"
        assert d["agent_type"] == "security"
        assert d["requested_by"]["email"] == "analyst@acme.test"

        # Real stored severity counters.
        assert d["summary"]["critical"] == 1
        assert d["summary"]["high"] == 1
        assert d["summary"]["findings_count"] == 2

        # The single agent that actually ran, with its real outcome.
        assert len(d["agents"]) == 1
        assert d["agents"][0]["agent"] == "security"
        assert d["agents"][0]["status"] == "completed"
        assert d["agents"][0]["findings"] == 2

        # Findings are this scan's — titles match what the agent produced.
        titles = {f["title"] for f in d["findings"]}
        assert "Firewall disabled on the public profile" in titles
        assert "Unpatched remote code execution" in titles
        for f in d["findings"]:
            assert f["agent_type"] == "security"
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_scan_details_are_scoped_to_the_findings_of_that_scan(client, db_session):
    """Two scans must not bleed findings into each other's detail view."""
    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    _register(TwoFindingAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        first = await _run_scan(client, token)
        second = await _run_scan(client, token)
        assert first != second

        r1 = await client.get(f"/api/v1/scans/{first}", headers={"Authorization": f"Bearer {token}"})
        r2 = await client.get(f"/api/v1/scans/{second}", headers={"Authorization": f"Bearer {token}"})
        d1, d2 = r1.json(), r2.json()

        # The second scan re-detected the same host state: those are recurring
        # findings still attributed to the first scan, so the second scan's
        # detail links no *new* findings — never the first scan's rows.
        ids1 = {f["id"] for f in d1["findings"]}
        ids2 = {f["id"] for f in d2["findings"]}
        assert ids1.isdisjoint(ids2)
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_scan_in_another_org_is_a_404_not_a_leak(client, db_session):
    org_a = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org_a, "analyst@acme.test", "analyst")
    org_b = await seed_org(db_session, "Beta Inc", "beta")
    await seed_user(db_session, org_b, "intruder@beta.test", "analyst")
    _register(TwoFindingAgent())
    try:
        a_token = await _token(client, "analyst@acme.test")
        scan_id = await _run_scan(client, a_token)

        b_token = await _token(client, "intruder@beta.test")
        r = await client.get(
            f"/api/v1/scans/{scan_id}", headers={"Authorization": f"Bearer {b_token}"}
        )
        assert r.status_code == 404, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_a_missing_scan_is_a_404(client, db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    try:
        token = await _token(client, "analyst@acme.test")
        r = await client.get(
            f"/api/v1/scans/{uuid.uuid4()}", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 404, r.text
    finally:
        get_supervisor()._registry.clear()


@pytest.mark.asyncio
async def test_scan_details_require_authentication(client, db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    _register(TwoFindingAgent())
    try:
        token = await _token(client, "analyst@acme.test")
        scan_id = await _run_scan(client, token)
        r = await client.get(f"/api/v1/scans/{scan_id}")  # no auth header
        assert r.status_code == 401, r.text
    finally:
        get_supervisor()._registry.clear()

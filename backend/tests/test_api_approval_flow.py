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


class StubSecurityAgent(BaseAgent):
    """Deterministic stand-in so the API test does not depend on host state."""

    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="persistence",
            severity="critical",
            title="Accessibility binary hijacked via IFEO debugger: sethc.exe",
            description="An IFEO debugger grants SYSTEM shell access from the lock screen.",
            asset_path=r"HKLM\SOFTWARE\...\Image File Execution Options\sethc.exe",
            mitre_tactic="Persistence",
            mitre_technique="T1546.008",
            confidence_score=0.97,
            tags=["persistence", "accessibility_backdoor"],
        )
        yield AgentFinding(
            finding_type="misconfiguration",
            severity="low",
            title="Firewall profile 'Public' does not log blocked connections",
            description="Blocked-connection logging is disabled.",
            asset_path="Windows Firewall\\Public",
            confidence_score=1.0,
        )

    async def health_check(self) -> dict:
        return {"healthy": True, "agent_type": self.agent_type}


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    """
    An authenticated client acting as a SOC manager, which is the lowest role
    that can both run scans and approve critical remediation.
    """
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(StubSecurityAgent())

    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "manager@acme.test", "soc_manager")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        login = await ac.post(
            "/api/v1/auth/login",
            json={"email": "manager@acme.test", "password": PASSWORD},
        )
        assert login.status_code == 200, login.text
        ac.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
        yield ac

    app.dependency_overrides.clear()
    supervisor._registry.clear()


@pytest.mark.asyncio
async def test_scan_creates_only_a_pending_approval(client):
    """A scan must produce a decision to make, never an applied change."""
    response = await client.post(
        "/api/v1/scans/run",
        json={"agent_type": "security", "scan_type": "quick"},
    )
    assert response.status_code == 201, response.text
    body = response.json()

    assert body["findings_ingested"] == 2
    # Only the critical finding clears the default medium threshold.
    assert body["workflows_created"] == 1
    assert body["approvals_created"] == 1

    approvals = (await client.get("/api/v1/approvals")).json()
    assert approvals["total"] == 1
    assert approvals["approvals"][0]["status"] == "pending"
    assert approvals["approvals"][0]["title"].startswith("[CRITICAL]")


@pytest.mark.asyncio
async def test_approval_detail_includes_steps_and_rollback(client):
    await client.post(
        "/api/v1/scans/run",
        json={"scan_type": "quick"},
    )
    approvals = (await client.get("/api/v1/approvals")).json()
    approval_id = approvals["approvals"][0]["id"]

    detail = (await client.get(f"/api/v1/approvals/{approval_id}")).json()

    assert detail["finding"]["severity"] == "critical"
    assert detail["finding"]["mitre_technique"] == "T1546.008"
    assert detail["finding"]["risk_score"] > 80
    assert detail["recommendation"]["steps"], "an operator needs concrete steps to approve"
    assert detail["recommendation"]["rollback_plan"]


@pytest.mark.asyncio
async def test_approve_authorizes_but_does_not_execute(client):
    await client.post("/api/v1/scans/run", json={})
    approvals = (await client.get("/api/v1/approvals")).json()
    approval = approvals["approvals"][0]

    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/approve",
        json={"notes": "Confirmed backdoor"},
    )
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["approval"]["status"] == "approved"
    assert body["approved_at"] is not None
    # Approval records authorization; it must not advance into EXECUTE by itself.
    assert body["workflow_stage"] == "user_approval"


@pytest.mark.asyncio
async def test_approval_cannot_be_decided_twice(client):
    await client.post("/api/v1/scans/run", json={})
    approvals = (await client.get("/api/v1/approvals")).json()
    approval_id = approvals["approvals"][0]["id"]

    first = await client.post(
        f"/api/v1/approvals/{approval_id}/approve", json={}
    )
    assert first.status_code == 200

    second = await client.post(
        f"/api/v1/approvals/{approval_id}/approve", json={}
    )
    assert second.status_code == 409
    assert "already" in second.json()["detail"]


@pytest.mark.asyncio
async def test_reject_moves_workflow_to_terminal_state(client):
    await client.post("/api/v1/scans/run", json={})
    approvals = (await client.get("/api/v1/approvals")).json()
    approval_id = approvals["approvals"][0]["id"]

    response = await client.post(
        f"/api/v1/approvals/{approval_id}/reject",
        json={"reason": "Deployed intentionally by IT for kiosk access"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["approval"]["status"] == "rejected"
    assert response.json()["workflow_stage"] == "rejected"


@pytest.mark.asyncio
async def test_rejection_reason_is_required_to_be_substantive(client):
    await client.post("/api/v1/scans/run", json={})
    approvals = (await client.get("/api/v1/approvals")).json()
    approval_id = approvals["approvals"][0]["id"]

    response = await client.post(
        f"/api/v1/approvals/{approval_id}/reject",
        json={"reason": "no"},
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_rescanning_does_not_grow_the_approval_queue(client):
    """Continuous scanning must not flood the queue with the same decision."""
    for _ in range(3):
        await client.post("/api/v1/scans/run", json={})

    approvals = (await client.get("/api/v1/approvals")).json()
    assert approvals["total"] == 1

    scans = (await client.get("/api/v1/scans")).json()
    assert scans["total"] == 3
    assert all(s["status"] == "completed" for s in scans["scans"])
    assert scans["scans"][0]["critical_count"] == 1


@pytest.mark.asyncio
async def test_findings_are_queryable_after_a_scan(client):
    await client.post("/api/v1/scans/run", json={})

    all_findings = (await client.get("/api/v1/findings")).json()
    assert all_findings["total"] == 2

    critical = (await client.get("/api/v1/findings?severity=critical")).json()
    assert critical["total"] == 1
    assert critical["findings"][0]["remediation_status"] == "in_workflow"

    low = (await client.get(f"/api/v1/findings?severity=low")).json()
    # Below threshold, so it is recorded but never entered a workflow.
    assert low["findings"][0]["remediation_status"] == "open"


@pytest.mark.asyncio
async def test_unknown_agent_returns_404(client):
    response = await client.post(
        "/api/v1/scans/run",
        json={"agent_type": "does_not_exist"},
    )
    assert response.status_code == 404

from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.supervisor import get_supervisor
from app.database import get_db
from app.main import app
from app.models.workflow import ApprovalRequest
from tests.factories import PASSWORD, seed_org, seed_user


class StubAgent(BaseAgent):
    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="persistence",
            severity="critical",
            title="Accessibility binary hijacked via IFEO debugger",
            description="An IFEO debugger grants SYSTEM shell access from the lock screen.",
            asset_path=r"HKLM\...\Image File Execution Options\sethc.exe",
            mitre_technique="T1546.008",
            confidence_score=0.97,
            tags=["persistence", "accessibility_backdoor"],
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(StubAgent())

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()
    supervisor._registry.clear()


@pytest_asyncio.fixture
async def orgs(db_session):
    a = await seed_org(db_session, "Acme Corp", "acme")
    b = await seed_org(db_session, "Globex Inc", "globex")
    return a, b


@pytest_asyncio.fixture
async def users(db_session, orgs):
    org_a, org_b = orgs
    return {
        "readonly": await seed_user(db_session, org_a, "readonly@acme.test", "readonly"),
        "executive": await seed_user(db_session, org_a, "exec@acme.test", "executive"),
        "analyst": await seed_user(db_session, org_a, "analyst@acme.test", "analyst"),
        "manager": await seed_user(db_session, org_a, "manager@acme.test", "soc_manager"),
        "admin": await seed_user(db_session, org_a, "admin@acme.test", "admin"),
        "super": await seed_user(db_session, org_a, "root@acme.test", "super_admin"),
        "rival_analyst": await seed_user(db_session, org_b, "analyst@globex.test", "analyst"),
        "rival_manager": await seed_user(db_session, org_b, "manager@globex.test", "soc_manager"),
    }


async def headers_for(client: AsyncClient, email: str) -> dict:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def seed_approval(client: AsyncClient, email: str) -> dict:
    """Run a scan as `email` and return the resulting pending approval."""
    headers = await headers_for(client, email)
    run = await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)
    assert run.status_code == 201, run.text
    listed = await client.get("/api/v1/approvals", headers=headers)
    return listed.json()["approvals"][0]


# ----------------------------------------------------------------------
# Permission enforcement
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_readonly_cannot_run_a_scan(client, users):
    headers = await headers_for(client, "readonly@acme.test")
    response = await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)
    assert response.status_code == 403
    assert "scan:run" in response.json()["detail"]


@pytest.mark.asyncio
async def test_readonly_can_still_read_findings(client, users):
    headers = await headers_for(client, "readonly@acme.test")
    assert (await client.get("/api/v1/findings", headers=headers)).status_code == 200


@pytest.mark.asyncio
async def test_executive_cannot_decide_approvals(client, users):
    approval = await seed_approval(client, "analyst@acme.test")
    headers = await headers_for(client, "exec@acme.test")

    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/approve", json={}, headers=headers
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_analyst_cannot_suppress_without_permission_escalation(client, users):
    """Analysts do hold suppress rights — this pins the intended grant."""
    headers = await headers_for(client, "analyst@acme.test")
    await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)
    findings = (await client.get("/api/v1/findings", headers=headers)).json()["findings"]

    response = await client.patch(
        f"/api/v1/findings/{findings[0]['id']}/suppress",
        params={"reason": "Known-good internal tooling deployed by IT"},
        headers=headers,
    )
    assert response.status_code == 200

    readonly_headers = await headers_for(client, "readonly@acme.test")
    denied = await client.patch(
        f"/api/v1/findings/{findings[0]['id']}/suppress",
        params={"reason": "Attempting to hide a real detection"},
        headers=readonly_headers,
    )
    assert denied.status_code == 403


# ----------------------------------------------------------------------
# Risk-tiered approval authority (separation of duties)
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_analyst_cannot_approve_a_critical_remediation(client, users):
    approval = await seed_approval(client, "analyst@acme.test")
    assert approval["risk_level"] in ("critical", "high")

    headers = await headers_for(client, "analyst@acme.test")
    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/approve", json={}, headers=headers
    )
    assert response.status_code == 403
    assert "soc_manager" in response.json()["detail"]


@pytest.mark.asyncio
async def test_soc_manager_can_approve_a_critical_remediation(client, users):
    approval = await seed_approval(client, "analyst@acme.test")
    headers = await headers_for(client, "manager@acme.test")

    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/approve",
        json={"notes": "Verified as a genuine backdoor"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["approval"]["status"] == "approved"


@pytest.mark.asyncio
async def test_analyst_may_still_reject_a_critical_remediation(client, users):
    """Declining to act is always the safer choice, so rejection is not tiered."""
    approval = await seed_approval(client, "analyst@acme.test")
    headers = await headers_for(client, "analyst@acme.test")

    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/reject",
        json={"reason": "This is a deliberate kiosk accessibility configuration"},
        headers=headers,
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_can_decide_flag_reflects_the_callers_authority(client, users):
    approval = await seed_approval(client, "analyst@acme.test")

    analyst_view = (
        await client.get(
            f"/api/v1/approvals/{approval['id']}",
            headers=await headers_for(client, "analyst@acme.test"),
        )
    ).json()
    manager_view = (
        await client.get(
            f"/api/v1/approvals/{approval['id']}",
            headers=await headers_for(client, "manager@acme.test"),
        )
    ).json()

    assert analyst_view["can_decide"] is False
    assert manager_view["can_decide"] is True


@pytest.mark.asyncio
async def test_approver_identity_comes_from_the_token(client, users, db_session):
    """The approver must not be attributable to someone else by request body."""
    approval = await seed_approval(client, "analyst@acme.test")
    headers = await headers_for(client, "manager@acme.test")

    await client.post(
        f"/api/v1/approvals/{approval['id']}/approve",
        json={"notes": "ok", "decided_by": str(users["analyst"].id)},
        headers=headers,
    )

    record = (
        await db_session.execute(
            select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(approval["id"]))
        )
    ).scalar_one()
    assert record.decided_by == users["manager"].id


# ----------------------------------------------------------------------
# Multi-tenant isolation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_findings_are_scoped_to_the_callers_organization(client, users):
    await seed_approval(client, "analyst@acme.test")

    rival_headers = await headers_for(client, "analyst@globex.test")
    rival_findings = (await client.get("/api/v1/findings", headers=rival_headers)).json()
    assert rival_findings["total"] == 0, "another tenant's findings must not be visible"


@pytest.mark.asyncio
async def test_supplying_another_organization_id_is_rejected(client, users, orgs):
    """
    Regression: organization_id used to be a client-supplied query parameter,
    which let any authenticated user read any tenant's data.
    """
    org_a, _ = orgs
    rival_headers = await headers_for(client, "analyst@globex.test")

    response = await client.get(
        f"/api/v1/findings?organization_id={org_a.id}", headers=rival_headers
    )
    assert response.status_code == 403
    assert "do not have access" in response.json()["detail"]


@pytest.mark.asyncio
async def test_approval_queue_is_scoped_to_the_callers_organization(client, users):
    await seed_approval(client, "analyst@acme.test")

    rival_headers = await headers_for(client, "analyst@globex.test")
    rival_queue = (await client.get("/api/v1/approvals", headers=rival_headers)).json()
    assert rival_queue["total"] == 0


@pytest.mark.asyncio
async def test_another_tenant_cannot_read_an_approval_by_id(client, users):
    approval = await seed_approval(client, "analyst@acme.test")
    rival_headers = await headers_for(client, "analyst@globex.test")

    response = await client.get(f"/api/v1/approvals/{approval['id']}", headers=rival_headers)
    # 404 rather than 403 so the response does not confirm the id exists.
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_another_tenant_cannot_approve_a_foreign_remediation(client, users):
    """The highest-impact isolation case: authorizing changes on someone else's fleet."""
    approval = await seed_approval(client, "analyst@acme.test")
    rival_headers = await headers_for(client, "manager@globex.test")

    response = await client.post(
        f"/api/v1/approvals/{approval['id']}/approve", json={}, headers=rival_headers
    )
    assert response.status_code == 404

    # And it must remain undecided.
    owner_headers = await headers_for(client, "manager@acme.test")
    detail = (
        await client.get(f"/api/v1/approvals/{approval['id']}", headers=owner_headers)
    ).json()
    assert detail["status"] == "pending"


@pytest.mark.asyncio
async def test_another_tenant_cannot_read_a_finding_by_id(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)
    finding_id = (await client.get("/api/v1/findings", headers=headers)).json()["findings"][0]["id"]

    rival_headers = await headers_for(client, "analyst@globex.test")
    response = await client.get(f"/api/v1/findings/{finding_id}", headers=rival_headers)
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_scans_are_scoped_to_the_callers_organization(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)

    rival_headers = await headers_for(client, "analyst@globex.test")
    rival_scans = (await client.get("/api/v1/scans", headers=rival_headers)).json()
    assert rival_scans["total"] == 0


@pytest.mark.asyncio
async def test_super_admin_may_select_another_organization(client, users, orgs):
    """Cross-tenant support access is deliberate and limited to super admins."""
    await seed_approval(client, "analyst@acme.test")
    org_a, org_b = orgs

    # The super admin belongs to org A, so org A data is visible by default.
    super_headers = await headers_for(client, "root@acme.test")
    default_view = (await client.get("/api/v1/findings", headers=super_headers)).json()
    assert default_view["total"] > 0

    other_view = (
        await client.get(f"/api/v1/findings?organization_id={org_b.id}", headers=super_headers)
    ).json()
    assert other_view["total"] == 0


@pytest.mark.asyncio
async def test_scan_is_attributed_to_the_callers_organization(client, users, orgs, db_session):
    """A scan body cannot target another tenant, because scope comes from the token."""
    from app.models.scan import Scan

    org_a, _ = orgs
    rival_headers = await headers_for(client, "analyst@globex.test")
    await client.post(
        "/api/v1/scans/run",
        json={"scan_type": "quick", "organization_id": str(org_a.id)},
        headers=rival_headers,
    )

    scans = (await db_session.execute(select(Scan))).scalars().all()
    assert len(scans) == 1
    assert scans[0].organization_id != org_a.id

# ----------------------------------------------------------------------
# A failed scan must never read as a clean one
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_crashed_agent_fails_the_scan_instead_of_reporting_zero_findings(
    client, users
):
    """
    `BaseAgent.run` returns whatever an agent yielded before it raised, so this
    endpoint used to answer 201 with zero findings when the agent had crashed —
    indistinguishable from a scan that genuinely found nothing.

    For a security tool that is the worst possible ambiguity. The dispatch is
    strict and the failure surfaces as 502: the request was fine, the thing it
    depended on was not.
    """
    from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

    class ExplodingAgent(BaseAgent):
        agent_type = "security"
        version = "test"

        async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
            raise RuntimeError("WMI query failed on the endpoint")
            yield  # pragma: no cover — makes this an async generator

        async def health_check(self) -> dict:
            return {"healthy": True}

    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(ExplodingAgent())

    headers = await headers_for(client, "analyst@acme.test")
    response = await client.post(
        "/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers
    )

    assert response.status_code == 502
    assert "WMI query failed" in response.json()["detail"]
    assert "no conclusion can be drawn" in response.json()["detail"]

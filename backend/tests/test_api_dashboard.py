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
from app.services.analysis import AnalysisService
from app.services.finding_pipeline import FindingPipeline
from tests.factories import PASSWORD, seed_org, seed_user


class StubAgent(BaseAgent):
    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="persistence",
            severity="critical",
            title="IFEO debugger backdoor",
            description="An accessibility binary is hijacked.",
            asset_path=r"HKLM\...\sethc.exe",
            mitre_technique="T1546.008",
            confidence_score=0.97,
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
    return (
        await seed_org(db_session, "Acme Corp", "acme"),
        await seed_org(db_session, "Globex Inc", "globex"),
    )


@pytest_asyncio.fixture
async def users(db_session, orgs):
    org_a, org_b = orgs
    return {
        "analyst": await seed_user(db_session, org_a, "analyst@acme.test", "analyst"),
        "executive": await seed_user(db_session, org_a, "exec@acme.test", "executive"),
        "readonly": await seed_user(db_session, org_a, "readonly@acme.test", "readonly"),
        "rival": await seed_user(db_session, org_b, "analyst@globex.test", "analyst"),
    }


async def headers_for(client: AsyncClient, email: str) -> dict:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def make_finding(severity="high", title="A finding", asset="C:/a", **kw) -> AgentFinding:
    return AgentFinding(
        finding_type=kw.pop("finding_type", "persistence"),
        severity=severity,
        title=title,
        description="Detail.",
        asset_path=asset,
        **kw,
    )


async def ingest(db_session, org_id, findings, **kw):
    pipeline = FindingPipeline(db=db_session, analysis=AnalysisService(llm=None))
    return await pipeline.process(findings, organization_id=org_id, **kw)


# ----------------------------------------------------------------------
# Access control
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dashboards_require_authentication(client):
    for path in ("/api/v1/dashboard/executive", "/api/v1/dashboard/soc"):
        assert (await client.get(path)).status_code == 401


@pytest.mark.asyncio
async def test_executive_role_can_read_the_executive_dashboard(client, users):
    headers = await headers_for(client, "exec@acme.test")
    assert (await client.get("/api/v1/dashboard/executive", headers=headers)).status_code == 200


@pytest.mark.asyncio
async def test_readonly_role_cannot_read_the_executive_dashboard(client, users):
    """Readonly lacks report:read; the SOC view is still available to them."""
    headers = await headers_for(client, "readonly@acme.test")
    assert (await client.get("/api/v1/dashboard/executive", headers=headers)).status_code == 403
    assert (await client.get("/api/v1/dashboard/soc", headers=headers)).status_code == 200


# ----------------------------------------------------------------------
# Aggregation correctness — the reason this is a server-side endpoint
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_totals_are_not_limited_by_a_page_size(client, users, orgs, db_session):
    """
    The headline count must be the real count. Deriving it from a paginated
    list would silently under-report once the estate outgrows one page, which
    is exactly when an executive view starts being consulted.
    """
    org_a, _ = orgs
    await ingest(
        db_session,
        org_a.id,
        [make_finding("high", f"Finding {i}", f"C:/asset-{i}") for i in range(250)],
    )

    headers = await headers_for(client, "exec@acme.test")
    body = (await client.get("/api/v1/dashboard/executive", headers=headers)).json()

    assert body["posture"]["open_findings"] == 250
    assert body["findings_by_severity"]["high"] == 250

    # The findings list caps at 200; the dashboard must not inherit that cap.
    listed = (await client.get("/api/v1/findings?limit=200", headers=headers)).json()
    assert listed["total"] == 200
    assert body["posture"]["open_findings"] > listed["total"]


@pytest.mark.asyncio
async def test_severity_breakdown_includes_zeroes(client, users, orgs, db_session):
    """
    An omitted key makes "none of these" indistinguishable from "not measured",
    and makes the chart change shape between refreshes.
    """
    org_a, _ = orgs
    await ingest(db_session, org_a.id, [make_finding("high", "Only a high one")])

    headers = await headers_for(client, "exec@acme.test")
    body = (await client.get("/api/v1/dashboard/executive", headers=headers)).json()

    for severity in ("critical", "high", "medium", "low", "informational"):
        assert severity in body["findings_by_severity"]
    assert body["findings_by_severity"]["critical"] == 0
    assert body["findings_by_severity"]["high"] == 1


@pytest.mark.asyncio
async def test_closed_findings_leave_the_open_count(client, users, orgs, db_session):
    from sqlalchemy import select

    from app.models.finding import Finding

    org_a, _ = orgs
    await ingest(
        db_session,
        org_a.id,
        [make_finding("high", "One", "C:/1"), make_finding("high", "Two", "C:/2")],
    )

    finding = (await db_session.execute(select(Finding))).scalars().first()
    finding.remediation_status = "resolved"
    await db_session.flush()

    headers = await headers_for(client, "exec@acme.test")
    body = (await client.get("/api/v1/dashboard/executive", headers=headers)).json()

    assert body["posture"]["open_findings"] == 1
    assert body["findings_by_status"]["resolved"] == 1


@pytest.mark.asyncio
async def test_top_risks_are_ordered_by_risk_score(client, users, orgs, db_session):
    org_a, _ = orgs
    await ingest(
        db_session,
        org_a.id,
        [
            make_finding("low", "Low risk", "C:/low"),
            make_finding("critical", "Critical risk", "C:/crit"),
            make_finding("medium", "Medium risk", "C:/med"),
        ],
    )

    headers = await headers_for(client, "exec@acme.test")
    top = (await client.get("/api/v1/dashboard/executive", headers=headers)).json()["top_risks"]

    scores = [item["risk_score"] for item in top]
    assert scores == sorted(scores, reverse=True)
    assert top[0]["severity"] == "critical"


@pytest.mark.asyncio
async def test_empty_organization_returns_zeroes_not_errors(client, users):
    headers = await headers_for(client, "exec@acme.test")
    body = (await client.get("/api/v1/dashboard/executive", headers=headers)).json()

    assert body["posture"]["open_findings"] == 0
    assert body["posture"]["average_risk_score"] == 0.0
    assert body["top_risks"] == []
    assert body["coverage"]["last_scan_at"] is None


# ----------------------------------------------------------------------
# SOC view
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_soc_queue_reflects_pending_approvals(client, users, orgs, db_session):
    org_a, _ = orgs
    await ingest(
        db_session,
        org_a.id,
        [make_finding("critical", "Backdoor", "C:/a"), make_finding("high", "Autostart", "C:/b")],
    )

    headers = await headers_for(client, "analyst@acme.test")
    body = (await client.get("/api/v1/dashboard/soc", headers=headers)).json()

    assert body["queue"]["total_pending"] == 2
    assert body["queue"]["oldest_pending_hours"] is not None
    assert body["queue"]["oldest_pending_hours"] >= 0
    assert len(body["recent_findings"]) == 2


@pytest.mark.asyncio
async def test_soc_reports_agent_health(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    body = (await client.get("/api/v1/dashboard/soc", headers=headers)).json()

    assert body["activity"]["agents_registered"] == 1
    assert body["activity"]["agents_unhealthy"] == 0
    assert body["agents"][0]["agent_type"] == "security"


@pytest.mark.asyncio
async def test_soc_scan_history_after_a_run(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    assert (
        await client.post("/api/v1/scans/run", json={"scan_type": "quick"}, headers=headers)
    ).status_code == 201

    body = (await client.get("/api/v1/dashboard/soc", headers=headers)).json()
    assert len(body["recent_scans"]) == 1
    assert body["recent_scans"][0]["agent_type"] == "security"
    assert body["recent_scans"][0]["critical_count"] == 1


@pytest.mark.asyncio
async def test_no_pending_queue_reports_no_age(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    body = (await client.get("/api/v1/dashboard/soc", headers=headers)).json()

    assert body["queue"]["total_pending"] == 0
    assert body["queue"]["oldest_pending_hours"] is None


# ----------------------------------------------------------------------
# Tenant isolation
# ----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dashboards_are_scoped_to_the_callers_organization(client, users, orgs, db_session):
    org_a, _ = orgs
    await ingest(db_session, org_a.id, [make_finding("critical", "Acme only", "C:/a")])

    rival = await headers_for(client, "analyst@globex.test")
    executive = await headers_for(client, "exec@acme.test")

    rival_soc = (await client.get("/api/v1/dashboard/soc", headers=rival)).json()
    assert rival_soc["queue"]["total_pending"] == 0
    assert rival_soc["recent_findings"] == []

    owner = (await client.get("/api/v1/dashboard/executive", headers=executive)).json()
    assert owner["posture"]["open_findings"] == 1


@pytest.mark.asyncio
async def test_supplying_another_organization_id_is_rejected(client, users, orgs):
    org_a, _ = orgs
    rival = await headers_for(client, "analyst@globex.test")

    response = await client.get(
        f"/api/v1/dashboard/soc?organization_id={org_a.id}", headers=rival
    )
    assert response.status_code == 403

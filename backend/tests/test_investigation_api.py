"""
The investigation API, end to end.

The centrepiece is `test_the_ransomware_investigation_runs_end_to_end`: one
alert in, three agents dispatched on a dependency graph, findings correlated
and scored, an approval raised for the critical one, and a persisted timeline
showing how it got there. That is the product's core loop, and it is the test
that fails loudly if any part of the chain is quietly disconnected.
"""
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
from app.models.investigation import Investigation, InvestigationTask
from app.models.workflow import ApprovalRequest
from app.orchestration.engine import InvestigationEngine
from tests.factories import PASSWORD, seed_org, seed_user


class StubSecurityAgent(BaseAgent):
    agent_type = "security"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="ransomware",
            severity="critical",
            title="Shadow copies deleted by an unsigned binary",
            description="vssadmin delete shadows was invoked by an unsigned process.",
            asset_path=r"C:\Users\Public\enc.exe",
            mitre_technique="T1490",
            confidence_score=0.98,
            raw_data={"sha256": "abc123"},
            tags=["ransomware"],
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class StubNetworkAgent(BaseAgent):
    agent_type = "network"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="suspicious_connection",
            severity="high",
            title="Outbound beacon to a known ransomware C2",
            description="Regular outbound connections on a fixed interval.",
            # Same asset as the security agent's finding, so the two corroborate.
            asset_path=r"c:\users\public\ENC.EXE",
            mitre_technique="T1071",
            raw_data={"remote_address": "203.0.113.7"},
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class StubIntelAgent(BaseAgent):
    agent_type = "threat_intel"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="threat_intelligence",
            severity="high",
            title="203.0.113.7 attributed to an active ransomware campaign",
            description="Reputation feeds list this address as a live C2.",
            raw_data={"ip": "203.0.113.7"},
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class FailingIntelAgent(StubIntelAgent):
    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        raise RuntimeError("the reputation feed is unreachable")
        yield  # pragma: no cover — makes this an async generator


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def agents():
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(StubSecurityAgent())
    supervisor.register_agent(StubNetworkAgent())
    supervisor.register_agent(StubIntelAgent())
    yield supervisor
    supervisor._registry.clear()


@pytest_asyncio.fixture
async def users(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    rival = await seed_org(db_session, "Globex Inc", "globex")
    return {
        "org": org,
        "readonly": await seed_user(db_session, org, "readonly@acme.test", "readonly"),
        "analyst": await seed_user(db_session, org, "analyst@acme.test", "analyst"),
        "manager": await seed_user(db_session, org, "manager@acme.test", "soc_manager"),
        "rival": await seed_user(db_session, rival, "analyst@globex.test", "analyst"),
    }


async def headers_for(client: AsyncClient, email: str) -> dict:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def _create(client: AsyncClient, headers: dict, **overrides) -> dict:
    """Create an investigation without starting it in the background.

    `start=false` because the background runner opens its own session from the
    process-wide factory, which is not the test's transaction. The engine is
    then driven inline against the test session, exercising the same code path
    the runner would.
    """
    payload = {"investigation_type": "ransomware", "start": False, **overrides}
    response = await client.post("/api/v1/investigations", json=payload, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


# ======================================================================
# Planning
# ======================================================================

@pytest.mark.asyncio
async def test_the_playbook_catalogue_says_which_agents_each_type_runs(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    response = await client.get("/api/v1/investigations/playbooks", headers=headers)
    assert response.status_code == 200

    playbooks = {p["investigation_type"]: p for p in response.json()["playbooks"]}
    assert "ransomware" in playbooks
    # A caller can see exactly what a playbook will touch before starting one.
    assert set(playbooks["ransomware"]["agents"]) == {
        "security",
        "network",
        "threat_intel",
    }


@pytest.mark.asyncio
async def test_creating_an_investigation_persists_its_plan_before_anything_runs(
    client, users, db_session
):
    headers = await headers_for(client, "analyst@acme.test")
    body = await _create(client, headers)

    assert body["stage"] == "created"
    assert body["started"] is False
    assert [t["key"] for t in body["plan"]["tasks"]] == ["host", "network", "intel"]
    assert body["plan"]["levels"] == [["host", "network"], ["intel"]]

    rows = (
        await db_session.execute(
            select(InvestigationTask).where(
                InvestigationTask.investigation_id == uuid.UUID(body["id"])
            )
        )
    ).scalars().all()
    # A crash halfway through leaves a record of what was attempted rather
    # than nothing at all.
    assert {row.task_key for row in rows} == {"host", "network", "intel"}
    assert all(row.status == "pending" for row in rows)


@pytest.mark.asyncio
async def test_an_unknown_investigation_type_is_a_404(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    response = await client.post(
        "/api/v1/investigations",
        json={"investigation_type": "not-a-playbook", "start": False},
        headers=headers,
    )
    assert response.status_code == 404
    assert response.json()["error"] == "PLAN_UNKNOWN_TYPE"


@pytest.mark.asyncio
async def test_a_deployment_missing_a_required_agent_answers_501(client, users, agents):
    """
    Nobody can fix this from the client side, so it is not a 4xx. Reporting it
    as a bad request would send someone to check their payload.
    """
    agents._registry.pop("security", None)
    headers = await headers_for(client, "analyst@acme.test")
    response = await client.post(
        "/api/v1/investigations",
        json={"investigation_type": "ransomware", "start": False},
        headers=headers,
    )
    assert response.status_code == 501
    assert response.json()["error"] == "PLAN_AGENT_UNAVAILABLE"


# ======================================================================
# The core loop
# ======================================================================

@pytest.mark.asyncio
async def test_the_ransomware_investigation_runs_end_to_end(client, users, db_session):
    """
    One alert in; three agents on a dependency graph; correlated, scored,
    explained, and an approval raised for the critical finding.

    This is the product's core loop. Every assertion below is a link in it, and
    a break anywhere shows up here rather than in production.
    """
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers, title="Ransomware on FINANCE-01")

    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    await InvestigationEngine(db_session).run(investigation)

    detail = await client.get(f"/api/v1/investigations/{created['id']}", headers=headers)
    assert detail.status_code == 200
    body = detail.json()

    # --- reached the end of the state machine
    assert body["stage"] == "completed"
    assert body["is_terminal"] is True

    # --- every planned agent ran, in dependency order
    tasks = {task["task_key"]: task for task in body["tasks"]}
    assert set(tasks) == {"host", "network", "intel"}
    assert all(task["status"] == "succeeded" for task in tasks.values())
    assert tasks["intel"]["depends_on"] == ["host", "network"]

    # --- findings were aggregated
    assert body["findings_total"] == 3
    assert body["highest_severity"] == "critical"
    assert body["risk_score"] > 0

    # --- and correlated: the host and network agents named the same binary,
    #     in different cases, and that is the strongest signal available here
    assert body["correlation_count"] >= 1

    # --- explained, with the provenance of the prose stated
    assert body["explanation"]
    assert "explanation_ai_generated" in body

    # --- recommendations derive from findings, not from a model
    assert body["recommendations"]

    # --- findings reached the existing pipeline, which raised an approval for
    #     the critical one. Nothing is applied to the endpoint without it.
    assert body["scan_id"] is not None
    # Read from the pipeline's named counters. An earlier version used a
    # `getattr` default that silently resolved to zero, so a live run reported
    # "no approvals raised" while the queue was filling up.
    assert body["findings_persisted"] > 0
    assert body["approvals_raised"] > 0
    approvals = (
        await db_session.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.organization_id == users["org"].id
            )
        )
    ).scalars().all()
    assert approvals, "the critical finding should have opened an approval request"

    # --- and the route it took is persisted, not inferred
    stages = [entry["to_stage"] for entry in body["timeline"]]
    assert stages == [
        "created",
        "planning",
        "queued",
        "investigating",
        "correlating",
        "assessing_risk",
        "explaining",
        "recommending",
        "completed",
    ]


@pytest.mark.asyncio
async def test_an_optional_agent_failing_degrades_but_does_not_stop_the_run(
    client, users, db_session, agents
):
    """
    A feed outage must not abandon a ransomware investigation — and must not be
    reported as a clean result either.
    """
    agents._registry.pop("threat_intel", None)
    agents.register_agent(FailingIntelAgent())

    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)
    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    await InvestigationEngine(db_session).run(investigation)

    body = (
        await client.get(f"/api/v1/investigations/{created['id']}", headers=headers)
    ).json()

    assert body["stage"] == "completed"
    assert body["findings_total"] == 2
    tasks = {task["task_key"]: task for task in body["tasks"]}
    assert tasks["intel"]["status"] == "failed"
    assert "unreachable" in tasks["intel"]["error"]
    # The two that could run still did.
    assert tasks["host"]["status"] == "succeeded"
    assert tasks["network"]["status"] == "succeeded"


@pytest.mark.asyncio
async def test_a_required_agent_failing_is_reported_as_an_incomplete_look(
    client, users, db_session, agents
):
    """
    The failure mode this whole layer exists to prevent: a clean-looking result
    from a scan that did not happen.
    """
    class FailingSecurityAgent(StubSecurityAgent):
        async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
            raise RuntimeError("the endpoint is unreachable")
            yield  # pragma: no cover

    agents._registry.pop("security", None)
    agents.register_agent(FailingSecurityAgent())

    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)
    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    await InvestigationEngine(db_session).run(investigation)

    body = (
        await client.get(f"/api/v1/investigations/{created['id']}", headers=headers)
    ).json()

    assert body["stage"] == "completed"
    actions = [item["action"] for item in body["recommendations"]]
    assert any("Re-run" in action for action in actions), (
        "an incomplete investigation must say so rather than read as clean"
    )
    # The Re-run recommendation above is the structured, deterministic signal
    # and holds in every run. The explanation prose is the deterministic
    # summary only when the model did not rewrite it — when Groq is reachable
    # it produces its own narrative, which surfaces the gap in its own words.
    # Asserting the exact phrase unconditionally would make this test fail
    # precisely when the LLM is working.
    if not body["explanation_ai_generated"]:
        assert "not examined" in (body["explanation"] or "")


# ======================================================================
# Control
# ======================================================================

@pytest.mark.asyncio
async def test_cancelling_preserves_what_was_already_found(client, users, db_session):
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)

    response = await client.post(
        f"/api/v1/investigations/{created['id']}/cancel",
        json={"reason": "Superseded by the incident bridge."},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json()["stage"] == "cancelled"
    assert response.json()["cancelled_reason"] == "Superseded by the incident bridge."

    tasks = (
        await db_session.execute(
            select(InvestigationTask).where(
                InvestigationTask.investigation_id == uuid.UUID(created["id"])
            )
        )
    ).scalars().all()
    assert all(task.status == "cancelled" for task in tasks)


@pytest.mark.asyncio
async def test_a_cancelled_investigation_cannot_be_cancelled_again(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)
    await client.post(
        f"/api/v1/investigations/{created['id']}/cancel",
        json={"reason": "Done."},
        headers=headers,
    )
    again = await client.post(
        f"/api/v1/investigations/{created['id']}/cancel",
        json={"reason": "Again."},
        headers=headers,
    )
    assert again.status_code == 409


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_escalate(client, users):
    """
    Escalation says a human owns this now — the same class of decision as
    approving remediation, so it needs `approval:decide`. An analyst holds
    that; a read-only account does not.
    """
    headers = await headers_for(client, "readonly@acme.test")
    analyst = await headers_for(client, "analyst@acme.test")
    created = await _create(client, analyst)

    response = await client.post(
        f"/api/v1/investigations/{created['id']}/escalate",
        json={"reason": "Needs the incident response retainer."},
        headers=headers,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_a_manager_can_escalate(client, users):
    analyst = await headers_for(client, "analyst@acme.test")
    created = await _create(client, analyst)

    manager = await headers_for(client, "manager@acme.test")
    response = await client.post(
        f"/api/v1/investigations/{created['id']}/escalate",
        json={"reason": "Needs the incident response retainer."},
        headers=manager,
    )
    assert response.status_code == 200
    assert response.json()["stage"] == "escalated"


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_start_an_investigation(client, users):
    headers = await headers_for(client, "readonly@acme.test")
    response = await client.post(
        "/api/v1/investigations",
        json={"investigation_type": "ransomware", "start": False},
        headers=headers,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_another_organizations_investigation_is_not_found(client, users):
    acme = await headers_for(client, "analyst@acme.test")
    created = await _create(client, acme)

    globex = await headers_for(client, "analyst@globex.test")
    response = await client.get(
        f"/api/v1/investigations/{created['id']}", headers=globex
    )
    # 404 rather than 403 — answering "forbidden" would confirm that some
    # other tenant holds that id.
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_listing_is_scoped_to_the_callers_organization(client, users):
    acme = await headers_for(client, "analyst@acme.test")
    await _create(client, acme)

    globex = await headers_for(client, "analyst@globex.test")
    listed = await client.get("/api/v1/investigations", headers=globex)
    assert listed.json()["count"] == 0


@pytest.mark.asyncio
async def test_stats_count_active_investigations(client, users):
    headers = await headers_for(client, "analyst@acme.test")
    await _create(client, headers)

    stats = await client.get("/api/v1/investigations/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["total"] == 1
    assert stats.json()["active"] == 1


@pytest.mark.asyncio
async def test_a_completed_investigation_cannot_be_re_run(client, users, db_session):
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)
    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    await InvestigationEngine(db_session).run(investigation)

    response = await client.post(
        f"/api/v1/investigations/{created['id']}/run", headers=headers
    )
    assert response.status_code == 409


# ======================================================================
# Recovery
# ======================================================================

@pytest.mark.asyncio
async def test_an_investigation_orphaned_by_a_restart_is_marked_failed(
    client, users, db_session
):
    """
    A row in a running stage with no scheduler in this process is not running
    anywhere. Left alone it reads on every dashboard as work in progress, which
    is why nobody notices the restart.
    """
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)

    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    investigation.stage = "investigating"
    await db_session.flush()

    engine = InvestigationEngine(db_session)
    recovered = await engine.recover_orphaned(users["org"].id)
    assert recovered == 1

    await db_session.refresh(investigation)
    assert investigation.stage == "failed"
    assert "restarted" in investigation.error

# ======================================================================
# Cancellation across instances
# ======================================================================

@pytest.mark.asyncio
async def test_cancelling_records_a_durable_request(client, users, db_session):
    """
    The scheduler is an object in one process. A cancel that lands on another
    instance can reach it no other way, so the request is written to the row
    and committed before any local state is touched.
    """
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)

    await client.post(
        f"/api/v1/investigations/{created['id']}/cancel",
        json={"reason": "Superseded."},
        headers=headers,
    )

    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    await db_session.refresh(investigation)
    assert investigation.cancel_requested is True
    assert investigation.cancel_requested_at is not None


@pytest.mark.asyncio
async def test_a_run_refuses_to_start_when_cancellation_is_already_pending(
    client, users, db_session
):
    """
    Requested between creation and launch. Starting agents now would dispatch
    work someone has already asked to stop.
    """
    headers = await headers_for(client, "analyst@acme.test")
    created = await _create(client, headers)

    investigation = await db_session.get(Investigation, uuid.UUID(created["id"]))
    # Simulates the flag being set by a *different* instance: the row says
    # cancel, this process never saw the request.
    investigation.cancel_requested = True
    await db_session.flush()

    await InvestigationEngine(db_session).run(investigation)

    assert investigation.stage == "cancelled"
    # No agent ran.
    tasks = (
        await db_session.execute(
            select(InvestigationTask).where(
                InvestigationTask.investigation_id == investigation.id
            )
        )
    ).scalars().all()
    assert all(task.status in {"pending", "cancelled"} for task in tasks)
    assert investigation.findings_total == 0

"""
The Security Assistant as an interface to investigations.

The spec's architecture is `User → Assistant → PromptPurify → Supervisor →
Workflow Engine`, and the constraint that goes with it is that the chatbot is
an *interface* to workflows, not the engine and never an executor.

These tests pin the boundary: the assistant can plan an investigation, and it
cannot start one, choose which agents run, or reach anything that changes an
endpoint.
"""
from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.api.deps import CurrentUser
from app.core.base_agent import AgentFinding, BaseAgent
from app.core.supervisor import get_supervisor
from app.models.investigation import Investigation
from app.services.assistant import intent as intent_router
from app.services.assistant.tools import SecurityToolbox, ToolDenied
from tests.factories import seed_org, seed_user


def _current(user, organization) -> CurrentUser:
    return CurrentUser(
        id=user.id,
        organization_id=organization.id,
        email=user.email,
        role=user.role,
    )


@pytest_asyncio.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


class _Stub(BaseAgent):
    version = "test"

    async def execute(self, task) -> AsyncIterator[AgentFinding]:
        return
        yield  # pragma: no cover — makes this an async generator

    async def health_check(self) -> dict:
        return {"healthy": True}


@pytest.fixture
def supervisor():
    instance = get_supervisor()
    instance._registry.clear()
    yield instance
    instance._registry.clear()


@pytest.fixture
def agents_registered(supervisor):
    """
    The agents every playbook here needs.

    Registered because `build_plan` prunes against what is actually available —
    an empty registry is itself a tested condition, not the default one.
    """
    for agent_type in ("security", "network", "threat_intel", "compliance", "quantum",
                       "knowledge", "github"):
        stub = type(f"{agent_type.title()}Stub", (_Stub,), {"agent_type": agent_type})
        supervisor.register_agent(stub())
    return supervisor


# ======================================================================
# Routing — decided in Python, not by the model
# ======================================================================

@pytest.mark.parametrize(
    "message,expected",
    [
        ("Investigate this ransomware alert", "ransomware"),
        ("look into the suspicious beacon traffic", "network_intrusion"),
        ("can you triage our github repo secrets", "supply_chain"),
        ("investigate our quantum readiness", "crypto_posture"),
        # No incident keyword: the broadest read-only sweep, rather than a
        # guess that would frame the result as something it is not.
        ("please investigate FINANCE-01", "endpoint_health"),
    ],
)
def test_the_playbook_is_chosen_by_keyword_not_by_a_model(message, expected):
    intent = intent_router.route(message)
    assert intent.name == "investigation_request"
    assert intent.tool_calls == [
        ("propose_investigation", {"investigation_type": expected})
    ]


def test_word_boundaries_stop_substring_false_positives():
    """
    `c2` inside `abc2def` is not command-and-control. An earlier version lost
    its \\b anchors to a shell heredoc and matched anything.
    """
    assert intent_router.route("abc2def is a filename").name != "investigation_request"


def test_asking_to_remediate_is_still_refused_not_investigated():
    """
    "Investigate" is a request to look. "Quarantine" is a request to change the
    system, and no phrasing turns one into the other.
    """
    assert intent_router.wants_action("quarantine that file") is True
    assert intent_router.route("quarantine that file").name != "investigation_request"


def test_investigating_is_not_treated_as_an_action_request():
    for message in (
        "Investigate this ransomware alert",
        "look into the beacon traffic",
    ):
        assert intent_router.wants_action(message) is False


# ======================================================================
# The tool
# ======================================================================

@pytest.mark.asyncio
async def test_the_assistant_plans_an_investigation_without_starting_it(
    db_session, org, agents_registered
):
    """
    The boundary that matters. A sentence can produce a *plan*; putting agents
    on the estate stays an explicit act by a person.
    """
    analyst = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    toolbox = SecurityToolbox(db_session, _current(analyst, org))

    result = await toolbox.run("propose_investigation", investigation_type="ransomware")

    assert result.succeeded
    assert result.data["started"] is False
    assert result.data["stage"] == "created"
    assert sorted(result.data["agents"]) == ["network", "security", "threat_intel"]

    row = await db_session.get(Investigation, uuid.UUID(result.data["investigation_id"]))
    assert row is not None
    # Persisted, but nothing ran: no scan, no findings, no approvals.
    assert row.stage == "created"
    assert row.scan_id is None
    assert row.findings_total == 0


@pytest.mark.asyncio
async def test_the_planned_investigation_belongs_to_the_callers_organization(
    db_session, org, agents_registered
):
    """
    Scope comes from the authenticated token, never from an argument, so a
    crafted question cannot widen it.
    """
    rival = await seed_org(db_session, "Globex Inc", "globex")
    analyst = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    toolbox = SecurityToolbox(db_session, _current(analyst, org))

    await toolbox.run("propose_investigation", investigation_type="endpoint_health")

    rows = (
        await db_session.execute(
            select(Investigation).where(Investigation.organization_id == rival.id)
        )
    ).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_a_readonly_user_cannot_plan_an_investigation(db_session, org):
    """
    Planning is the first half of asking the estate to be scanned, so it needs
    the same authority as the second half.
    """
    readonly = await seed_user(db_session, org, "readonly@acme.test", "readonly")
    toolbox = SecurityToolbox(db_session, _current(readonly, org))

    with pytest.raises(ToolDenied):
        await toolbox.run("propose_investigation", investigation_type="ransomware")


@pytest.mark.asyncio
async def test_the_tool_is_absent_from_a_readonly_users_toolbox(db_session, org):
    readonly = await seed_user(db_session, org, "readonly@acme.test", "readonly")
    toolbox = SecurityToolbox(db_session, _current(readonly, org))
    assert "propose_investigation" not in {spec.name for spec in toolbox.available()}


@pytest.mark.asyncio
async def test_a_deployment_without_the_agents_answers_rather_than_raising(
    db_session, org, supervisor
):
    """
    "This server cannot do that" is a real answer to give a user, not an error
    to swallow.
    """
    supervisor._registry.clear()
    analyst = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    toolbox = SecurityToolbox(db_session, _current(analyst, org))

    result = await toolbox.run("propose_investigation", investigation_type="ransomware")

    assert result.succeeded is False
    assert "agent" in result.error.lower()


@pytest.mark.asyncio
async def test_no_tool_can_start_or_execute_anything(db_session, org):
    """
    The whole toolbox surface, asserted. Exactly one tool writes, and what it
    writes is a plan.
    """
    admin = await seed_user(db_session, org, "admin@acme.test", "super_admin")
    toolbox = SecurityToolbox(db_session, _current(admin, org))
    names = {spec.name for spec in toolbox.available()}

    forbidden = {"run", "execute", "approve", "remediate", "delete", "isolate", "sql"}
    for name in names:
        assert not any(word in name for word in forbidden), name

    assert "propose_investigation" in names

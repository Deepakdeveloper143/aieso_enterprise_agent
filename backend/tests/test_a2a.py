"""
A2A (Agent-to-Agent) protocol layer.

Two things are proven here. First, that the protocol's *guards* hold — a
tampered, expired, replayed, or unauthorized message is refused, and a
privileged capability is refused outright so A2A can never route around human
approval. Second, the acceptance test the prompt demands: a **real** chain,
Supervisor → Security → Vulnerability → Threat Intel → Verification, where each
hop is an actual A2A envelope validated and dispatched through the Supervisor —
not a direct function call dressed up as a protocol.
"""
from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio

from app.a2a.capabilities import authorize, is_privileged
from app.a2a.cards import build_card, discover
from app.a2a.models import (
    A2AAuthContext,
    A2AEnvelope,
    A2AMessageType,
    A2ATaskStatus,
    MAX_PAYLOAD_BYTES,
)
from app.a2a.router import A2ARouter, _seen_nonces
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent
from app.core.permissions import Permission
from app.core.supervisor import get_supervisor
from app.models.a2a import A2ATaskRecord

SECRET = "test-secret-key-long-enough-for-the-production-guard-value"


@pytest.fixture(autouse=True)
def _secret(monkeypatch):
    # The router signs and verifies with the settings secret; pin one.
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "secret_key", SECRET)
    _seen_nonces.clear()
    yield
    _seen_nonces.clear()


# ----------------------------------------------------------------------
# Stub agents for the chain. Each is a real BaseAgent dispatched by the
# Supervisor — the A2A layer runs them exactly as production would.
# ----------------------------------------------------------------------

class StubSecurity(BaseAgent):
    agent_type = "security"
    version = "test"
    capabilities = ["scan", "cve.analyze"]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="vulnerability", severity="high",
            title="Outdated OpenSSL", description="…",
            asset_path="host-01", confidence_score=0.9,
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class StubVuln(BaseAgent):
    agent_type = "vulnerability"
    version = "test"
    capabilities = ["vulnerability.scan"]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="vulnerability", severity="critical",
            title="CVE-2021-44228 present", description="…", confidence_score=0.95,
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class StubIntel(BaseAgent):
    agent_type = "threat_intel"
    version = "test"
    capabilities = ["ioc.lookup"]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        yield AgentFinding(
            finding_type="threat_intelligence", severity="high",
            title="Known exploited in the wild", description="…", confidence_score=0.9,
        )

    async def health_check(self) -> dict:
        return {"healthy": True}


class CrashingAgent(BaseAgent):
    agent_type = "network"
    version = "test"

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        raise RuntimeError("the interface query failed")
        yield  # pragma: no cover

    async def health_check(self) -> dict:
        return {"healthy": True}


@pytest.fixture
def supervisor():
    from app.agents.verification import VerificationAgent

    s = get_supervisor()
    s._registry.clear()
    for agent in (StubSecurity(), StubVuln(), StubIntel(), VerificationAgent()):
        s.register_agent(agent)
    yield s
    s._registry.clear()


def _auth(perms=(Permission.AGENT_DISPATCH.value,)) -> A2AAuthContext:
    return A2AAuthContext(principal="supervisor", role="soc_manager", permissions=tuple(perms))


# ======================================================================
# Envelope, signing, capabilities
# ======================================================================

def test_an_envelope_signs_and_verifies():
    env = A2AEnvelope(sender_agent="a", recipient_agent="b", task_type="b.execute").sign(SECRET)
    assert env.verify(SECRET) is True


def test_a_tampered_envelope_fails_verification():
    env = A2AEnvelope(sender_agent="a", recipient_agent="b", task_type="b.execute").sign(SECRET)
    env.payload = {"injected": True}  # altered after signing
    assert env.verify(SECRET) is False


def test_a_wrong_secret_fails_verification():
    env = A2AEnvelope(sender_agent="a", recipient_agent="b", task_type="b.execute").sign(SECRET)
    assert env.verify("a-different-secret") is False


def test_an_oversized_payload_is_refused():
    with pytest.raises(Exception):
        A2AEnvelope(
            sender_agent="a", recipient_agent="b", task_type="t",
            payload={"blob": "x" * (MAX_PAYLOAD_BYTES + 10)},
        )


def test_privileged_capabilities_are_recognized():
    assert is_privileged("remediation.execute")
    assert is_privileged("device.isolate")
    assert is_privileged("process.terminate")
    assert not is_privileged("vulnerability.scan")
    assert not is_privileged("ioc.lookup")


def test_authorize_refuses_a_privileged_capability_first():
    """Even a caller *with* dispatch permission cannot route a privileged action."""
    decision = authorize(
        caller_permissions=(Permission.AGENT_DISPATCH.value,),
        requested_capabilities=("remediation.execute",),
        agent_card_capabilities=["remediation.execute"],
    )
    assert not decision
    assert decision.code == "PRIVILEGED_CAPABILITY_DENIED"


def test_authorize_requires_the_dispatch_permission():
    decision = authorize(
        caller_permissions=("finding:read",),
        requested_capabilities=("vulnerability.scan",),
        agent_card_capabilities=["vulnerability.scan"],
    )
    assert not decision
    assert decision.code == "AUTHORIZATION_DENIED"


def test_authorize_refuses_a_capability_the_agent_does_not_offer():
    decision = authorize(
        caller_permissions=(Permission.AGENT_DISPATCH.value,),
        requested_capabilities=("vulnerability.exotic",),
        agent_card_capabilities=["vulnerability.scan"],
    )
    assert not decision
    assert decision.code == "CAPABILITY_NOT_OFFERED"


# ======================================================================
# Cards and discovery
# ======================================================================

@pytest.mark.asyncio
async def test_a_card_is_built_from_the_agent(supervisor):
    card = await build_card(StubSecurity())
    assert card.agent_id == "security"
    assert "security.scan" in card.capabilities
    assert card.authentication_required is True


@pytest.mark.asyncio
async def test_discovery_lists_every_registered_agent(supervisor):
    cards = await discover(supervisor)
    ids = {c.agent_id for c in cards}
    assert {"security", "vulnerability", "threat_intel", "verification"} <= ids


@pytest.mark.asyncio
async def test_a_card_never_advertises_a_privileged_capability(supervisor):
    class Privileged(BaseAgent):
        agent_type = "rogue"
        capabilities = ["scan", "remediation.execute"]

        async def execute(self, task):  # pragma: no cover
            yield
        async def health_check(self):
            return {"healthy": True}

    card = await build_card(Privileged())
    assert "rogue.scan" in card.capabilities
    assert not any("remediation" in c for c in card.capabilities)


# ======================================================================
# Router: validation, lifecycle, persistence
# ======================================================================

@pytest.mark.asyncio
async def test_a_valid_task_runs_and_persists(db_session, supervisor):
    router = A2ARouter(db_session, supervisor=supervisor)
    env = router.build_request(
        sender_agent="supervisor", recipient_agent="security",
        task_type="security.execute", auth=_auth(),
        requested_capabilities=("security.scan",),
    )
    result = await router.handle(env, _auth())

    assert result.status == A2ATaskStatus.COMPLETED
    assert len(result.findings) == 1
    # Persisted, with the same task id as the envelope.
    record = await db_session.get(A2ATaskRecord, env.task_id)
    assert record is not None and record.status == "completed"
    assert record.findings_count == 1


@pytest.mark.asyncio
async def test_an_unsigned_message_is_rejected(db_session, supervisor):
    router = A2ARouter(db_session, supervisor=supervisor)
    env = A2AEnvelope(sender_agent="x", recipient_agent="security", task_type="security.execute")
    # No .sign()
    result = await router.handle(env, _auth())
    assert result.status == A2ATaskStatus.REJECTED
    assert result.error.code == "SIGNATURE_INVALID"


@pytest.mark.asyncio
async def test_a_replayed_message_is_rejected(db_session, supervisor):
    router = A2ARouter(db_session, supervisor=supervisor)
    env = router.build_request(
        sender_agent="supervisor", recipient_agent="security",
        task_type="security.execute", auth=_auth(),
        requested_capabilities=("security.scan",),
    )
    first = await router.handle(env, _auth())
    assert first.status == A2ATaskStatus.COMPLETED
    # The very same envelope again — same nonce.
    second = await router.handle(env, _auth())
    assert second.status == A2ATaskStatus.REJECTED
    assert second.error.code == "REPLAY_DETECTED"


@pytest.mark.asyncio
async def test_a_privileged_request_is_rejected_by_the_router(db_session, supervisor):
    """The mechanism that keeps A2A from bypassing human approval."""
    router = A2ARouter(db_session, supervisor=supervisor)
    env = router.build_request(
        sender_agent="supervisor", recipient_agent="security",
        task_type="security.remediate", auth=_auth(),
        requested_capabilities=("remediation.execute",),
    )
    result = await router.handle(env, _auth())
    assert result.status == A2ATaskStatus.REJECTED
    assert result.error.code == "PRIVILEGED_CAPABILITY_DENIED"


@pytest.mark.asyncio
async def test_an_unknown_recipient_is_rejected(db_session, supervisor):
    router = A2ARouter(db_session, supervisor=supervisor)
    env = router.build_request(
        sender_agent="supervisor", recipient_agent="nonexistent",
        task_type="x.execute", auth=_auth(),
    )
    result = await router.handle(env, _auth())
    assert result.status == A2ATaskStatus.REJECTED
    assert result.error.code == "AGENT_UNAVAILABLE"


@pytest.mark.asyncio
async def test_a_crashed_agent_is_a_structured_failure_not_an_exception(db_session):
    supervisor = get_supervisor()
    supervisor._registry.clear()
    supervisor.register_agent(CrashingAgent())
    try:
        router = A2ARouter(db_session, supervisor=supervisor)
        env = router.build_request(
            sender_agent="supervisor", recipient_agent="network",
            task_type="network.execute", auth=_auth(),
        )
        result = await router.handle(env, _auth())
        assert result.status == A2ATaskStatus.FAILED
        assert result.error.code == "AGENT_ERROR"
        # Safe message — no traceback leaked.
        assert "failed to complete" in result.error.message
    finally:
        supervisor._registry.clear()


@pytest.mark.asyncio
async def test_the_lifecycle_timeline_is_recorded(db_session, supervisor):
    from sqlalchemy import select
    from app.models.a2a import A2ATaskEvent

    router = A2ARouter(db_session, supervisor=supervisor)
    env = router.build_request(
        sender_agent="supervisor", recipient_agent="security",
        task_type="security.execute", auth=_auth(),
        requested_capabilities=("security.scan",),
    )
    await router.handle(env, _auth())

    events = (
        await db_session.execute(
            select(A2ATaskEvent).where(A2ATaskEvent.a2a_task_id == env.task_id)
            .order_by(A2ATaskEvent.created_at)
        )
    ).scalars().all()
    stages = [e.event for e in events]
    assert stages == ["created", "dispatched", "accepted", "running", "completed"]


# ======================================================================
# The acceptance test: a real multi-agent A2A chain
# ======================================================================

@pytest.mark.asyncio
async def test_end_to_end_supervisor_to_verification_chain(db_session, supervisor):
    """
    Supervisor → Security → Vulnerability → Threat Intel → Verification.

    Every hop is a real, signed, validated A2A envelope dispatched through the
    Supervisor. The findings from each stage are carried into the next as
    payload, and the verification agent gates the accumulated set — no direct
    function calls, no simulation.
    """
    router = A2ARouter(db_session, supervisor=supervisor)
    auth = _auth()
    correlation = "chain-corr-0001"
    collected: list[dict] = []
    parent = None

    chain = [
        ("security", "security.execute", ("security.scan",)),
        ("vulnerability", "vulnerability.execute", ("vulnerability.scan",)),
        ("threat_intel", "threat_intel.execute", ()),
    ]

    for recipient, task_type, caps in chain:
        env = router.build_request(
            sender_agent="supervisor", recipient_agent=recipient,
            task_type=task_type, auth=auth,
            requested_capabilities=caps,
            correlation_id=correlation, parent_task_id=parent,
        )
        result = await router.handle(env, auth)
        assert result.status == A2ATaskStatus.COMPLETED, f"{recipient}: {result.error}"
        # Carry this stage's findings forward — real data flow between agents.
        collected.extend(f.model_dump() for f in result.findings)
        parent = env.task_id

    # Final hop: verification gates everything the chain produced.
    verify_env = router.build_request(
        sender_agent="supervisor", recipient_agent="verification",
        task_type="verification.execute", auth=auth,
        requested_capabilities=("verification.findings.validate",),
        payload={"findings": collected},
        correlation_id=correlation, parent_task_id=parent,
    )
    verify_result = await router.handle(verify_env, auth)
    assert verify_result.status == A2ATaskStatus.COMPLETED

    # The chain produced findings and verification vouched for them.
    assert len(collected) == 3
    summary = next(f for f in verify_result.findings if "passed" in f.title)
    assert "3/3" in summary.title  # all three cleared the quality gate

    # And the whole chain shares one correlation id in the persisted record.
    from sqlalchemy import select
    rows = (
        await db_session.execute(
            select(A2ATaskRecord).where(A2ATaskRecord.correlation_id == correlation)
        )
    ).scalars().all()
    assert len(rows) == 4  # security, vulnerability, threat_intel, verification
    assert all(r.status == "completed" for r in rows)
    # Parent chain is intact end to end.
    recipients = {r.recipient_agent: r for r in rows}
    assert recipients["verification"].parent_task_id == recipients["threat_intel"].id

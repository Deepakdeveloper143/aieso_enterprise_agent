"""
Incident reconstruction.

Two things are being tested: whether findings that belong together get grouped,
and whether the agent's conclusions stay within what the records actually
support. The second matters more — this agent's whole value is measuring
response, and a measurement that overstates what it knows is worse than none.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio

from app.agents.incident import IncidentReconstructor, IncidentResponseAgent
from app.agents.incident.timeline import CLUSTER_WINDOW, MIN_CLUSTER_RISK
from app.core.base_agent import AgentTask
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, WorkflowState
from tests.factories import seed_org


@pytest_asyncio.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


@pytest_asyncio.fixture
async def scan(db_session, org):
    record = Scan(
        organization_id=org.id, agent_type="security", scan_type="quick", status="completed"
    )
    db_session.add(record)
    await db_session.flush()
    return record


async def _finding(
    db_session,
    org,
    scan,
    *,
    minutes_ago: int,
    severity: str = "high",
    risk: float = 50.0,
    technique: str | None = None,
    asset: str | None = None,
    title: str = "Suspicious process",
) -> Finding:
    at = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    record = Finding(
        organization_id=org.id,
        scan_id=scan.id,
        finding_type="suspicious_process",
        severity=severity,
        title=title,
        description="…",
        risk_score=risk,
        mitre_technique=technique,
        asset_path=asset,
        first_seen_at=at,
        last_seen_at=at,
        created_at=at,
    )
    db_session.add(record)
    await db_session.flush()
    return record


async def _approval(
    db_session,
    org,
    finding,
    *,
    title: str,
    status: str = "approved",
    decided_minutes_ago: int | None = None,
) -> ApprovalRequest:
    """
    Seed an approval with the workflow row it belongs to.

    `approval_requests.workflow_state_id` is NOT NULL: an approval without a
    workflow is a decision about nothing, and the schema says so.
    """
    workflow = WorkflowState(
        finding_id=finding.id,
        organization_id=org.id,
        current_stage="user_approval",
    )
    db_session.add(workflow)
    await db_session.flush()

    approval = ApprovalRequest(
        organization_id=org.id,
        workflow_state_id=workflow.id,
        finding_id=finding.id,
        title=title,
        description="Seeded for an incident-reconstruction test.",
        action_summary="Quarantine",
        risk_level="high",
        status=status,
        decided_at=(
            datetime.now(timezone.utc) - timedelta(minutes=decided_minutes_ago)
            if decided_minutes_ago is not None
            else None
        ),
    )
    db_session.add(approval)
    await db_session.flush()
    return approval


# ======================================================================
# Clustering
# ======================================================================

@pytest.mark.asyncio
async def test_findings_arriving_together_become_one_incident(db_session, org, scan):
    for offset in (10, 20, 30):
        await _finding(db_session, org, scan, minutes_ago=offset)

    clusters = await IncidentReconstructor(db_session).reconstruct(org.id)

    assert len(clusters) == 1
    assert len(clusters[0].findings) == 3


@pytest.mark.asyncio
async def test_findings_far_apart_are_separate_incidents(db_session, org, scan):
    """
    A window measured in days would fold unrelated hygiene findings into an
    incident that never happened.
    """
    gap = int(CLUSTER_WINDOW.total_seconds() / 60) + 60
    await _finding(db_session, org, scan, minutes_ago=10)
    await _finding(db_session, org, scan, minutes_ago=10 + gap)

    clusters = await IncidentReconstructor(db_session).reconstruct(org.id)
    assert len(clusters) == 2


@pytest.mark.asyncio
async def test_low_risk_noise_is_not_called_an_incident(db_session, org, scan):
    """A single medium finding is a ticket, not an incident."""
    await _finding(db_session, org, scan, minutes_ago=10, severity="low", risk=5.0)

    clusters = await IncidentReconstructor(db_session).reconstruct(org.id)
    assert clusters == []


@pytest.mark.asyncio
async def test_an_incident_collects_its_assets_and_techniques(db_session, org, scan):
    await _finding(
        db_session, org, scan, minutes_ago=10, technique="T1486", asset=r"C:\Temp\a.exe"
    )
    await _finding(
        db_session, org, scan, minutes_ago=20, technique="T1490", asset=r"C:\Temp\b.exe"
    )

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    assert cluster.techniques == ["T1486", "T1490"]
    assert len(cluster.assets) == 2


# ======================================================================
# Containment and dwell time
# ======================================================================

@pytest.mark.asyncio
async def test_an_uncontained_incident_keeps_accruing_dwell_time(db_session, org, scan):
    """
    Reporting dwell time as the span of the findings would make an unhandled
    incident look finished.
    """
    await _finding(db_session, org, scan, minutes_ago=600)

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    assert cluster.is_contained is False
    # Measured to now, not to the last finding.
    assert cluster.dwell_time > timedelta(hours=9)


@pytest.mark.asyncio
async def test_an_approval_marks_the_incident_contained(db_session, org, scan):
    finding = await _finding(db_session, org, scan, minutes_ago=120)
    await _approval(
        db_session, org, finding, title="Quarantine the binary", decided_minutes_ago=60
    )

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    assert cluster.is_contained is True
    # Roughly an hour of dwell, not two.
    assert timedelta(minutes=45) < cluster.dwell_time < timedelta(minutes=75)


@pytest.mark.asyncio
async def test_the_first_containment_sets_dwell_time_not_the_last(db_session, org, scan):
    """
    Dwell time ends when action was first taken, not when the last cleanup was
    signed off.
    """
    finding = await _finding(db_session, org, scan, minutes_ago=300)
    for minutes in (240, 60):
        await _approval(
            db_session,
            org,
            finding,
            title=f"Step at {minutes}",
            decided_minutes_ago=minutes,
        )

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    assert timedelta(minutes=45) < cluster.dwell_time < timedelta(minutes=75)


@pytest.mark.asyncio
async def test_a_pending_approval_is_not_containment(db_session, org, scan):
    """Requesting a decision is not making one."""
    finding = await _finding(db_session, org, scan, minutes_ago=120)
    await _approval(db_session, org, finding, title="Awaiting a human", status="pending")

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    assert cluster.is_contained is False


@pytest.mark.asyncio
async def test_the_timeline_is_ordered(db_session, org, scan):
    finding = await _finding(db_session, org, scan, minutes_ago=120)
    await _approval(
        db_session, org, finding, title="Later event", decided_minutes_ago=30
    )

    cluster = (await IncidentReconstructor(db_session).reconstruct(org.id))[0]
    times = [entry.at for entry in cluster.entries]
    assert times == sorted(times)


@pytest.mark.asyncio
async def test_another_organizations_findings_are_not_included(db_session, org, scan):
    rival = await seed_org(db_session, "Globex Inc", "globex")
    await _finding(db_session, org, scan, minutes_ago=10)

    clusters = await IncidentReconstructor(db_session).reconstruct(rival.id)
    assert clusters == []


# ======================================================================
# The agent's conclusions
# ======================================================================

def _cluster(**overrides) -> dict:
    base = {
        "started_at": "2026-08-10T09:00:00+00:00",
        "contained": False,
        "dwell_time_hours": 72.0,
        "highest_severity": "critical",
        "finding_count": 3,
        "risk_score": 150.0,
        "assets": [r"C:\Temp\x.exe"],
        "techniques": ["T1486"],
    }
    base.update(overrides)
    return base


async def _run(clusters: list[dict]) -> list:
    return await IncidentResponseAgent().run(
        AgentTask(agent_type="incident_response", payload={"clusters": clusters}),
        strict=True,
    )


@pytest.mark.asyncio
async def test_a_long_uncontained_incident_outranks_its_own_findings():
    """
    An unhandled critical incident is worse than the critical finding that
    started it, because time has been added to the problem.
    """
    findings = await _run([_cluster()])
    match = next(f for f in findings if "uncontained" in f.title)
    assert match.severity == "critical"
    assert "72 hours" in match.title


@pytest.mark.asyncio
async def test_a_recently_opened_incident_is_not_yet_a_finding():
    findings = await _run([_cluster(dwell_time_hours=2.0)])
    assert not any("uncontained" in f.title for f in findings)


@pytest.mark.asyncio
async def test_the_uncontained_finding_admits_work_may_have_happened_elsewhere():
    """
    AI-ESO only sees what it recorded. Asserting nobody responded would be a
    claim about the team, not about the data.
    """
    findings = await _run([_cluster()])
    match = next(f for f in findings if "uncontained" in f.title)
    assert "outside AI-ESO" in match.description


@pytest.mark.asyncio
async def test_a_technique_in_separate_incidents_is_reported_as_recurrence():
    findings = await _run(
        [
            _cluster(techniques=["T1486"], contained=True, dwell_time_hours=4.0),
            _cluster(techniques=["T1486"], contained=True, dwell_time_hours=6.0),
        ]
    )
    match = next(f for f in findings if "recurring" in f.title)
    assert match.severity == "high"
    assert "what keeps letting this in" in match.description


@pytest.mark.asyncio
async def test_a_technique_repeated_inside_one_incident_is_not_recurrence():
    """
    Five detections of one technique in a single incident is one event.
    Counting them individually would call every noisy incident recurring.
    """
    findings = await _run([_cluster(techniques=["T1486", "T1486", "T1486"])])
    assert not any("recurring" in f.title for f in findings)


@pytest.mark.asyncio
async def test_one_contained_incident_is_not_a_containment_trend():
    """A single data point invites a process change on one busy afternoon."""
    findings = await _run([_cluster(contained=True, dwell_time_hours=5.0)])
    assert not any("Median containment" in f.title for f in findings)


@pytest.mark.asyncio
async def test_containment_metrics_state_what_they_cannot_see():
    findings = await _run(
        [
            _cluster(contained=True, dwell_time_hours=2.0, techniques=["T1001"]),
            _cluster(contained=True, dwell_time_hours=8.0, techniques=["T1002"]),
        ]
    )
    match = next(f for f in findings if "Median containment" in f.title)
    assert "floor on speed rather" in match.description


@pytest.mark.asyncio
async def test_no_incidents_produces_no_findings():
    assert await _run([]) == []


@pytest.mark.asyncio
async def test_the_health_check_refuses_to_imply_it_responds():
    health = await IncidentResponseAgent().health_check()
    assert health["detects"] is False
    assert "executes nothing" in health["scope"]
    assert health["clustering"] == "temporal, not causal"

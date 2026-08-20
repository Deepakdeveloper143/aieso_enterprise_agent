from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models.finding import Finding
from app.models.workflow import ApprovalRequest

from tests.test_api_approval_flow import client  # noqa: F401 — reused fixture


# ----------------------------------------------------------------------
# Re-raising a recurring finding whose approval lapsed
#
# Regression: deduplication suppressed every recurring finding on the grounds
# that a workflow was already in flight. Once that workflow's approval expired
# nothing was in flight, but the suppression stood — so a still-present risk
# left the queue permanently and no rescan could bring it back. The queue read
# empty while the host was still affected.
# ----------------------------------------------------------------------


async def _scan(client) -> dict:
    response = await client.post(
        "/api/v1/scans/run", json={"agent_type": "security", "scan_type": "quick"}
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _expire_all_approvals(db_session) -> None:
    for approval in (await db_session.scalars(select(ApprovalRequest))).all():
        approval.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    await db_session.commit()


@pytest.mark.asyncio
async def test_a_recurring_finding_with_a_live_approval_is_still_deduplicated(
    client, db_session
):
    """The original protection must survive: no duplicate queue entries."""
    first = await _scan(client)
    assert first["approvals_created"] == 1

    second = await _scan(client)
    assert second["findings_deduplicated"] == 2
    assert second["workflows_created"] == 0
    assert second["approvals_created"] == 0

    pending = (await client.get("/api/v1/approvals?status=pending")).json()
    assert pending["total"] == 1, "one issue must not occupy two queue slots"


@pytest.mark.asyncio
async def test_a_recurring_finding_is_reraised_once_its_approval_lapses(
    client, db_session
):
    """The fix: a still-present risk returns to the queue instead of vanishing."""
    await _scan(client)
    await _expire_all_approvals(db_session)

    assert (await client.get("/api/v1/approvals?status=pending")).json()["total"] == 0

    result = await _scan(client)
    assert result["workflows_created"] == 1, "the lapsed finding should be raised again"
    assert result["approvals_created"] == 1

    pending = (await client.get("/api/v1/approvals?status=pending")).json()
    assert pending["total"] == 1
    assert pending["approvals"][0]["is_expired"] is False


@pytest.mark.asyncio
async def test_the_reraised_request_is_decidable(client, db_session):
    """Re-raising is only useful if the new request can actually be approved."""
    await _scan(client)
    await _expire_all_approvals(db_session)
    await _scan(client)

    approval_id = (await client.get("/api/v1/approvals?status=pending")).json()[
        "approvals"
    ][0]["id"]

    response = await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})
    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_an_approved_finding_is_not_reraised(client, db_session):
    """A decision was made and remediation is proceeding; do not ask again."""
    await _scan(client)
    approval_id = (await client.get("/api/v1/approvals?status=pending")).json()[
        "approvals"
    ][0]["id"]
    await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})

    result = await _scan(client)
    assert result["approvals_created"] == 0


@pytest.mark.asyncio
async def test_a_suppressed_finding_is_not_reraised(client, db_session):
    """Suppression is a human decision and must not be undone by a rescan."""
    await _scan(client)
    await _expire_all_approvals(db_session)

    critical = await db_session.scalar(
        select(Finding).where(Finding.severity == "critical")
    )
    critical.remediation_status = "suppressed"
    await db_session.commit()

    result = await _scan(client)
    assert result["approvals_created"] == 0


@pytest.mark.asyncio
async def test_a_reraised_finding_still_faces_the_risk_floor(client, db_session):
    """
    Re-raising must not become a side door into the queue: the low-severity
    finding was below threshold on first sighting and stays below it.
    """
    await _scan(client)
    await _expire_all_approvals(db_session)

    result = await _scan(client)
    # Only the critical finding qualifies; the low-severity one never does.
    assert result["approvals_created"] == 1

    approvals = (await client.get("/api/v1/approvals?status=pending")).json()
    assert all(a["title"].startswith("[CRITICAL]") for a in approvals["approvals"])


@pytest.mark.asyncio
async def test_the_occurrence_count_keeps_climbing_across_reraises(client, db_session):
    """Re-raising is not a reset — the recurrence history is the evidence."""
    await _scan(client)
    await _expire_all_approvals(db_session)
    await _scan(client)

    critical = await db_session.scalar(
        select(Finding).where(Finding.severity == "critical")
    )
    await db_session.refresh(critical)
    assert critical.occurrence_count >= 2

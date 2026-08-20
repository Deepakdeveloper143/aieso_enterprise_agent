from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models.workflow import ApprovalRequest

from tests.test_api_approval_flow import client  # noqa: F401 — reused fixture


# ----------------------------------------------------------------------
# Expired approvals
#
# Regression: an approval keeps status 'pending' after its deadline passes, so
# the queue listed it as actionable and the Approve button was enabled — but
# the workflow engine refuses it, returning 410. Worse, the handler set
# status='expired' and then raised, and the rollback in get_db discarded that
# write, so the row stayed pending and produced the same 410 forever.
# ----------------------------------------------------------------------


async def _seed_expired_approval(client, db_session) -> str:
    """Run a scan, then wind its approval's deadline into the past."""
    await client.post("/api/v1/scans/run", json={"agent_type": "security", "scan_type": "quick"})

    approvals = (await client.get("/api/v1/approvals")).json()["approvals"]
    assert approvals, "the scan should have produced one approval to expire"
    approval_id = approvals[0]["id"]

    row = await db_session.scalar(
        select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(approval_id))
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    await db_session.commit()
    return approval_id


@pytest.mark.asyncio
async def test_an_expired_approval_leaves_the_pending_queue(client, db_session):
    """The queue must not offer a decision the engine will reject."""
    await _seed_expired_approval(client, db_session)

    pending = (await client.get("/api/v1/approvals?status=pending")).json()
    assert pending["total"] == 0


@pytest.mark.asyncio
async def test_an_expired_approval_is_still_visible_under_its_own_filter(client, db_session):
    """Dropped from 'pending' is not the same as hidden — a lapsed decision matters."""
    approval_id = await _seed_expired_approval(client, db_session)

    expired = (await client.get("/api/v1/approvals?status=expired")).json()
    assert [a["id"] for a in expired["approvals"]] == [approval_id]
    assert expired["approvals"][0]["is_expired"] is True


@pytest.mark.asyncio
async def test_detail_reports_the_approval_as_undecidable(client, db_session):
    """can_decide drives the Approve button; it must be false regardless of role."""
    approval_id = await _seed_expired_approval(client, db_session)

    detail = (await client.get(f"/api/v1/approvals/{approval_id}")).json()
    assert detail["is_expired"] is True
    # The fixture user is a soc_manager, who could otherwise decide this.
    assert detail["can_decide"] is False


@pytest.mark.asyncio
async def test_approving_an_expired_request_is_refused(client, db_session):
    approval_id = await _seed_expired_approval(client, db_session)

    response = await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})
    assert response.status_code == 410
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_the_refusal_persists_the_expired_status(client, db_session):
    """
    The core regression. The status change used to be rolled back with the
    request, so the row stayed 'pending' and the queue re-offered it forever.
    """
    approval_id = await _seed_expired_approval(client, db_session)

    await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})

    row = await db_session.scalar(
        select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(approval_id))
    )
    await db_session.refresh(row)
    assert row.status == "expired", "the expiry must survive the failed request"


@pytest.mark.asyncio
async def test_a_second_attempt_reports_the_settled_state(client, db_session):
    """Once retired, retrying is a conflict on a decided row, not another 410."""
    approval_id = await _seed_expired_approval(client, db_session)

    first = await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})
    second = await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})

    assert first.status_code == 410
    assert second.status_code == 409
    assert "expired" in second.json()["detail"]


@pytest.mark.asyncio
async def test_an_expired_request_can_still_be_rejected(client, db_session):
    """
    Rejection authorizes nothing, so expiry must not block it — otherwise a
    lapsed request can never be cleared from the queue by hand.
    """
    approval_id = await _seed_expired_approval(client, db_session)

    response = await client.post(
        f"/api/v1/approvals/{approval_id}/reject",
        json={"reason": "Window closed before review; reopening via a fresh scan."},
    )
    assert response.status_code == 200, response.text
    assert response.json()["approval"]["status"] == "rejected"


@pytest.mark.asyncio
async def test_a_live_approval_is_unaffected(client, db_session):
    """The guard must not touch requests that are still inside their window."""
    await client.post("/api/v1/scans/run", json={"agent_type": "security", "scan_type": "quick"})

    pending = (await client.get("/api/v1/approvals?status=pending")).json()
    assert pending["total"] == 1
    assert pending["approvals"][0]["is_expired"] is False

    approval_id = pending["approvals"][0]["id"]
    response = await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})
    assert response.status_code == 200, response.text
    assert response.json()["approval"]["status"] == "approved"


@pytest.mark.asyncio
async def test_the_expiry_is_audited(client, db_session):
    """A lapsed authorization decision is itself an auditable event."""
    from app.models.audit import AuditLog

    approval_id = await _seed_expired_approval(client, db_session)
    await client.post(f"/api/v1/approvals/{approval_id}/approve", json={})

    actions = (await db_session.scalars(select(AuditLog.action))).all()
    assert "approval.expired" in actions

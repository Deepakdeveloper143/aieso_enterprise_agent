from __future__ import annotations

import uuid
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from app.monitoring.hub import reset_monitoring_hub
from tests.factories import PASSWORD, seed_org, seed_user

_HARDWARE = {"machine_guid": "3f2504e0-4f89-11d3-9a0c-0305e82c3301"}


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    reset_monitoring_hub()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
    reset_monitoring_hub()


async def _sign_in(client: AsyncClient, email: str) -> dict[str, str]:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest_asyncio.fixture
async def manager_headers(client, db_session) -> dict[str, str]:
    org = await seed_org(db_session, "Acme Corp", "acme")
    await seed_user(db_session, org, "manager@acme.test", "admin")
    return await _sign_in(client, "manager@acme.test")


async def _enroll_device(
    client: AsyncClient, manager_headers: dict[str, str], hostname: str = "LAPTOP-001"
) -> dict[str, str]:
    issued = await client.post(
        "/api/v1/management/enrollment-tokens",
        headers=manager_headers,
        json={"label": "wave 1", "max_uses": 5, "ttl_hours": 24},
    )
    assert issued.status_code == 201, issued.text

    enrolled = await client.post(
        "/api/v1/endpoint/enroll",
        json={
            "enrollment_token": issued.json()["token"],
            "hostname": hostname,
            "agent_version": "1.0.0",
            "hardware": _HARDWARE,
        },
    )
    assert enrolled.status_code == 201, enrolled.text
    body = enrolled.json()
    return {
        "device_id": body["device_id"],
        "headers": {"Authorization": f"Bearer {body['device_credential']}"},
    }


# ======================================================================
# Enrollment
# ======================================================================

async def test_a_token_is_shown_once_and_never_returned_again(
    client, manager_headers
):
    issued = await client.post(
        "/api/v1/management/enrollment-tokens",
        headers=manager_headers,
        json={"label": "wave 1"},
    )
    plaintext = issued.json()["token"]

    listed = await client.get(
        "/api/v1/management/enrollment-tokens", headers=manager_headers
    )
    assert listed.status_code == 200
    body = listed.text
    assert plaintext not in body
    # The prefix is enough to identify which token to revoke, not to use one.
    assert issued.json()["prefix"] in body


async def test_enrollment_returns_a_device_credential(client, manager_headers):
    device = await _enroll_device(client, manager_headers)
    assert device["headers"]["Authorization"].startswith("Bearer aieso_dev_")


async def test_issuing_a_token_requires_organization_administration(
    client, db_session
):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    headers = await _sign_in(client, "analyst@acme.test")

    response = await client.post(
        "/api/v1/management/enrollment-tokens",
        headers=headers,
        json={"label": "unauthorized"},
    )
    assert response.status_code == 403


async def test_a_revoked_token_no_longer_enrolls(client, manager_headers):
    issued = await client.post(
        "/api/v1/management/enrollment-tokens",
        headers=manager_headers,
        json={"label": "wave 1"},
    )
    token_id = issued.json()["token_id"]

    revoked = await client.delete(
        f"/api/v1/management/enrollment-tokens/{token_id}", headers=manager_headers
    )
    assert revoked.status_code == 200

    attempt = await client.post(
        "/api/v1/endpoint/enroll",
        json={
            "enrollment_token": issued.json()["token"],
            "hostname": "LAPTOP-002",
            "hardware": _HARDWARE,
        },
    )
    assert attempt.status_code == 400
    assert attempt.json()["error"] == "INVALID_ENROLLMENT_TOKEN"


# ======================================================================
# Device plane authentication
# ======================================================================

async def test_the_device_plane_refuses_an_unauthenticated_caller(client):
    for method, path in (
        ("GET", "/api/v1/endpoint/tasks"),
        ("POST", "/api/v1/endpoint/heartbeat"),
        ("POST", "/api/v1/endpoint/events"),
    ):
        response = await client.request(method, path, json={})
        assert response.status_code == 401, path


async def test_a_user_token_does_not_authenticate_as_a_device(
    client, manager_headers
):
    """
    The two planes are separate on purpose. A device carrying a user's token
    would inherit that user's authority over the whole tenant, so compromising
    one laptop would yield the console.
    """
    response = await client.get("/api/v1/endpoint/tasks", headers=manager_headers)
    assert response.status_code == 401


async def test_a_device_credential_does_not_authenticate_as_a_user(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)
    response = await client.get(
        "/api/v1/management/fleet/summary", headers=device["headers"]
    )
    assert response.status_code == 401


# ======================================================================
# Heartbeat and fleet view
# ======================================================================

async def test_a_heartbeat_is_accepted_and_surfaces_on_the_fleet_view(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)

    beat = await client.post(
        "/api/v1/endpoint/heartbeat",
        headers=device["headers"],
        json={
            "agent_status": "online",
            "cpu_percent": 31.2,
            "security_score": 91.0,
            "open_findings": 2,
        },
    )
    assert beat.status_code == 200
    assert beat.json()["acknowledged"] is True
    assert beat.json()["tasks_waiting"] is False

    fleet = await client.get(
        "/api/v1/management/fleet/summary", headers=manager_headers
    )
    assert fleet.status_code == 200
    assert fleet.json()["total_devices"] == 1
    assert fleet.json()["online"] == 1


async def test_the_device_detail_view_shows_the_latest_heartbeat(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)
    await client.post(
        "/api/v1/endpoint/heartbeat",
        headers=device["headers"],
        json={"cpu_percent": 12.0, "security_score": 77.0},
    )

    detail = await client.get(
        f"/api/v1/management/devices/{device['device_id']}", headers=manager_headers
    )
    assert detail.status_code == 200
    assert detail.json()["latest_heartbeat"]["cpu_percent"] == 12.0


async def test_a_device_from_another_organization_is_not_found(client, db_session):
    acme = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, acme, "manager@acme.test", "admin")
    acme_headers = await _sign_in(client, "manager@acme.test")
    device = await _enroll_device(client, acme_headers)

    globex = await seed_org(db_session, "Globex", "globex")
    await seed_user(db_session, globex, "manager@globex.test", "admin")
    globex_headers = await _sign_in(client, "manager@globex.test")

    response = await client.get(
        f"/api/v1/management/devices/{device['device_id']}", headers=globex_headers
    )
    # 404 rather than 403 — confirming the id exists elsewhere is a disclosure.
    assert response.status_code == 404
    assert response.json()["error"] == "DEVICE_NOT_FOUND"


# ======================================================================
# Dispatch and execution
# ======================================================================

async def test_the_full_manager_to_endpoint_round_trip(client, manager_headers):
    """
    The product's central loop: a manager queues work, the endpoint collects
    and runs it locally, and the result comes back to the console.
    """
    device = await _enroll_device(client, manager_headers)

    dispatched = await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={"operation": "quick_scan", "device_ids": [device["device_id"]]},
    )
    assert dispatched.status_code == 201, dispatched.text
    assert dispatched.json()["queued"] == 1

    claimed = await client.get("/api/v1/endpoint/tasks", headers=device["headers"])
    assert claimed.status_code == 200
    tasks = claimed.json()["tasks"]
    assert len(tasks) == 1
    assert tasks[0]["operation"] == "quick_scan"

    task_id = tasks[0]["task_id"]
    claim_token = tasks[0]["claim_token"]

    accepted = await client.post(
        f"/api/v1/endpoint/tasks/{task_id}/accept",
        headers=device["headers"],
        json={"claim_token": claim_token},
    )
    assert accepted.json()["status"] == "running"

    reported = await client.post(
        f"/api/v1/endpoint/tasks/{task_id}/report",
        headers=device["headers"],
        json={
            "claim_token": claim_token,
            "status": "completed",
            "result": {"findings": 4},
        },
    )
    assert reported.json()["status"] == "completed"

    listed = await client.get("/api/v1/management/tasks", headers=manager_headers)
    assert listed.json()["tasks"][0]["status"] == "completed"


async def test_an_unknown_operation_is_refused_at_the_console(
    client, manager_headers
):
    """
    Nothing outside the allowlist reaches a device. This is the boundary that
    keeps remote management from being a remote shell.
    """
    device = await _enroll_device(client, manager_headers)

    response = await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={
            "operation": "powershell -enc SGVsbG8=",
            "device_ids": [device["device_id"]],
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "UNKNOWN_OPERATION"


async def test_a_state_changing_operation_is_refused_without_an_approval(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)

    response = await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={
            "operation": "isolate_device",
            "device_ids": [device["device_id"]],
            "parameters": {"reason": "suspected compromise"},
        },
    )
    assert response.status_code == 403
    assert response.json()["error"] == "APPROVAL_REQUIRED"


async def test_a_malformed_parameter_is_refused_before_anything_is_queued(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)

    response = await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={
            "operation": "security_scan",
            "device_ids": [device["device_id"]],
            "parameters": {"scan_type": "everything"},
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_PARAMETER"

    listed = await client.get("/api/v1/management/tasks", headers=manager_headers)
    assert listed.json()["tasks"] == []


async def test_the_operation_catalogue_is_published(client, manager_headers):
    response = await client.get(
        "/api/v1/management/operations", headers=manager_headers
    )
    assert response.status_code == 200
    operations = {entry["operation"] for entry in response.json()["operations"]}
    assert "quick_scan" in operations
    assert "isolate_device" in operations

    isolate = next(
        entry
        for entry in response.json()["operations"]
        if entry["operation"] == "isolate_device"
    )
    assert isolate["requires_approval"] is True


async def test_a_device_cannot_claim_another_devices_work(client, manager_headers):
    first = await _enroll_device(client, manager_headers, hostname="LAPTOP-001")

    issued = await client.post(
        "/api/v1/management/enrollment-tokens",
        headers=manager_headers,
        json={"label": "wave 2"},
    )
    second_enroll = await client.post(
        "/api/v1/endpoint/enroll",
        json={
            "enrollment_token": issued.json()["token"],
            "hostname": "LAPTOP-002",
            "hardware": {"machine_guid": "second-machine"},
        },
    )
    second_headers = {
        "Authorization": f"Bearer {second_enroll.json()['device_credential']}"
    }

    await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={"operation": "quick_scan", "device_ids": [first["device_id"]]},
    )

    assert (
        await client.get("/api/v1/endpoint/tasks", headers=second_headers)
    ).json()["tasks"] == []
    assert (
        len((await client.get("/api/v1/endpoint/tasks", headers=first["headers"])).json()["tasks"])
        == 1
    )


# ======================================================================
# Events and monitoring
# ======================================================================

async def test_reported_events_are_deduplicated(client, manager_headers):
    device = await _enroll_device(client, manager_headers)
    event = {
        "event_type": "network.beacon",
        "title": "Periodic outbound connection",
        "severity": "high",
        "dedupe_key": "beacon:203.0.113.9",
    }

    first = await client.post(
        "/api/v1/endpoint/events", headers=device["headers"], json={"events": [event]}
    )
    second = await client.post(
        "/api/v1/endpoint/events", headers=device["headers"], json={"events": [event]}
    )

    assert first.json()["created"] == 1
    assert second.json()["merged"] == 1


async def test_the_monitoring_snapshot_scopes_to_the_callers_organization(
    client, manager_headers
):
    device = await _enroll_device(client, manager_headers)
    await client.post(
        "/api/v1/endpoint/heartbeat",
        headers=device["headers"],
        json={"security_score": 80.0},
    )
    await client.post(
        "/api/v1/endpoint/events",
        headers=device["headers"],
        json={
            "events": [
                {
                    "event_type": "proc.suspicious",
                    "title": "Encoded PowerShell",
                    "severity": "critical",
                    "dedupe_key": "enc-ps",
                }
            ]
        },
    )

    snapshot = await client.get("/api/v1/monitoring/snapshot", headers=manager_headers)
    assert snapshot.status_code == 200
    body = snapshot.json()
    assert body["summary"]["total_devices"] == 1
    assert body["device_total"] == 1
    assert body["recent_alerts"][0]["title"] == "Encoded PowerShell"


async def test_the_snapshot_requires_authentication(client):
    assert (await client.get("/api/v1/monitoring/snapshot")).status_code == 401


# ======================================================================
# Groups
# ======================================================================

async def test_a_group_can_be_created_and_dispatched_to(client, manager_headers):
    device = await _enroll_device(client, manager_headers)

    created = await client.post(
        "/api/v1/management/groups",
        headers=manager_headers,
        json={"name": "Finance", "description": "Finance laptops"},
    )
    assert created.status_code == 201
    group_id = created.json()["id"]

    membership = await client.put(
        f"/api/v1/management/groups/{group_id}/devices",
        headers=manager_headers,
        json={"device_ids": [device["device_id"]]},
    )
    assert membership.json()["members"] == 1

    dispatched = await client.post(
        "/api/v1/management/tasks",
        headers=manager_headers,
        json={"operation": "quick_scan", "group_id": group_id},
    )
    assert dispatched.json()["queued"] == 1


async def test_a_duplicate_group_name_is_refused(client, manager_headers):
    await client.post(
        "/api/v1/management/groups", headers=manager_headers, json={"name": "Finance"}
    )
    again = await client.post(
        "/api/v1/management/groups", headers=manager_headers, json={"name": "finance"}
    )
    # 409 rather than 400: the request was well formed and the state disagreed.
    assert again.status_code == 409
    assert again.json()["error"] == "GROUP_EXISTS"

"""
Threat-intelligence context on the finding detail endpoint.

Enrichment persists its context onto `Finding.raw_data["threat_intelligence"]`
during the scan pipeline. The list endpoint keeps that off the payload; the
detail endpoint surfaces it. These tests pin that it is exposed when present,
absent when the finding was never enriched, and kept out of the list — all read
from what was stored, never synthesized.
"""
from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.main import app
from app.models.finding import Finding
from app.models.scan import Scan
from tests.factories import PASSWORD, seed_org, seed_user


_THREAT_CONTEXT = {
    "indicator_matches": [
        {
            "value": "8.8.8.8",
            "field": "remote_address",
            "indicator_type": "ip",
            "confidence": "confirmed",
            "source": "internal-feed",
            "description": "Known C2 endpoint.",
            "malware_family": "cobaltstrike",
            "techniques": ["T1071"],
        }
    ],
    "vulnerabilities": [],
    "technique": {"technique": "T1071", "tactic": "command_and_control"},
    "severity_uplift": "critical",
    "confidence_delta": 0.2,
    "added_tags": ["ioc_match", "malware:cobaltstrike"],
    "rationale": ["Matched a confirmed IOC from internal-feed."],
    "active_exploitation": True,
}


@pytest_asyncio.fixture
async def db_override(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(db_override) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def analyst(db_session):
    org = await seed_org(db_session, "Acme Corp", "acme")
    return await seed_user(db_session, org, "analyst@acme.test", "analyst")


async def _finding(db_session, org_id, *, raw_data=None) -> Finding:
    scan = Scan(organization_id=org_id, agent_type="security", scan_type="quick", status="completed")
    db_session.add(scan)
    await db_session.flush()
    finding = Finding(
        organization_id=org_id,
        scan_id=scan.id,
        finding_type="suspicious_connection",
        severity="critical",
        title="Beaconing to a known C2",
        description="A process connected to a confirmed C2 endpoint.",
        risk_score=90.0,
        confidence_score=0.9,
        raw_data=raw_data,
    )
    db_session.add(finding)
    await db_session.flush()
    return finding


async def _token(client: AsyncClient, email: str) -> str:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.mark.asyncio
async def test_enriched_finding_exposes_threat_context(client, analyst, db_session):
    finding = await _finding(
        db_session, analyst.organization_id, raw_data={"threat_intelligence": _THREAT_CONTEXT}
    )
    token = await _token(client, "analyst@acme.test")

    r = await client.get(
        f"/api/v1/findings/{finding.id}", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200, r.text
    ti = r.json()["threat_intelligence"]
    assert ti is not None
    assert ti["active_exploitation"] is True
    assert ti["indicator_matches"][0]["value"] == "8.8.8.8"
    assert ti["indicator_matches"][0]["source"] == "internal-feed"


@pytest.mark.asyncio
async def test_unenriched_finding_reports_null_not_a_fabrication(client, analyst, db_session):
    finding = await _finding(db_session, analyst.organization_id, raw_data=None)
    token = await _token(client, "analyst@acme.test")

    r = await client.get(
        f"/api/v1/findings/{finding.id}", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200, r.text
    assert r.json()["threat_intelligence"] is None


@pytest.mark.asyncio
async def test_list_endpoint_stays_lean(client, analyst, db_session):
    """The heavy context belongs on the detail view, not every list row."""
    await _finding(
        db_session, analyst.organization_id, raw_data={"threat_intelligence": _THREAT_CONTEXT}
    )
    token = await _token(client, "analyst@acme.test")

    r = await client.get("/api/v1/findings", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    for row in r.json()["findings"]:
        assert "threat_intelligence" not in row


@pytest.mark.asyncio
async def test_threat_context_requires_authentication(client, analyst, db_session):
    finding = await _finding(
        db_session, analyst.organization_id, raw_data={"threat_intelligence": _THREAT_CONTEXT}
    )
    r = await client.get(f"/api/v1/findings/{finding.id}")
    assert r.status_code == 401, r.text

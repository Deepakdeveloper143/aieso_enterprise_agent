"""
Threat-feed status, sync, and honest baseline reporting.

AI-ESO's threat intelligence is file-based and air-gapped. These tests pin the
*honest* behaviour: baseline mode is reported as NOT_CONFIGURED with a reason
(never a silent fallback), a configured feed directory becomes an external feed
with real indicator counts, a failed/empty sync never wipes existing coverage,
and configuration actions are admin-only.
"""
from __future__ import annotations

import json
from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.agents.threat_intel.service import reset_threat_intelligence
from app.config import get_settings
from app.database import get_db
from app.main import app
from app.services.threat_feeds import (
    FeedError,
    ThreatFeedService,
    reset_threat_feed_service,
)
from tests.factories import PASSWORD, seed_org, seed_user


@pytest.fixture(autouse=True)
def _reset_intel(monkeypatch):
    # A clean indicator store and feed service per test; the intel store is a
    # process singleton, so without this a synced feed would leak across tests.
    monkeypatch.setattr(get_settings(), "threat_feed_directory", "")
    reset_threat_intelligence()
    reset_threat_feed_service()
    yield
    reset_threat_intelligence()
    reset_threat_feed_service()


def _write_ioc_feed(directory, name="iocs.json", rows=None):
    rows = rows or [
        {"value": "203.0.113.42", "type": "ipv4", "confidence": "high"},
        {"value": "evil.example.com", "type": "domain"},
    ]
    p = directory / name
    p.write_text(json.dumps({"indicators": rows}), encoding="utf-8")
    return p


# ----------------------------------------------------------------------
# Baseline mode — honest, never silent
# ----------------------------------------------------------------------


def test_baseline_mode_is_not_configured_with_a_reason():
    svc = ThreatFeedService()
    status = svc.status()
    assert status["mode"] == "baseline"
    assert status["status"] == "not_configured"
    assert "baseline" in status["reason"].lower()
    assert status["feeds"] == []
    # Real baseline counts from the actual store — not fabricated, not faked zero.
    assert status["baseline"]["active"] is True
    assert status["baseline"]["indicators"] >= 0
    assert status["baseline"]["mitre_techniques"] > 0


@pytest.mark.asyncio
async def test_test_connection_reports_not_configured_in_baseline():
    result = await ThreatFeedService().test_connection()
    assert result["success"] is False
    assert result["status"] == "not_configured"
    assert result["error_code"] == "NOT_CONFIGURED"


@pytest.mark.asyncio
async def test_sync_in_baseline_raises_not_configured():
    with pytest.raises(FeedError) as exc:
        await ThreatFeedService().sync_now()
    assert exc.value.code == "NOT_CONFIGURED"


# ----------------------------------------------------------------------
# Configured directory feed — the one real, supported source
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_configured_directory_becomes_external_and_syncs(tmp_path, monkeypatch):
    _write_ioc_feed(tmp_path)
    monkeypatch.setattr(get_settings(), "threat_feed_directory", str(tmp_path))
    reset_threat_intelligence()
    reset_threat_feed_service()

    svc = ThreatFeedService()
    # External mode as soon as a directory is configured.
    assert svc.status()["mode"] == "external"

    result = await svc.sync_now()
    assert result["ok"] is True
    assert result["indicators_loaded"] >= 2
    assert result["last_sync"] is not None

    status = svc.status()
    assert status["status"] == "healthy"
    assert len(status["feeds"]) == 1
    feed = status["feeds"][0]
    assert feed["provider"] == "local-directory"
    assert feed["status"] == "healthy"
    assert feed["indicators"] >= 2
    assert feed["last_sync"] is not None


@pytest.mark.asyncio
async def test_test_connection_healthy_when_directory_exists(tmp_path, monkeypatch):
    _write_ioc_feed(tmp_path)
    monkeypatch.setattr(get_settings(), "threat_feed_directory", str(tmp_path))
    reset_threat_feed_service()
    result = await ThreatFeedService().test_connection()
    assert result["success"] is True
    assert result["status"] == "healthy"
    assert result["provider"] == "local-directory"


@pytest.mark.asyncio
async def test_directory_adapter_reports_error_for_missing_dir(monkeypatch):
    monkeypatch.setattr(get_settings(), "threat_feed_directory", "/no/such/feed/dir")
    reset_threat_feed_service()
    result = await ThreatFeedService().test_connection()
    assert result["success"] is False
    assert result["status"] == "error"


@pytest.mark.asyncio
async def test_empty_sync_does_not_wipe_existing_coverage(tmp_path, monkeypatch):
    # Load a real feed, then sync a directory with no recognizable feed files.
    _write_ioc_feed(tmp_path)
    monkeypatch.setattr(get_settings(), "threat_feed_directory", str(tmp_path))
    reset_threat_intelligence()
    reset_threat_feed_service()
    svc = ThreatFeedService()
    await svc.sync_now()
    loaded = svc.status()["baseline"]["indicators"]
    assert loaded >= 2

    # Point at an empty directory and sync again — coverage must be preserved.
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(get_settings(), "threat_feed_directory", str(empty))
    reset_threat_feed_service()
    svc2 = ThreatFeedService()
    await svc2.sync_now()
    assert svc2.status()["baseline"]["indicators"] >= loaded  # never fewer


# ----------------------------------------------------------------------
# API + RBAC
# ----------------------------------------------------------------------


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _auth(client, email):
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.mark.asyncio
async def test_status_endpoint_returns_real_baseline_state(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    a = await _auth(client, "analyst@acme.test")
    r = await client.get("/api/v1/threat-intel/feeds/status", headers=a)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "baseline"
    assert body["status"] == "not_configured"
    assert body["reason"]


@pytest.mark.asyncio
async def test_sync_is_admin_only(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await seed_user(db_session, org, "admin@acme.test", "admin")

    analyst = await _auth(client, "analyst@acme.test")
    r = await client.post("/api/v1/threat-intel/feeds/sync", headers=analyst)
    assert r.status_code == 403, r.text

    admin = await _auth(client, "admin@acme.test")
    r2 = await client.post("/api/v1/threat-intel/feeds/sync", headers=admin)
    # Admin is authorized; baseline has nothing to sync → a controlled 422,
    # never a fabricated success.
    assert r2.status_code == 422, r2.text
    assert r2.json()["detail"]["error"] == "NOT_CONFIGURED"


@pytest.mark.asyncio
async def test_test_connection_is_admin_only(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")
    analyst = await _auth(client, "analyst@acme.test")
    r = await client.post("/api/v1/threat-intel/feeds/test-connection", headers=analyst)
    assert r.status_code == 403, r.text

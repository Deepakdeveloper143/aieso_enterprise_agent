"""
Security Graph + Attack Path — built from real relationships only.

Pins the guarantees: edges come only from real FKs / enrichment, the graph is
strictly org-scoped (no cross-tenant bleed), and an attack path is surfaced only
when every hop is real (high/critical finding → assigned device → privileged
user) — never invented.
"""
from __future__ import annotations

import uuid

import pytest

from app.models.device import Device
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.security_graph import attack_paths, build_graph, node_risk_summary
from tests.factories import seed_org, seed_user


async def _seed_device_with_finding(db, org, user, severity="critical", ioc=None):
    device = Device(organization_id=org.id, hostname="DESKTOP-01", assigned_user_id=user.id, risk_score=80.0)
    db.add(device)
    await db.flush()
    scan = Scan(organization_id=org.id, agent_type="security", scan_type="quick", status="completed")
    db.add(scan)
    await db.flush()
    raw = {}
    if ioc:
        raw = {"threat_intelligence": {"indicator_matches": [
            {"indicator": {"value": ioc, "confidence": "high", "source": "test-feed"}}
        ]}}
    finding = Finding(
        scan_id=scan.id, organization_id=org.id, device_id=device.id,
        finding_type="misconfiguration", severity=severity,
        title="Critical exposure on host", description="test", remediation_status="open",
        raw_data=raw, risk_score=95.0,
    )
    db.add(finding)
    await db.flush()
    return device, scan, finding


@pytest.mark.asyncio
async def test_graph_is_built_from_real_edges(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    admin = await seed_user(db_session, org, "admin@acme.test", "super_admin")
    device, scan, finding = await _seed_device_with_finding(db_session, org, admin, ioc="203.0.113.9")

    g = await build_graph(db_session, org.id)
    types = {n["type"] for n in g["nodes"]}
    assert {"user", "device", "scan", "finding", "ioc"} <= types

    edges = {(e["source"].split(":")[0], e["relation"], e["target"].split(":")[0]) for e in g["edges"]}
    assert ("user", "assigned_to", "device") in edges
    assert ("device", "has_finding", "finding") in edges
    assert ("scan", "produced", "finding") in edges
    assert ("finding", "matched", "ioc") in edges


@pytest.mark.asyncio
async def test_graph_is_org_scoped(db_session):
    org_a = await seed_org(db_session, "Acme", "acme")
    a_admin = await seed_user(db_session, org_a, "admin@acme.test", "super_admin")
    await _seed_device_with_finding(db_session, org_a, a_admin)
    org_b = await seed_org(db_session, "Beta", "beta")
    b_admin = await seed_user(db_session, org_b, "admin@beta.test", "super_admin")
    await _seed_device_with_finding(db_session, org_b, b_admin)

    g = await build_graph(db_session, org_a.id)
    labels = {n["label"] for n in g["nodes"]}
    assert "admin@acme.test" in labels
    assert "admin@beta.test" not in labels  # no cross-tenant bleed


@pytest.mark.asyncio
async def test_attack_path_only_when_every_hop_is_real(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    admin = await seed_user(db_session, org, "admin@acme.test", "super_admin")
    await _seed_device_with_finding(db_session, org, admin, severity="critical")

    result = await attack_paths(db_session, org.id)
    assert result["count"] >= 1
    path = result["paths"][0]
    assert path["affected_asset"]["role"] == "super_admin"
    assert "Remediate" in path["recommended_control"]
    # The hop chain is finding → device → user → privilege (all real).
    assert [p["type"] for p in path["path"]] == ["finding", "device", "user", "privilege"]


@pytest.mark.asyncio
async def test_no_attack_path_for_unprivileged_user(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    analyst = await seed_user(db_session, org, "analyst@acme.test", "analyst")
    await _seed_device_with_finding(db_session, org, analyst, severity="critical")

    result = await attack_paths(db_session, org.id)
    # A critical finding on a non-privileged user's device is not a privilege path.
    assert result["count"] == 0


@pytest.mark.asyncio
async def test_node_risk_summary_is_real_aggregation(db_session):
    org = await seed_org(db_session, "Acme", "acme")
    admin = await seed_user(db_session, org, "admin@acme.test", "super_admin")
    device, _, _ = await _seed_device_with_finding(db_session, org, admin, severity="critical")

    summary = await node_risk_summary(db_session, org.id, "device", str(device.id))
    assert summary["finding_count"] == 1
    assert summary["worst_severity"] == "critical"
    assert summary["max_risk_score"] == 95.0

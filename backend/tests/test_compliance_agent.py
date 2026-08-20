from __future__ import annotations

import pytest

from app.agents.compliance import (
    BASELINE,
    BASELINE_BY_ID,
    ComplianceAgent,
    ControlStatus,
    Framework,
    controls_for,
    describe_coverage,
    supported_frameworks,
)
from app.core.base_agent import AgentTask
from app.evaluation.fixtures import (
    FixtureWindowsAPI,
    HostFixture,
    clean_host,
    defender_disabled_host,
    firewall_disabled_host,
    unavailable_host,
)


async def _assess(fixture: HostFixture, payload: dict | None = None):
    agent = ComplianceAgent(windows_api=FixtureWindowsAPI(fixture))
    task = AgentTask(agent_type="compliance", payload=payload or {})
    return [finding async for finding in agent.execute(task)]


def _with(fixture: HostFixture, key: str, value) -> HostFixture:
    fixture.powershell[key] = value
    return fixture


# ======================================================================
# Baseline definition
# ======================================================================

def test_every_control_maps_to_at_least_one_framework():
    """
    An unmapped control cannot answer the question an auditor actually asks,
    which is "show me evidence for clause X".
    """
    for control in BASELINE:
        assert control.mappings, f"{control.control_id} maps to no framework"
        assert control.frameworks()


def test_control_ids_are_unique():
    assert len(BASELINE_BY_ID) == len(BASELINE)


def test_every_control_states_why_it_matters_and_how_to_fix_it():
    for control in BASELINE:
        assert control.rationale.strip(), f"{control.control_id} has no rationale"
        assert control.remediation.strip(), f"{control.control_id} has no remediation"


def test_filtering_by_framework_returns_only_mapped_controls():
    cis = controls_for(Framework.CIS_WINDOWS)
    assert cis
    assert all(Framework.CIS_WINDOWS in control.frameworks() for control in cis)


def test_coverage_states_its_own_limits():
    """
    A report presenting partial technical coverage as a framework assessment is
    actively misleading — most clauses are governance an endpoint cannot see.
    """
    coverage = describe_coverage(Framework.ISO_27001)
    assert coverage["controls"] > 0
    assert "not by themselves assess the framework" in coverage["scope"]
    assert "not a certification" in coverage["scope"]


def test_the_supported_frameworks_are_discoverable():
    frameworks = supported_frameworks()
    assert Framework.CIS_WINDOWS in frameworks
    assert Framework.ISO_27001 in frameworks


# ======================================================================
# Evaluation
# ======================================================================

async def test_a_compliant_host_produces_no_failures():
    findings = await _assess(clean_host())
    failures = [f for f in findings if f.severity != "informational"]
    assert failures == []


async def test_a_disabled_control_is_reported_as_a_failure():
    findings = await _assess(defender_disabled_host())
    critical = [f for f in findings if f.severity == "critical"]

    assert len(critical) == 2
    assert all(f.finding_type == "compliance_gap" for f in critical)
    assert all("AIESO-EP-00" in f.raw_data["control"]["control_id"] for f in critical)


async def test_a_failure_carries_its_framework_clauses():
    """An auditor needs the clause, not the setting name."""
    findings = await _assess(defender_disabled_host())
    failure = next(f for f in findings if f.severity == "critical")

    assert "CIS Microsoft Windows Benchmark 10." in failure.description
    assert failure.raw_data["frameworks"]


async def test_missing_telemetry_is_an_evidence_gap_not_a_failure():
    """
    Absent telemetry is not evidence of a misconfiguration. Reporting it as one
    manufactures findings and trains people to dismiss the real failures beside
    them as collector noise.
    """
    findings = await _assess(clean_host())
    gaps = [f for f in findings if f.raw_data.get("is_evidence_gap")]

    assert gaps
    for gap in gaps:
        assert gap.severity == "informational"
        assert gap.raw_data["result"]["status"] == ControlStatus.NOT_ASSESSED.value
        assert "evidence gap rather than a detected failure" in gap.description


async def test_a_partially_met_control_is_not_reported_as_a_breach():
    """
    A host with slightly stale definitions must not sit alongside one with no
    protection at all.
    """
    fixture = clean_host()
    status = dict(fixture.powershell["defender_status"])
    status["AntivirusSignatureAge"] = 5  # between the 3-day target and 7-day limit
    fixture.powershell["defender_status"] = status

    findings = await _assess(fixture)
    signature = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-EP-004"
    )
    assert signature.raw_data["result"]["status"] == ControlStatus.PARTIAL.value
    # AIESO-EP-004 is a 'high' control; partial demotes it one band.
    assert signature.severity == "medium"


async def test_a_fully_stale_definition_is_a_failure():
    fixture = clean_host()
    status = dict(fixture.powershell["defender_status"])
    status["AntivirusSignatureAge"] = 30
    fixture.powershell["defender_status"] = status

    findings = await _assess(fixture)
    signature = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-EP-004"
    )
    assert signature.raw_data["result"]["status"] == ControlStatus.NON_COMPLIANT.value
    assert signature.severity == "high"


async def test_one_disabled_firewall_profile_is_partial_not_total():
    findings = await _assess(firewall_disabled_host())
    firewall = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-NET-001"
    )
    assert firewall.raw_data["result"]["status"] == ControlStatus.PARTIAL.value


async def test_every_firewall_profile_disabled_is_a_full_failure():
    fixture = clean_host()
    fixture.powershell["firewall_profiles"] = [
        {"Name": name, "Enabled": False, "DefaultInboundAction": "Block"}
        for name in ("Domain", "Private", "Public")
    ]
    findings = await _assess(fixture)
    firewall = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-NET-001"
    )
    assert firewall.raw_data["result"]["status"] == ControlStatus.NON_COMPLIANT.value


async def test_a_broad_scan_exclusion_is_detected():
    fixture = clean_host()
    fixture.powershell["defender_exclusions"] = {
        "ExclusionPath": [r"C:\Users", r"C:\App\logs"],
        "ExclusionExtension": [],
        "ExclusionProcess": [],
    }
    findings = await _assess(fixture)
    exclusions = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-EP-005"
    )
    assert exclusions.raw_data["result"]["status"] == ControlStatus.NON_COMPLIANT.value
    assert r"C:\Users" in exclusions.raw_data["result"]["observed"]["overly_broad"]


async def test_narrow_exclusions_are_compliant():
    fixture = clean_host()
    fixture.powershell["defender_exclusions"] = {
        "ExclusionPath": [r"C:\App\data\cache", r"D:\builds\artifacts"],
    }
    findings = await _assess(fixture)
    assert not [
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-EP-005"
    ]


async def test_a_deprecated_tls_protocol_is_detected():
    fixture = clean_host()
    fixture.powershell["schannel_protocols"] = [
        {"Path": r"HKLM\...\Protocols\TLS 1.0\Client", "Enabled": 1},
        {"Path": r"HKLM\...\Protocols\TLS 1.2\Client", "Enabled": 1},
    ]
    findings = await _assess(fixture)
    tls = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-CRY-001"
    )
    assert tls.raw_data["result"]["status"] == ControlStatus.NON_COMPLIANT.value
    assert "TLS 1.0 (Client)" in tls.raw_data["result"]["observed"]["deprecated_protocols"]


async def test_an_explicitly_disabled_deprecated_protocol_passes():
    fixture = clean_host()
    fixture.powershell["schannel_protocols"] = [
        {"Path": r"HKLM\...\Protocols\TLS 1.0\Client", "Enabled": 0},
    ]
    findings = await _assess(fixture)
    assert not [
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-CRY-001"
    ]


async def test_an_unencrypted_fixed_volume_is_detected():
    fixture = clean_host()
    fixture.powershell["bitlocker_volumes"] = [
        {"MountPoint": "C:", "VolumeType": "OperatingSystem", "ProtectionStatus": "Off"},
        {"MountPoint": "D:", "VolumeType": "Fixed", "ProtectionStatus": "On"},
    ]
    findings = await _assess(fixture)
    encryption = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-DAT-001"
    )
    assert encryption.raw_data["result"]["observed"]["unencrypted_volumes"] == ["C:"]


async def test_a_removable_volume_does_not_fail_the_endpoint():
    """
    A USB stick someone plugged in is not the endpoint's data at rest, and
    failing a laptop for it would make the control meaningless.
    """
    fixture = clean_host()
    fixture.powershell["bitlocker_volumes"] = [
        {"MountPoint": "C:", "VolumeType": "OperatingSystem", "ProtectionStatus": "On"},
        {"MountPoint": "E:", "VolumeType": "Removable", "ProtectionStatus": "Off"},
    ]
    findings = await _assess(fixture)
    assert not [
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-DAT-001"
    ]


async def test_a_single_returned_object_is_treated_as_a_one_item_list():
    """
    ConvertTo-Json emits a bare object for a single result. Without
    normalization an evaluator sees nothing, which reads as "no volumes are
    encrypted" rather than "one volume, and it is fine".
    """
    fixture = clean_host()
    fixture.powershell["bitlocker_volumes"] = {
        "MountPoint": "C:",
        "VolumeType": "OperatingSystem",
        "ProtectionStatus": "Off",
    }
    findings = await _assess(fixture)
    encryption = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-DAT-001"
    )
    assert encryption.raw_data["result"]["observed"]["unencrypted_volumes"] == ["C:"]


# ======================================================================
# Selection and degradation
# ======================================================================

async def test_an_unavailable_windows_api_assesses_nothing():
    """
    An assessment reporting failures it could not observe is worse than no
    assessment.
    """
    assert await _assess(unavailable_host()) == []


async def test_a_failing_collection_step_only_costs_its_own_controls():
    fixture = defender_disabled_host()
    fixture.failing_commands = frozenset({"firewall_profiles"})

    findings = await _assess(fixture)
    # The Defender failures still surface.
    assert [f for f in findings if f.severity == "critical"]
    # The firewall control degrades to an evidence gap rather than a failure.
    firewall = next(
        f for f in findings if f.raw_data["control"]["control_id"] == "AIESO-NET-001"
    )
    assert firewall.raw_data.get("is_evidence_gap") is True


async def test_controls_can_be_selected_by_id():
    findings = await _assess(defender_disabled_host(), {"controls": ["AIESO-EP-001"]})
    assert len(findings) == 1
    assert findings[0].raw_data["control"]["control_id"] == "AIESO-EP-001"


async def test_an_unknown_control_id_is_ignored_not_fatal():
    findings = await _assess(
        defender_disabled_host(), {"controls": ["AIESO-EP-001", "NOT-A-CONTROL"]}
    )
    assert len(findings) == 1


@pytest.mark.parametrize("alias", ["cis", "CIS", "iso27001", "nist", "pci-dss"])
async def test_frameworks_are_selectable_by_loose_name(alias):
    """Callers write "cis" far more often than the full published title."""
    findings = await _assess(defender_disabled_host(), {"framework": alias})
    assert findings


async def test_an_unknown_framework_falls_back_to_the_full_baseline():
    findings = await _assess(defender_disabled_host(), {"framework": "not-a-framework"})
    assert [f for f in findings if f.severity == "critical"]


def test_an_evaluator_that_raises_becomes_an_evidence_gap():
    """
    An evaluator crashing is a bug in this codebase, not a finding about the
    customer's endpoint — so it must not appear on their compliance report as a
    failure.

    Built with `dataclasses.replace` rather than by patching the shipped
    control: `Control` is frozen precisely so a baseline definition cannot be
    mutated at runtime, and a test that worked around that would be testing a
    codebase we do not ship.
    """
    import dataclasses

    def _explode(_state):
        raise RuntimeError("evaluator bug")

    broken = dataclasses.replace(BASELINE_BY_ID["AIESO-EP-001"], evaluator=_explode)
    result = ComplianceAgent._evaluate(broken, {})

    assert result.status is ControlStatus.NOT_ASSESSED
    assert "internal error" in (result.reason or "")

    finding = ComplianceAgent._to_finding(broken, result)
    assert finding is not None
    assert finding.severity == "informational"
    assert finding.raw_data["is_evidence_gap"] is True


async def test_health_reports_coverage_and_degradation():
    agent = ComplianceAgent(windows_api=FixtureWindowsAPI(unavailable_host()))
    health = await agent.health_check()

    assert health["healthy"] is True
    assert health["degraded"] is True
    assert health["controls"] == len(BASELINE)
    assert health["coverage"]

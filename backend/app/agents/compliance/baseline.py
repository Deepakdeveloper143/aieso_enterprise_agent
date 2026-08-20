from __future__ import annotations

import logging
from typing import Any, Optional

from app.agents.compliance.controls import (
    Control,
    ControlResult,
    ControlStatus,
    Framework,
    FrameworkMapping,
    _boolean_control,
    _missing,
)

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# The Windows endpoint baseline.
#
# Every control here is checkable from telemetry AI-ESO already collects. That
# constraint is the point: a benchmark listing hundreds of clauses the product
# cannot evaluate produces a report that is mostly "not assessed", which
# teaches people to skim it.
#
# Framework mappings are approximate by nature — published frameworks are prose
# and reasonable auditors disagree about which clause a technical setting
# satisfies. They are offered as a starting point for an assessor, not as a
# certification, and `describe_coverage` says so in the output.
# ----------------------------------------------------------------------


def _m(framework: Framework, clause: str, title: str) -> FrameworkMapping:
    return FrameworkMapping(framework, clause, title)


# ----------------------------------------------------------------------
# Evaluators that need more than a boolean lookup
# ----------------------------------------------------------------------

def _evaluate_signature_freshness(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-EP-004"
    defender = state.get("defender")
    if not isinstance(defender, dict):
        return _missing(control_id, "Defender status")

    ages = [
        defender.get("AntivirusSignatureAge"),
        defender.get("AntispywareSignatureAge"),
    ]
    numeric = [age for age in ages if isinstance(age, (int, float))]
    if not numeric:
        return _missing(control_id, "signature age")

    worst = max(numeric)
    if worst <= 3:
        status = ControlStatus.COMPLIANT
        reason = None
    elif worst <= 7:
        # Between the target and the failure point. Reported as partial rather
        # than either extreme: it is drifting and worth a look, but calling it
        # a breach would put it alongside genuinely unprotected hosts.
        status = ControlStatus.PARTIAL
        reason = f"Definitions are {int(worst)} days old; the target is 3 days or fewer."
    else:
        status = ControlStatus.NON_COMPLIANT
        reason = f"Definitions are {int(worst)} days old — beyond the 7-day limit."

    return ControlResult(
        control_id=control_id,
        status=status,
        evidence=[f"Oldest definition age: {int(worst)} days"],
        reason=reason,
        observed={"signature_age_days": worst},
    )


def _evaluate_firewall_profiles(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-NET-001"
    profiles = state.get("firewall_profiles")
    if not isinstance(profiles, list) or not profiles:
        return _missing(control_id, "firewall profile state")

    disabled = [
        str(profile.get("Name", "unknown"))
        for profile in profiles
        if isinstance(profile, dict) and profile.get("Enabled") in (False, 0, "False")
    ]
    evidence = [
        f"{profile.get('Name')}: enabled={profile.get('Enabled')}"
        for profile in profiles
        if isinstance(profile, dict)
    ]

    if not disabled:
        return ControlResult(control_id, ControlStatus.COMPLIANT, evidence=evidence)

    # All three off is a different situation from one off, and an assessment
    # that reports them identically hides which hosts are genuinely exposed.
    status = (
        ControlStatus.NON_COMPLIANT
        if len(disabled) == len(profiles)
        else ControlStatus.PARTIAL
    )
    return ControlResult(
        control_id=control_id,
        status=status,
        evidence=evidence,
        reason=f"Firewall disabled for profile(s): {', '.join(disabled)}.",
        observed={"disabled_profiles": disabled},
    )


def _evaluate_default_inbound(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-NET-002"
    profiles = state.get("firewall_profiles")
    if not isinstance(profiles, list) or not profiles:
        return _missing(control_id, "firewall profile state")

    permissive = [
        str(profile.get("Name", "unknown"))
        for profile in profiles
        if isinstance(profile, dict)
        and profile.get("DefaultInboundAction") in ("Allow", 2)
    ]
    if not permissive:
        return ControlResult(
            control_id,
            ControlStatus.COMPLIANT,
            evidence=["All profiles block inbound traffic by default"],
        )
    return ControlResult(
        control_id=control_id,
        status=ControlStatus.NON_COMPLIANT,
        evidence=[f"Allow-by-default profiles: {', '.join(permissive)}"],
        reason=(
            "Unsolicited inbound connections are permitted by default, so any "
            "service that starts listening becomes immediately reachable."
        ),
        observed={"permissive_profiles": permissive},
    )


def _evaluate_scan_exclusions(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-EP-005"
    exclusions = state.get("defender_exclusions")
    if not isinstance(exclusions, dict):
        return _missing(control_id, "Defender exclusions")

    paths = exclusions.get("ExclusionPath") or []
    if isinstance(paths, str):
        paths = [paths]

    # A drive root or a profile root excludes a region of the filesystem large
    # enough to hide anything. Narrow, documented exclusions are ordinary.
    overly_broad = [
        str(path)
        for path in paths
        if isinstance(path, str)
        and (
            len(path.strip("\\/")) <= 3
            or path.lower().rstrip("\\/") in (r"c:\users", r"c:\programdata", r"c:\windows")
        )
    ]

    if not overly_broad:
        return ControlResult(
            control_id,
            ControlStatus.COMPLIANT,
            evidence=[f"{len(paths)} scan exclusion(s), none covering a broad root"],
            observed={"exclusion_count": len(paths)},
        )
    return ControlResult(
        control_id=control_id,
        status=ControlStatus.NON_COMPLIANT,
        evidence=[f"Broad exclusions: {', '.join(overly_broad[:10])}"],
        reason=(
            "Excluding an entire drive or profile root creates a region where "
            "malware can be stored and executed without inspection."
        ),
        observed={"overly_broad": overly_broad[:20]},
    )


_DEPRECATED_PROTOCOLS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")


def _evaluate_tls_protocols(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-CRY-001"
    schannel = state.get("schannel_protocols")
    # The collector returns one row per registry subkey — {Path, Enabled,
    # DisabledByDefault} — not a name-to-flag map. An absent key means "OS
    # default", which differs by Windows version, so only what is explicitly
    # enabled is treated as a failure.
    if not isinstance(schannel, list):
        return _missing(control_id, "SCHANNEL protocol configuration")

    deprecated: list[str] = []
    for row in schannel:
        if not isinstance(row, dict):
            continue
        path = str(row.get("Path") or "")
        enabled = row.get("Enabled")
        # Enabled is a REG_DWORD: 1 permits the protocol, 0 disables it, and
        # absent leaves it to the OS default.
        if enabled in (1, "1", True) and any(old in path for old in _DEPRECATED_PROTOCOLS):
            matched = next(old for old in _DEPRECATED_PROTOCOLS if old in path)
            role = "Client" if path.rstrip("\\").endswith("Client") else "Server"
            deprecated.append(f"{matched} ({role})")

    deprecated = sorted(set(deprecated))
    if not deprecated:
        return ControlResult(
            control_id,
            ControlStatus.COMPLIANT,
            evidence=["No deprecated TLS or SSL protocol is enabled"],
        )
    return ControlResult(
        control_id=control_id,
        status=ControlStatus.NON_COMPLIANT,
        evidence=[f"Enabled deprecated protocols: {', '.join(deprecated)}"],
        reason=(
            "Deprecated transport protocols remain enabled and can be negotiated "
            "by a downgrade attack even where modern protocols are available."
        ),
        observed={"deprecated_protocols": deprecated},
    )


def _evaluate_disk_encryption(state: dict[str, Any]) -> ControlResult:
    control_id = "AIESO-DAT-001"
    volumes = state.get("bitlocker_volumes")
    # An empty list means the BitLocker feature is not installed, which is not
    # the same as "encryption is off" — the disk may be protected by something
    # else entirely. Reported as an evidence gap for an assessor to close.
    if not isinstance(volumes, list) or not volumes:
        return _missing(control_id, "volume encryption status")

    # Only fixed volumes. A removable drive that happens to be plugged in is
    # not the endpoint's data at rest, and failing a laptop because someone
    # inserted a USB stick would make the control meaningless.
    fixed = [
        volume
        for volume in volumes
        if isinstance(volume, dict)
        and str(volume.get("VolumeType", "")).lower() in ("fixed", "operatingsystem", "")
    ]
    if not fixed:
        return _missing(control_id, "fixed volume encryption status")

    unencrypted = [
        str(volume.get("MountPoint", "?"))
        for volume in fixed
        if str(volume.get("ProtectionStatus", "")).lower() not in ("on", "1", "true")
    ]
    volumes = fixed
    if not unencrypted:
        return ControlResult(
            control_id,
            ControlStatus.COMPLIANT,
            evidence=[f"{len(volumes)} volume(s) encrypted"],
        )
    return ControlResult(
        control_id=control_id,
        status=ControlStatus.NON_COMPLIANT,
        evidence=[f"Unencrypted volume(s): {', '.join(unencrypted)}"],
        reason=(
            "Data at rest is readable by anyone with physical access to the "
            "device or its disk."
        ),
        observed={"unencrypted_volumes": unencrypted},
    )


# ----------------------------------------------------------------------
# The baseline
# ----------------------------------------------------------------------

BASELINE: tuple[Control, ...] = (
    Control(
        control_id="AIESO-EP-001",
        title="Real-time malware protection is enabled",
        description="Files must be scanned as they are written and executed.",
        rationale=(
            "Without real-time scanning, malware executes and completes its work "
            "before any scheduled scan would notice it. Attackers disable this "
            "early, so it is both a control and an intrusion indicator."
        ),
        remediation="Enable Microsoft Defender real-time protection and turn on tamper protection.",
        severity="critical",
        mappings=(
            _m(Framework.CIS_WINDOWS, "10.1", "Ensure real-time protection is enabled"),
            _m(Framework.ISO_27001, "A.8.7", "Protection against malware"),
            _m(Framework.NIST_CSF, "PR.PS-05", "Malicious code prevention"),
            _m(Framework.PCI_DSS, "5.2.1", "Anti-malware deployed on all systems"),
            _m(Framework.HIPAA, "164.308(a)(5)(ii)(B)", "Protection from malicious software"),
        ),
        evaluator=_boolean_control(
            "AIESO-EP-001", "defender", "RealTimeProtectionEnabled", True,
            "Real-time protection is enabled.",
            "Real-time protection is disabled, so files are not inspected on write or execution.",
        ),
    ),
    Control(
        control_id="AIESO-EP-002",
        title="Anti-malware engine is active",
        description="The antivirus engine must be running.",
        rationale=(
            "An endpoint with the engine off has no malware detection at all, "
            "regardless of what other Defender settings report."
        ),
        remediation="Re-enable the Microsoft Defender antivirus engine.",
        severity="critical",
        mappings=(
            _m(Framework.CIS_WINDOWS, "10.2", "Ensure antivirus is enabled"),
            _m(Framework.ISO_27001, "A.8.7", "Protection against malware"),
            _m(Framework.NIST_CSF, "PR.PS-05", "Malicious code prevention"),
            _m(Framework.SOC2, "CC6.8", "Prevention of malicious software"),
        ),
        evaluator=_boolean_control(
            "AIESO-EP-002", "defender", "AntivirusEnabled", True,
            "The antivirus engine is active.",
            "The antivirus engine is inactive; no malware scanning is taking place.",
        ),
    ),
    Control(
        control_id="AIESO-EP-003",
        title="Tamper protection is enabled",
        description="Security settings must resist modification by local processes.",
        rationale=(
            "Without tamper protection, malware can silently disable scanning or "
            "add exclusions — turning every other endpoint control into one an "
            "attacker can switch off on arrival."
        ),
        remediation="Enable Defender tamper protection, ideally enforced by policy.",
        severity="high",
        mappings=(
            _m(Framework.CIS_WINDOWS, "10.5", "Ensure tamper protection is enabled"),
            _m(Framework.ISO_27001, "A.8.9", "Configuration management"),
            _m(Framework.NIST_CSF, "PR.PS-01", "Configuration management practices"),
        ),
        evaluator=_boolean_control(
            "AIESO-EP-003", "defender", "IsTamperProtected", True,
            "Tamper protection is enabled.",
            "Tamper protection is disabled; local processes can alter security settings.",
        ),
    ),
    Control(
        control_id="AIESO-EP-004",
        title="Malware definitions are current",
        description="Definitions must be no more than three days old.",
        rationale=(
            "Stale signatures leave the endpoint unable to recognize recently "
            "identified malware families while still reporting itself protected."
        ),
        remediation="Confirm the endpoint can reach Windows Update or the configured definition source.",
        severity="high",
        mappings=(
            _m(Framework.CIS_WINDOWS, "10.3", "Ensure definitions are up to date"),
            _m(Framework.ISO_27001, "A.8.7", "Protection against malware"),
            _m(Framework.PCI_DSS, "5.3.1", "Anti-malware kept current"),
        ),
        evaluator=_evaluate_signature_freshness,
    ),
    Control(
        control_id="AIESO-EP-005",
        title="Scan exclusions are narrowly scoped",
        description="No exclusion may cover a drive root or user profile root.",
        rationale=(
            "A broad exclusion creates a region of the filesystem that is never "
            "inspected. Attackers add them deliberately, and an inherited one "
            "from a vendor guide is just as exploitable."
        ),
        remediation="Replace broad exclusions with specific paths and document the justification for each.",
        severity="high",
        mappings=(
            _m(Framework.CIS_WINDOWS, "10.4", "Ensure exclusions are justified"),
            _m(Framework.ISO_27001, "A.8.7", "Protection against malware"),
            _m(Framework.SOC2, "CC6.8", "Prevention of malicious software"),
        ),
        evaluator=_evaluate_scan_exclusions,
    ),
    Control(
        control_id="AIESO-NET-001",
        title="Host firewall is enabled on every profile",
        description="Domain, Private, and Public firewall profiles must all be on.",
        rationale=(
            "A disabled profile exposes every listening service the moment that "
            "profile becomes active — the Public profile most of all, since it "
            "applies on untrusted networks."
        ),
        remediation="Enable Windows Firewall for all three profiles.",
        severity="critical",
        mappings=(
            _m(Framework.CIS_WINDOWS, "9.1.1", "Ensure firewall state is On"),
            _m(Framework.ISO_27001, "A.8.20", "Network security"),
            _m(Framework.NIST_CSF, "PR.IR-01", "Network integrity protection"),
            _m(Framework.PCI_DSS, "1.2.1", "Network security controls configured"),
        ),
        evaluator=_evaluate_firewall_profiles,
    ),
    Control(
        control_id="AIESO-NET-002",
        title="Inbound traffic is denied by default",
        description="Every firewall profile must block unsolicited inbound connections.",
        rationale=(
            "Allow-by-default inverts the security model: every service that "
            "starts listening is immediately reachable, whether or not anyone "
            "intended to expose it."
        ),
        remediation="Set the default inbound action to Block on all profiles and permit only required services.",
        severity="high",
        mappings=(
            _m(Framework.CIS_WINDOWS, "9.1.2", "Ensure inbound connections are blocked"),
            _m(Framework.ISO_27001, "A.8.20", "Network security"),
            _m(Framework.NIST_CSF, "PR.IR-01", "Network integrity protection"),
            _m(Framework.PCI_DSS, "1.2.1", "Network security controls configured"),
        ),
        evaluator=_evaluate_default_inbound,
    ),
    Control(
        control_id="AIESO-CRY-001",
        title="Deprecated TLS and SSL protocols are disabled",
        description="SSL 2.0/3.0 and TLS 1.0/1.1 must not be enabled.",
        rationale=(
            "A deprecated protocol left enabled can be negotiated by a downgrade "
            "attack even when a modern one is available, so its mere presence "
            "undermines the newer protocol beside it."
        ),
        remediation="Disable the deprecated protocols in the SCHANNEL registry configuration.",
        severity="high",
        mappings=(
            _m(Framework.CIS_WINDOWS, "18.9", "Ensure deprecated protocols are disabled"),
            _m(Framework.ISO_27001, "A.8.24", "Use of cryptography"),
            _m(Framework.NIST_CSF, "PR.DS-02", "Data-in-transit protection"),
            _m(Framework.PCI_DSS, "4.2.1", "Strong cryptography for transmission"),
        ),
        evaluator=_evaluate_tls_protocols,
    ),
    Control(
        control_id="AIESO-DAT-001",
        title="Disk encryption is enabled on all volumes",
        description="Every fixed volume must be encrypted at rest.",
        rationale=(
            "Without full-disk encryption, a lost or stolen device exposes every "
            "file on it to anyone who can remove the disk — no operating system "
            "control is involved."
        ),
        remediation="Enable BitLocker on all fixed volumes and escrow the recovery keys.",
        severity="critical",
        mappings=(
            _m(Framework.CIS_WINDOWS, "18.10.9", "Ensure BitLocker is enabled"),
            _m(Framework.ISO_27001, "A.8.24", "Use of cryptography"),
            _m(Framework.NIST_CSF, "PR.DS-01", "Data-at-rest protection"),
            _m(Framework.HIPAA, "164.312(a)(2)(iv)", "Encryption and decryption"),
            _m(Framework.GDPR, "Art. 32(1)(a)", "Encryption of personal data"),
            _m(Framework.PCI_DSS, "3.5.1", "Stored account data rendered unreadable"),
        ),
        evaluator=_evaluate_disk_encryption,
    ),
)


BASELINE_BY_ID: dict[str, Control] = {control.control_id: control for control in BASELINE}


def controls_for(framework: Optional[Framework] = None) -> tuple[Control, ...]:
    """Every control, or only those mapping to one framework."""
    if framework is None:
        return BASELINE
    return tuple(
        control for control in BASELINE if framework in control.frameworks()
    )


def supported_frameworks() -> tuple[Framework, ...]:
    seen: dict[Framework, None] = {}
    for control in BASELINE:
        for framework in control.frameworks():
            seen.setdefault(framework, None)
    return tuple(seen)


def describe_coverage(framework: Framework) -> dict[str, Any]:
    """
    What this baseline does and does not cover for a framework.

    The caveat is part of the output rather than a footnote in documentation.
    A compliance report that presents partial technical coverage as an
    assessment of the framework is actively misleading — most clauses concern
    process and governance that no endpoint agent can observe.
    """
    covered = controls_for(framework)
    clauses = sorted({m.clause for c in covered for m in c.mappings if m.framework is framework})
    return {
        "framework": framework.value,
        "controls": len(covered),
        "clauses": clauses,
        "scope": (
            "Technical endpoint configuration only. These checks provide "
            "evidence toward the listed clauses; they do not by themselves "
            "assess the framework, most of which covers governance, process, "
            "and organizational controls that cannot be observed from an "
            "endpoint. Mappings are a starting point for an assessor, not a "
            "certification."
        ),
    }

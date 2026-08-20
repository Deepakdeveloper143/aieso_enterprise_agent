"""
Asset-identity resolution.

The value of this layer is correlating one machine seen under different names.
Its danger is merging two machines that are not the same. Both are tested, and
the second matters more: a false merge sends a responder to contain the wrong
host, which is worse than a missed link.
"""
from __future__ import annotations

import pytest

from app.core.base_agent import AgentFinding
from app.orchestration.asset_identity import (
    AssetResolver,
    canonical_identifier,
    normalize_ip,
    normalize_mac,
    short_hostname,
)
from app.orchestration.correlation import correlate
from app.orchestration.scheduler import TaskOutcome


# ======================================================================
# Normalizers
# ======================================================================

def test_ipv4_forms_collapse_to_one():
    assert normalize_ip("192.168.1.10") == "192.168.1.10"
    # Leading-zero octets are refused by ipaddress (octal ambiguity), so this
    # is None rather than a wrong guess — the same conservative call the threat
    # feed makes.
    assert normalize_ip("192.168.001.010") is None
    assert normalize_ip("not-an-ip") is None


def test_ipv6_forms_collapse_to_one():
    a = normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001")
    b = normalize_ip("2001:db8::1")
    assert a == b == "2001:db8::1"


def test_mac_forms_normalize():
    assert normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("not-a-mac") is None


def test_fqdn_and_short_name_share_a_canonical():
    assert short_hostname("HOST-001") == "host-001"
    assert short_hostname("host-001.corp.local") == "host-001"
    assert short_hostname("HOST-001.CORP.LOCAL") == "host-001"


def test_an_ip_is_not_a_hostname():
    # "10.0.0.1" has dots but its first label "10" must never become a host key.
    assert short_hostname("10.0.0.1") is None
    assert short_hostname("10") is None


def test_a_mislabelled_ip_field_is_classified_as_what_it_is():
    # An agent that puts a hostname in an "ip" field gets it classified as a
    # hostname, because later comparisons rely on the classification, not the
    # label.
    assert canonical_identifier("ip", "web-server-01") == ("hostname", "web-server-01")
    assert canonical_identifier("ip", "192.168.1.10") == ("ip", "192.168.1.10")


# ======================================================================
# The resolver — linking on evidence
# ======================================================================

def test_co_occurring_identifiers_link():
    """A finding carrying both an IP and a hostname is the evidence."""
    r = AssetResolver()
    r.observe({("ip", "192.168.1.10"), ("hostname", "host-001")})

    # Both now resolve to the same representative.
    assert r.canonical("ip", "192.168.1.10") == r.canonical("hostname", "host-001")


def test_a_lone_identifier_links_to_nothing():
    r = AssetResolver()
    r.observe({("ip", "192.168.1.10")})
    r.observe({("hostname", "host-002")})
    # Never seen together, so never merged.
    assert r.canonical("ip", "192.168.1.10") != r.canonical("hostname", "host-002")


def test_transitive_linking_across_findings():
    """
    IP↔hostname in one finding, hostname↔MAC in another: all three are one
    asset, because each link is separately evidenced.
    """
    r = AssetResolver()
    r.observe({("ip", "10.0.0.5"), ("hostname", "db-01")})
    r.observe({("hostname", "db-01"), ("mac", "aa:bb:cc:dd:ee:ff")})

    rep = r.canonical("ip", "10.0.0.5")
    assert rep == r.canonical("mac", "aa:bb:cc:dd:ee:ff")


def test_two_unrelated_ips_never_merge():
    r = AssetResolver()
    r.observe({("ip", "192.168.1.10"), ("hostname", "host-a")})
    r.observe({("ip", "192.168.1.20"), ("hostname", "host-b")})
    assert r.canonical("ip", "192.168.1.10") != r.canonical("ip", "192.168.1.20")


def test_the_representative_prefers_a_hostname():
    """A report should name an asset the way a person would."""
    r = AssetResolver()
    r.observe({("ip", "10.0.0.5"), ("hostname", "db-01"), ("mac", "aa:bb:cc:dd:ee:ff")})
    kind, _ = r.canonical("ip", "10.0.0.5")
    assert kind == "hostname"


# ======================================================================
# End to end through correlate()
# ======================================================================

def _finding(title, severity="high", asset=None, raw=None):
    return AgentFinding(
        finding_type="x",
        severity=severity,
        title=title,
        description="…",
        asset_path=asset,
        raw_data=raw or {},
    )


def _outcome(key, agent, findings):
    return TaskOutcome(key=key, agent_type=agent, status="succeeded", findings=findings)


def test_ip_and_hostname_for_the_same_host_correlate_across_agents():
    """
    The whole point. The network agent reports the host by IP; a later finding
    ties that IP to a hostname; the security agent reports the same host by
    hostname. Without resolution these are two unrelated findings.
    """
    outcomes = {
        "net": _outcome(
            "net", "network",
            [_finding("Beacon", "high", raw={"ip": "192.168.1.10", "hostname": "FIN-01"})],
        ),
        "host": _outcome(
            "host", "security",
            [_finding("Bad process", "critical", raw={"hostname": "fin-01"})],
        ),
    }
    resolved = correlate(outcomes, resolve_assets=True)
    assert len(resolved) == 1
    assert resolved[0].kind == "asset_identity"
    assert sorted(resolved[0].agents) == ["network", "security"]
    # Named by hostname, not IP.
    assert resolved[0].key == "fin-01"

    # And the exact-match default does NOT link them — proof the resolution is
    # what did the work, not a coincidence of strings.
    assert correlate(outcomes) == []


def test_unrelated_hosts_do_not_correlate_even_across_agents():
    outcomes = {
        "net": _outcome(
            "net", "network",
            [_finding("A", "high", raw={"ip": "192.168.1.10", "hostname": "host-a"})],
        ),
        "host": _outcome(
            "host", "security",
            [_finding("B", "high", raw={"ip": "192.168.1.99", "hostname": "host-b"})],
        ),
    }
    assert correlate(outcomes, resolve_assets=True) == []


def test_fqdn_and_short_hostname_correlate():
    outcomes = {
        "a": _outcome("a", "network", [_finding("A", "high", raw={"hostname": "web-01.corp.local"})]),
        "b": _outcome("b", "security", [_finding("B", "high", raw={"hostname": "WEB-01"})]),
    }
    resolved = correlate(outcomes, resolve_assets=True)
    assert len(resolved) == 1
    assert resolved[0].key == "web-01"


def test_a_file_hash_stays_an_indicator_not_an_asset():
    """A hash identifies a thing seen, not the host it was seen on."""
    outcomes = {
        "a": _outcome("a", "security", [_finding("A", "high", raw={"sha256": "abc123"})]),
        "b": _outcome("b", "threat_intel", [_finding("B", "critical", raw={"sha256": "abc123"})]),
    }
    resolved = correlate(outcomes, resolve_assets=True)
    assert len(resolved) == 1
    assert resolved[0].kind == "indicator"


def test_device_id_and_ip_link_when_seen_together():
    outcomes = {
        "a": _outcome(
            "a", "management",
            [_finding("A", "high", raw={"device_id": "EP-4417", "ip": "10.1.1.1"})],
        ),
        "b": _outcome("b", "security", [_finding("B", "critical", raw={"device_id": "ep-4417"})]),
    }
    resolved = correlate(outcomes, resolve_assets=True)
    assert len(resolved) == 1
    assert sorted(resolved[0].agents) == ["management", "security"]

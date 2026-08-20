from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.agents.threat_intel import (
    Confidence,
    Indicator,
    IndicatorStore,
    IndicatorType,
    ThreatIntelligenceAgent,
    ThreatIntelligenceService,
    Vulnerability,
    VulnerabilityCatalogue,
    classify,
    extract_cve_ids,
    load_feed,
    normalize,
)
from app.agents.threat_intel import mitre
from app.core.base_agent import AgentFinding, AgentTask


def _finding(**overrides) -> AgentFinding:
    defaults = dict(
        finding_type="suspicious_process",
        severity="medium",
        title="Unusual process",
        description="A process behaved unexpectedly.",
    )
    defaults.update(overrides)
    return AgentFinding(**defaults)


# ======================================================================
# Indicator classification
# ======================================================================

@pytest.mark.parametrize(
    "value,expected",
    [
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IndicatorType.FILE_HASH),
        ("d41d8cd98f00b204e9800998ecf8427e", IndicatorType.FILE_HASH),
        ("203.0.113.7", IndicatorType.IPV4),
        ("2001:db8::1", IndicatorType.IPV6),
        ("evil.example.com", IndicatorType.DOMAIN),
        ("https://evil.example.com/p", IndicatorType.URL),
        ("attacker@example.com", IndicatorType.EMAIL),
        ("", None),
        ("not a value", None),
    ],
)
def test_values_are_classified_by_shape(value, expected):
    assert classify(value) is expected


def test_a_bare_integer_is_not_mistaken_for_an_address():
    """
    `ipaddress.ip_address("12345")` is a valid IPv4. Without the dotted-form
    guard, a truncated hash would be filed as a network indicator.
    """
    assert classify("12345") is None


def test_normalization_makes_equal_things_compare_equal():
    assert normalize("ABC123", IndicatorType.FILE_HASH) == "abc123"
    assert normalize("Evil.Example.COM.", IndicatorType.DOMAIN) == "evil.example.com"
    assert normalize(" 203.0.113.7 ", IndicatorType.IPV4) == "203.0.113.7"


def test_leading_zero_addresses_are_left_unparsed_rather_than_guessed():
    """
    Python refuses "203.000.113.007" because leading zeros are ambiguously
    octal — a long-standing parser-confusion vector. Interpreting them here
    would be reintroducing that bug inside a security product, so the value is
    passed through unchanged and `IndicatorStore.add` warns that it can never
    match.
    """
    assert normalize("203.000.113.007", IndicatorType.IPV4) == "203.000.113.007"


def test_a_non_canonical_address_indicator_is_warned_about(caplog):
    store = IndicatorStore()
    with caplog.at_level("WARNING"):
        store.add(_indicator("203.000.113.007", indicator_type=IndicatorType.IPV4))

    assert "never match" in caplog.text
    # Stored, but inert — it cannot match the canonical form a scanner reports.
    assert store.lookup("203.0.113.7") is None


# ======================================================================
# Indicator store
# ======================================================================

def _indicator(value: str, **kwargs) -> Indicator:
    defaults = dict(
        indicator_type=classify(value) or IndicatorType.DOMAIN,
        confidence=Confidence.HIGH,
        source="test-feed",
    )
    defaults.update(kwargs)
    return Indicator(value=value, **defaults)


def test_an_exact_indicator_matches():
    store = IndicatorStore()
    store.add(_indicator("203.0.113.7"))

    match = store.lookup("203.0.113.7", field="remote_address")
    assert match is not None
    assert match.matched_field == "remote_address"
    assert store.lookup("203.0.113.8") is None


def test_an_address_matches_a_network_indicator():
    store = IndicatorStore()
    store.add(_indicator("203.0.113.0/24", indicator_type=IndicatorType.IPV4))
    assert store.lookup("203.0.113.99") is not None
    assert store.lookup("198.51.100.1") is None


def test_the_most_specific_network_wins():
    """
    A /32 naming one host is a stronger statement than a /16 covering a whole
    hosting provider, and reporting the broad one attaches the wrong
    description to the match.
    """
    store = IndicatorStore()
    store.add(
        _indicator("203.0.0.0/16", indicator_type=IndicatorType.IPV4, description="broad")
    )
    store.add(
        _indicator("203.0.113.7/32", indicator_type=IndicatorType.IPV4, description="specific")
    )
    match = store.lookup("203.0.113.7")
    assert match is not None
    assert match.indicator.description == "specific"


def test_a_wildcard_domain_matches_subdomains():
    store = IndicatorStore()
    store.add(_indicator("*.evil.example", indicator_type=IndicatorType.DOMAIN))
    assert store.lookup("c2.evil.example") is not None
    assert store.lookup("good.example") is None


def test_an_expired_indicator_never_matches():
    """
    Indicators rot. An IP that hosted a C2 six months ago is very likely
    someone's legitimate service today.
    """
    store = IndicatorStore()
    store.add(
        _indicator(
            "203.0.113.7",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
    )
    assert store.lookup("203.0.113.7") is None
    assert store.size == 0


def test_a_duplicate_keeps_the_stronger_confidence():
    store = IndicatorStore()
    store.add(_indicator("203.0.113.7", confidence=Confidence.LOW, source="community"))
    store.add(_indicator("203.0.113.7", confidence=Confidence.CONFIRMED, source="internal"))

    match = store.lookup("203.0.113.7")
    assert match is not None
    assert match.indicator.confidence is Confidence.CONFIRMED


def test_a_malformed_feed_row_does_not_discard_the_batch():
    store = IndicatorStore()
    loaded = load_feed(
        store,
        [
            {"value": "203.0.113.7"},
            {"value": ""},
            {"value": "!!!not an indicator!!!"},
            {"value": "evil.example.com", "confidence": "nonsense"},
        ],
        source="vendor",
    )
    assert loaded == 2
    assert store.lookup("203.0.113.7") is not None
    assert store.lookup("evil.example.com") is not None


# ======================================================================
# MITRE mapping
# ======================================================================

def test_a_known_technique_resolves_with_its_tactic():
    described = mitre.describe("T1547.001")
    assert described["tactic"] == "Persistence"
    assert described["grants_persistence"] is True
    assert "attack.mitre.org" in str(described["reference"])


def test_an_uncatalogued_subtechnique_falls_back_to_its_parent():
    """
    An uncatalogued sub-technique is a gap in our catalogue, not in the
    detection — the parent's tactic and meaning are still correct.
    """
    described = mitre.describe("T1059.999")
    assert described["technique_id"] == "T1059"
    assert described["tactic"] == "Execution"


def test_an_unknown_technique_describes_as_empty_rather_than_guessing():
    assert mitre.describe("T9999") == {}
    assert mitre.describe(None) == {}
    assert mitre.lookup("not-a-technique") is None


def test_kill_chain_positions_are_ordered():
    assert mitre.kill_chain_position("Initial Access") < mitre.kill_chain_position(
        "Persistence"
    )
    assert mitre.kill_chain_position("Persistence") < mitre.kill_chain_position("Impact")
    assert mitre.kill_chain_position("Nonsense") is None


# ======================================================================
# Vulnerabilities
# ======================================================================

def test_cve_ids_are_recovered_from_prose():
    """Scanners often name a CVE in a description without setting the field."""
    assert extract_cve_ids("Affected by CVE-2021-34527 and cve-2020-1472.") == (
        "CVE-2021-34527",
        "CVE-2020-1472",
    )
    assert extract_cve_ids("no identifiers here") == ()


def test_active_exploitation_outranks_a_higher_score():
    """
    Ordering by CVSS alone is how teams patch the theoretical vulnerability
    before the one being used against them today.
    """
    exploited = Vulnerability("CVE-2021-1", "t", "d", cvss_score=7.5, is_known_exploited=True)
    theoretical = Vulnerability("CVE-2021-2", "t", "d", cvss_score=9.8)

    assert exploited.remediation_priority == "immediate"
    assert theoretical.remediation_priority == "urgent"


def test_severity_is_derived_from_the_score():
    assert Vulnerability("CVE-1", "t", "d", cvss_score=9.5).severity == "critical"
    assert Vulnerability("CVE-1", "t", "d", cvss_score=7.0).severity == "high"
    assert Vulnerability("CVE-1", "t", "d").severity == "unknown"


# ======================================================================
# Enrichment
# ======================================================================

def test_a_known_exploited_cve_escalates_the_finding():
    service = ThreatIntelligenceService()
    finding = _finding(
        finding_type="vulnerability",
        severity="medium",
        description="Host exposes SMBv1 (CVE-2017-0144).",
    )

    enrichment = service.enrich(finding)
    enrichment.apply_to(finding)

    assert finding.severity == "critical"
    assert finding.cve_id == "CVE-2017-0144"
    assert "known_exploited" in finding.tags
    assert enrichment.has_active_exploitation is True


def test_enrichment_never_lowers_severity():
    """
    A scanner inspected the actual host; a feed did not. Letting stale
    intelligence downgrade a local observation would quietly remove real issues
    from the approval queue.
    """
    service = ThreatIntelligenceService()
    finding = _finding(severity="critical", mitre_technique="T1057")

    service.enrich(finding).apply_to(finding)
    assert finding.severity == "critical"


def test_enrichment_only_fills_fields_the_scanner_left_blank():
    service = ThreatIntelligenceService()
    finding = _finding(
        finding_type="vulnerability",
        description="CVE-2017-0144 present.",
        mitre_tactic="Custom Tactic",
    )
    service.enrich(finding).apply_to(finding)

    # The scanner looked at the evidence and named this; enrichment did not.
    assert finding.mitre_tactic == "Custom Tactic"


def test_enrichment_is_namespaced_in_raw_data():
    service = ThreatIntelligenceService()
    finding = _finding(
        finding_type="vulnerability",
        description="CVE-2017-0144.",
        raw_data={"pid": 1234},
    )
    service.enrich(finding).apply_to(finding)

    assert finding.raw_data["pid"] == 1234
    assert "threat_intelligence" in finding.raw_data


def test_a_confirmed_indicator_escalates_and_marks_an_active_incident():
    store = IndicatorStore()
    store.add(
        _indicator(
            "203.0.113.7",
            confidence=Confidence.CONFIRMED,
            source="internal-ir",
            malware_family="Cobalt Strike",
        )
    )
    service = ThreatIntelligenceService(indicators=store, load_baseline=False)

    finding = _finding(
        finding_type="network_anomaly",
        severity="low",
        raw_data={"remote_address": "203.0.113.7"},
    )
    enrichment = service.enrich(finding)
    enrichment.apply_to(finding)

    assert finding.severity == "critical"
    assert "ioc_match" in finding.tags
    assert "active_incident" in finding.tags
    assert "malware:cobalt strike" in finding.tags


def test_a_low_confidence_match_is_labelled_as_corroboration():
    """
    Otherwise every match reads as equally damning and analysts stop trusting
    the label entirely.
    """
    store = IndicatorStore()
    store.add(_indicator("203.0.113.7", confidence=Confidence.LOW, source="community"))
    service = ThreatIntelligenceService(indicators=store, load_baseline=False)

    finding = _finding(raw_data={"remote_address": "203.0.113.7"})
    enrichment = service.enrich(finding)

    assert enrichment.severity_uplift is None
    assert "low_confidence" in enrichment.added_tags


def test_candidate_values_come_from_named_fields_not_prose():
    """
    Scraping every string would test descriptive prose against the store, where
    a coincidental match — a version number parsing as an address — is both
    plausible and completely wrong.
    """
    store = IndicatorStore()
    store.add(_indicator("203.0.113.7"))
    service = ThreatIntelligenceService(indicators=store, load_baseline=False)

    finding = _finding(description="Connected to 203.0.113.7 repeatedly.")
    assert service.enrich(finding).indicator_matches == []

    finding = _finding(raw_data={"remote_address": "203.0.113.7"})
    assert len(service.enrich(finding).indicator_matches) == 1


def test_a_failing_enrichment_never_discards_the_finding():
    """Enrichment is additive; a bug in it must not lose a real observation."""

    class _Broken(ThreatIntelligenceService):
        def enrich(self, finding):
            raise RuntimeError("catalogue is corrupt")

    findings = [_finding(title="Real observation")]
    result = _Broken(load_baseline=False).enrich_all(findings)

    assert len(result) == 1
    assert result[0].title == "Real observation"


def test_nested_connection_detail_is_matched():
    store = IndicatorStore()
    store.add(_indicator("evil.example.com", indicator_type=IndicatorType.DOMAIN))
    service = ThreatIntelligenceService(indicators=store, load_baseline=False)

    finding = _finding(raw_data={"connection": {"domain": "evil.example.com"}})
    assert len(service.enrich(finding).indicator_matches) == 1


# ======================================================================
# Correlation agent
# ======================================================================

async def _run(agent: ThreatIntelligenceAgent, payload: dict) -> list[AgentFinding]:
    task = AgentTask(agent_type="threat_intel", payload=payload)
    return [finding async for finding in agent.execute(task)]


async def test_findings_across_attack_stages_are_correlated():
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "high", "title": "Encoded PowerShell", "mitre_technique": "T1059.001"},
                {"severity": "high", "title": "Run key", "mitre_technique": "T1547.001"},
                {"severity": "high", "title": "Defender off", "mitre_technique": "T1562.001"},
            ]
        },
    )
    correlated = [f for f in findings if f.raw_data["correlation_type"] == "kill_chain"]
    assert len(correlated) == 1
    assert correlated[0].severity == "critical"


async def test_the_correlation_does_not_claim_causation():
    """Presenting coincidence as a confirmed chain sends analysts down the wrong path."""
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "medium", "title": "a", "mitre_technique": "T1059.001"},
                {"severity": "medium", "title": "b", "mitre_technique": "T1547.001"},
                {"severity": "medium", "title": "c", "mitre_technique": "T1562.001"},
            ]
        },
    )
    description = findings[0].description
    assert "not evidence that one step caused the next" in description


async def test_a_single_tactic_is_not_a_kill_chain():
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "high", "title": f"finding {i}", "mitre_technique": "T1547.001"}
                for i in range(4)
            ]
        },
    )
    assert not [f for f in findings if f.raw_data["correlation_type"] == "kill_chain"]


async def test_too_few_findings_produce_no_correlation():
    """Two unrelated findings on a busy host are common, not a pattern."""
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "high", "title": "a", "mitre_technique": "T1059.001"},
                {"severity": "high", "title": "b", "mitre_technique": "T1547.001"},
            ]
        },
    )
    assert findings == []


async def test_one_asset_flagged_by_several_scanners_is_correlated():
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "high", "finding_type": "malware", "title": "a", "asset_path": r"C:\bad.exe"},
                {"severity": "high", "finding_type": "persistence", "title": "b", "asset_path": r"C:\bad.exe"},
                {"severity": "medium", "finding_type": "suspicious_process", "title": "c", "asset_path": r"C:\bad.exe"},
            ]
        },
    )
    shared = [f for f in findings if f.raw_data["correlation_type"] == "shared_asset"]
    assert len(shared) == 1
    assert shared[0].asset_path == r"C:\bad.exe"


async def test_one_scanner_being_thorough_is_not_corroboration():
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "high", "finding_type": "malware", "title": f"{i}", "asset_path": r"C:\a.exe"}
                for i in range(4)
            ]
        },
    )
    assert not [f for f in findings if f.raw_data["correlation_type"] == "shared_asset"]


async def test_correlation_severity_is_capped_at_one_band_above_its_parts():
    """A cluster of low-severity noise must not manufacture a critical."""
    agent = ThreatIntelligenceAgent()
    findings = await _run(
        agent,
        {
            "findings": [
                {"severity": "low", "title": "a", "mitre_technique": "T1059.001"},
                {"severity": "low", "title": "b", "mitre_technique": "T1547.001"},
                {"severity": "low", "title": "c", "mitre_technique": "T1562.001"},
            ]
        },
    )
    assert findings[0].severity == "medium"


async def test_an_empty_payload_produces_nothing():
    agent = ThreatIntelligenceAgent()
    assert await _run(agent, {}) == []
    assert await _run(agent, {"findings": "not a list"}) == []


async def test_the_agent_reports_that_it_does_not_read_the_host():
    health = await ThreatIntelligenceAgent().health_check()
    assert health["healthy"] is True
    assert health["reads_host"] is False

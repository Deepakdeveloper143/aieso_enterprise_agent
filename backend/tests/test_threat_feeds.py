"""
Loading threat feeds from disk.

File-based rather than fetched, because AI-ESO supports air-gapped deployment
and a loader that reached the internet would make the isolated case the
degraded one. These tests cover the two things that go wrong with file feeds:
formats that disagree, and files that are silently ignored.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.agents.threat_intel.feeds import (
    MAX_FEED_BYTES,
    load_feed_directory,
    load_indicator_feed,
    load_vulnerability_feed,
)
from app.agents.threat_intel.indicators import IndicatorStore, IndicatorType
from app.agents.threat_intel.service import ThreatIntelligenceService
from app.agents.threat_intel.vulnerabilities import VulnerabilityCatalogue


def _write(directory: Path, name: str, payload) -> Path:
    path = directory / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# ======================================================================
# Format tolerance
# ======================================================================

def test_a_cisa_kev_document_loads_with_its_own_key_names(tmp_path):
    """
    KEV wraps records in `vulnerabilities` and names fields `cveID`,
    `vulnerabilityName`, `shortDescription`. A loader that only accepts
    AI-ESO's own names is a loader that works with no real feed.
    """
    path = _write(
        tmp_path,
        "known_exploited_vulnerabilities.json",
        {
            "catalogVersion": "2026.08.13",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
                    "shortDescription": "JNDI lookup in logged strings permits RCE.",
                    "dueDate": "2021-12-24",
                    "dateAdded": "2021-12-10",
                }
            ],
        },
    )

    catalogue = VulnerabilityCatalogue()
    loaded, error = load_vulnerability_feed(catalogue, path)

    assert error is None
    assert loaded == 1
    entry = catalogue.lookup("CVE-2021-44228")
    assert entry is not None
    assert entry.title == "Apache Log4j2 Remote Code Execution"
    # KEV marks every entry as exploited by definition; losing that flag would
    # discard the only thing that made the import worth doing.
    assert entry.is_known_exploited is True
    assert entry.remediation_priority == "immediate"
    assert entry.kev_due_date is not None and entry.kev_due_date.year == 2021


def test_a_bare_list_loads(tmp_path):
    path = _write(
        tmp_path,
        "cve-export.json",
        [{"cve_id": "CVE-2020-0601", "title": "CryptoAPI spoofing", "cvss_score": 8.1}],
    )
    catalogue = VulnerabilityCatalogue()
    loaded, error = load_vulnerability_feed(catalogue, path)

    assert error is None and loaded == 1
    assert catalogue.lookup("CVE-2020-0601").cvss_score == 8.1


def test_a_document_with_no_recognizable_list_is_reported_not_silently_empty(tmp_path):
    path = _write(tmp_path, "cve-empty.json", {"metadata": {"generated": "today"}})
    loaded, error = load_vulnerability_feed(VulnerabilityCatalogue(), path)

    assert loaded == 0
    assert "no recognizable record list" in error


def test_malformed_json_returns_a_reason_rather_than_raising(tmp_path):
    path = tmp_path / "cve-broken.json"
    path.write_text("{not json", encoding="utf-8")

    loaded, error = load_vulnerability_feed(VulnerabilityCatalogue(), path)
    assert loaded == 0
    assert "not valid JSON" in error


def test_an_oversized_feed_is_refused_before_it_is_parsed(tmp_path, monkeypatch):
    monkeypatch.setattr("app.agents.threat_intel.feeds.MAX_FEED_BYTES", 10)
    path = _write(tmp_path, "cve-big.json", [{"cve_id": "CVE-2020-0601"}] * 5)

    loaded, error = load_vulnerability_feed(VulnerabilityCatalogue(), path)
    assert loaded == 0
    assert "limit" in error


# ======================================================================
# Indicators
# ======================================================================

def test_indicators_load_and_are_typed_from_their_own_shape(tmp_path):
    path = _write(
        tmp_path,
        "iocs.json",
        {
            "indicators": [
                {"value": "203.0.113.7", "confidence": "high", "source": "vendor-x"},
                {"value": "evil.example.test", "type": "domain"},
            ]
        },
    )
    store = IndicatorStore()
    loaded, error = load_indicator_feed(store, path)

    assert error is None and loaded == 2
    match = store.lookup("203.0.113.7")
    assert match is not None
    assert match.indicator.indicator_type is IndicatorType.IPV4
    assert match.indicator.source == "vendor-x"


def test_an_unknown_indicator_type_is_classified_rather_than_discarded(tmp_path):
    """
    A feed naming a type this build does not know is more likely a newer feed
    than a corrupt one, so the value is classified from its own shape.
    """
    path = _write(
        tmp_path,
        "ioc-future.json",
        [{"value": "203.0.113.9", "type": "ipv4-cidr-future"}],
    )
    store = IndicatorStore()
    loaded, error = load_indicator_feed(store, path)

    assert error is None and loaded == 1
    assert store.lookup("203.0.113.9") is not None


# ======================================================================
# Directory loading — the silent-skip problem
# ======================================================================

def test_a_directory_routes_files_by_name(tmp_path):
    _write(tmp_path, "kev.json", {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
    _write(tmp_path, "iocs.json", [{"value": "203.0.113.7"}])

    catalogue, store = VulnerabilityCatalogue(), IndicatorStore()
    result = load_feed_directory(tmp_path, catalogue, store)

    assert result.files_read == 2
    assert result.vulnerabilities_loaded == 1
    assert result.indicators_loaded == 1
    assert result.skipped == []


def test_an_unrecognized_filename_is_skipped_with_a_reason(tmp_path):
    """
    The failure this guards against: a directory whose files are all ignored
    looks identical to an empty one, and the operator believes their coverage
    improved.
    """
    _write(tmp_path, "threat-data.json", [{"cve_id": "CVE-2020-0601"}])

    result = load_feed_directory(tmp_path, VulnerabilityCatalogue(), IndicatorStore())

    assert result.files_read == 0
    assert len(result.skipped) == 1
    assert "matches no feed kind" in result.skipped[0]["reason"]
    # And the reason says what to rename it to.
    assert "'kev'" in result.skipped[0]["reason"]


def test_one_bad_file_does_not_abandon_the_good_ones(tmp_path):
    _write(tmp_path, "kev.json", {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
    (tmp_path / "cve-broken.json").write_text("{{{", encoding="utf-8")

    result = load_feed_directory(tmp_path, VulnerabilityCatalogue(), IndicatorStore())

    assert result.vulnerabilities_loaded == 1
    assert len(result.skipped) == 1


def test_a_missing_directory_is_reported_not_raised(tmp_path):
    result = load_feed_directory(
        tmp_path / "nope", VulnerabilityCatalogue(), IndicatorStore()
    )
    assert result.files_read == 0
    assert "not a directory" in result.skipped[0]["reason"]


# ======================================================================
# The service entry point
# ======================================================================

def test_loading_is_additive_so_a_partial_feed_cannot_reduce_coverage(tmp_path):
    """
    Clearing first would mean a truncated download silently removed detection
    the platform already had.
    """
    service = ThreatIntelligenceService()
    baseline = service.stats()["vulnerabilities"]["total"]
    assert baseline > 0

    _write(tmp_path, "kev.json", {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
    outcome = service.load_feeds(str(tmp_path))

    assert outcome["loaded"] is True
    assert outcome["vulnerabilities"]["total"] == baseline + 1


def test_no_configured_directory_says_so_rather_than_failing():
    service = ThreatIntelligenceService()
    outcome = service.load_feeds("")

    assert outcome["loaded"] is False
    assert "built-in baseline" in outcome["reason"]
    # Stats are still returned, so a caller can see what coverage does exist.
    assert outcome["vulnerabilities"]["total"] > 0

"""
AI-ESO Threat Intelligence Agent.

Adds external context to findings other agents produced. It never inspects a
host, which is the constraint that shapes everything here: with no evidence of
its own, anything this layer asserted independently would be a claim with
nothing behind it.

Two distinct paths, deliberately separated:

- `ThreatIntelligenceService` enriches individual findings inline during
  ingestion — IOC matches, CVE context, MITRE mapping. It runs *before* the
  workflow threshold is evaluated, so an IOC match can raise a finding into the
  approval queue rather than arriving after that decision was made.
- `ThreatIntelligenceAgent` correlates *across* findings, reporting patterns no
  single scanner is positioned to see.

Everything is local and synchronous. AI-ESO supports air-gapped deployment, and
enrichment that silently does nothing without internet access would make
findings look less serious on exactly the networks that are most isolated.
Feeds are loaded explicitly through `load_feed` / `load_catalogue`.

Enrichment can raise a finding's severity but never lowers it. A scanner
inspected the actual host; a feed did not, and letting stale intelligence
downgrade a local observation would quietly remove real issues from the queue.
"""

from app.agents.threat_intel.agent import ThreatIntelligenceAgent
from app.agents.threat_intel.indicators import (
    Confidence,
    Indicator,
    IndicatorMatch,
    IndicatorStore,
    IndicatorType,
    baseline_indicators,
    classify,
    load_feed,
    normalize,
)
from app.agents.threat_intel.mitre import (
    CATALOGUE,
    Technique,
    describe,
    kill_chain_position,
    lookup,
    tactic_for,
)
from app.agents.threat_intel.service import (
    Enrichment,
    ThreatIntelligenceService,
    get_threat_intelligence,
    reset_threat_intelligence,
)
from app.agents.threat_intel.vulnerabilities import (
    Vulnerability,
    VulnerabilityCatalogue,
    baseline_vulnerabilities,
    extract_cve_ids,
    is_valid_cve_id,
    load_catalogue,
)

__all__ = [
    "ThreatIntelligenceAgent",
    "Confidence",
    "Indicator",
    "IndicatorMatch",
    "IndicatorStore",
    "IndicatorType",
    "baseline_indicators",
    "classify",
    "load_feed",
    "normalize",
    "CATALOGUE",
    "Technique",
    "describe",
    "kill_chain_position",
    "lookup",
    "tactic_for",
    "Enrichment",
    "ThreatIntelligenceService",
    "get_threat_intelligence",
    "reset_threat_intelligence",
    "Vulnerability",
    "VulnerabilityCatalogue",
    "baseline_vulnerabilities",
    "extract_cve_ids",
    "is_valid_cve_id",
    "load_catalogue",
]

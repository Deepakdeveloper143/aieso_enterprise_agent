from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable, Optional

from app.agents.threat_intel.indicators import (
    Confidence,
    Indicator,
    IndicatorStore,
    IndicatorType,
    classify,
)
from app.agents.threat_intel.vulnerabilities import (
    VulnerabilityCatalogue,
    load_catalogue,
)

logger = logging.getLogger(__name__)

# Feeds are read from disk, never fetched. AI-ESO supports air-gapped
# deployment, and a loader that reached the internet would make the isolated
# case the degraded one — exactly backwards for the networks that most need
# the coverage. Getting the file onto the host is the operator's problem, and
# it is one they already solve for every other offline artefact.

# A feed file larger than this is almost certainly not what the operator meant
# to point at, and parsing it would hold the whole thing in memory twice.
MAX_FEED_BYTES = 64 * 1024 * 1024

# Filenames are matched on suffix so a directory can hold several feeds of
# different kinds without any registration step.
_VULNERABILITY_HINTS = ("kev", "cve", "vuln", "nvd")
_INDICATOR_HINTS = ("ioc", "indicator", "intel")


@dataclass
class FeedLoadResult:
    """What one load pass actually took in."""

    files_read: int = 0
    vulnerabilities_loaded: int = 0
    indicators_loaded: int = 0
    # Files that could not be used, with the reason. Surfaced rather than
    # logged and forgotten: a feed directory where every file is silently
    # skipped looks identical to an empty one, and the operator believes
    # their coverage improved.
    skipped: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_read": self.files_read,
            "vulnerabilities_loaded": self.vulnerabilities_loaded,
            "indicators_loaded": self.indicators_loaded,
            "skipped": self.skipped,
        }


def _extract_rows(payload: Any) -> list[dict[str, Any]]:
    """
    Find the list of records inside a feed document.

    Feeds disagree about shape. CISA KEV wraps its records in a
    `vulnerabilities` key; an NVD extract uses `CVE_Items`; a hand-made export
    is often a bare list. Rather than requiring one, this looks for whichever
    is present — a loader that only accepts one format is a loader that works
    with one feed.
    """
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if not isinstance(payload, dict):
        return []

    for key in ("vulnerabilities", "CVE_Items", "indicators", "data", "items", "records"):
        candidate = payload.get(key)
        if isinstance(candidate, list):
            return [row for row in candidate if isinstance(row, dict)]
    return []


def _parse_date(value: Any) -> Optional[date]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).date()
    except ValueError:
        return None


def load_vulnerability_feed(
    catalogue: VulnerabilityCatalogue, path: Path
) -> tuple[int, Optional[str]]:
    """
    Load one vulnerability feed file.

    Returns the count and, on failure, why. Failures are returned rather than
    raised so one unreadable file does not abandon a directory of good ones.
    """
    try:
        if path.stat().st_size > MAX_FEED_BYTES:
            return 0, f"larger than the {MAX_FEED_BYTES // (1024 * 1024)}MB limit"
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        return 0, f"could not be read: {exc}"
    except json.JSONDecodeError as exc:
        return 0, f"is not valid JSON: {exc}"

    rows = _extract_rows(payload)
    if not rows:
        return 0, "contains no recognizable record list"

    # CISA KEV marks every entry as exploited by definition — that is what the
    # catalogue *is*. Inferred from the document rather than requiring the
    # operator to annotate each row, because a KEV import that loses its
    # known-exploited flag has lost the only thing that made it worth loading.
    is_kev = "kev" in path.name.lower() or (
        isinstance(payload, dict) and "catalogVersion" in payload
    )

    prepared: list[dict[str, Any]] = []
    for row in rows:
        entry = dict(row)
        if is_kev:
            entry.setdefault("is_known_exploited", True)
        prepared.append(entry)

    loaded = load_catalogue(catalogue, prepared, source=f"file:{path.name}")

    # `load_catalogue` does not read dates, so KEV due dates and publication
    # dates are applied here rather than being silently dropped.
    for row in prepared:
        cve_id = str(row.get("cve_id") or row.get("cveID") or "").strip()
        existing = catalogue.lookup(cve_id)
        if existing is None:
            continue
        due = _parse_date(row.get("kev_due_date") or row.get("dueDate"))
        published = _parse_date(row.get("published") or row.get("dateAdded"))
        if due is not None:
            object.__setattr__(existing, "kev_due_date", due)
        if published is not None:
            object.__setattr__(existing, "published", published)

    return loaded, None


def load_indicator_feed(
    store: IndicatorStore, path: Path
) -> tuple[int, Optional[str]]:
    """Load one indicator feed file."""
    try:
        if path.stat().st_size > MAX_FEED_BYTES:
            return 0, f"larger than the {MAX_FEED_BYTES // (1024 * 1024)}MB limit"
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        return 0, f"could not be read: {exc}"
    except json.JSONDecodeError as exc:
        return 0, f"is not valid JSON: {exc}"

    rows = _extract_rows(payload)
    if not rows:
        return 0, "contains no recognizable record list"

    loaded = 0
    for row in rows:
        value = str(row.get("value") or row.get("indicator") or "").strip()
        if not value:
            continue

        declared = str(row.get("type") or row.get("indicator_type") or "").strip()
        try:
            indicator_type = IndicatorType(declared) if declared else classify(value)
        except ValueError:
            # A feed naming a type this build does not know is more likely a
            # newer feed than a corrupt one, so the value is classified from
            # its own shape rather than discarded.
            indicator_type = classify(value)
        if indicator_type is None:
            continue

        confidence = Confidence.MEDIUM
        raw_confidence = str(row.get("confidence") or "").strip().lower()
        if raw_confidence:
            try:
                confidence = Confidence(raw_confidence)
            except ValueError:
                pass

        store.add(
            Indicator(
                value=value,
                indicator_type=indicator_type,
                confidence=confidence,
                source=str(row.get("source") or f"file:{path.name}"),
                description=str(row.get("description") or ""),
                techniques=tuple(str(t) for t in (row.get("techniques") or ())),
            )
        )
        loaded += 1

    return loaded, None


def load_feed_directory(
    directory: Path,
    catalogue: VulnerabilityCatalogue,
    indicators: IndicatorStore,
) -> FeedLoadResult:
    """
    Load every feed file in a directory.

    Files are routed by name: something containing "kev", "cve", "vuln", or
    "nvd" is read as vulnerabilities; "ioc", "indicator", or "intel" as
    indicators. A file matching neither is skipped **with a reason**, because a
    directory whose files are all silently ignored looks exactly like an empty
    one — and the operator believes their coverage improved.
    """
    result = FeedLoadResult()

    if not directory.is_dir():
        result.skipped.append(
            {"file": str(directory), "reason": "is not a directory"}
        )
        return result

    for path in sorted(directory.glob("*.json")):
        name = path.name.lower()
        if any(hint in name for hint in _VULNERABILITY_HINTS):
            loaded, error = load_vulnerability_feed(catalogue, path)
            result.vulnerabilities_loaded += loaded
        elif any(hint in name for hint in _INDICATOR_HINTS):
            loaded, error = load_indicator_feed(indicators, path)
            result.indicators_loaded += loaded
        else:
            result.skipped.append(
                {
                    "file": path.name,
                    "reason": (
                        "name matches no feed kind — include 'kev', 'cve', 'vuln', "
                        "or 'nvd' for vulnerabilities, or 'ioc', 'indicator', or "
                        "'intel' for indicators"
                    ),
                }
            )
            continue

        if error:
            result.skipped.append({"file": path.name, "reason": error})
            logger.warning("Threat feed %s skipped: %s", path.name, error)
        else:
            result.files_read += 1

    logger.info(
        "Threat feeds: %d file(s) read, %d vulnerabilit(ies), %d indicator(s), "
        "%d skipped.",
        result.files_read,
        result.vulnerabilities_loaded,
        result.indicators_loaded,
        len(result.skipped),
    )
    return result

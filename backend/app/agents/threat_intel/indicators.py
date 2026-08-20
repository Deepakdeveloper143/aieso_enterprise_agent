from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Iterable, Optional

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Indicator matching.
#
# Offline by default. AI-ESO supports air-gapped deployment, and an enrichment
# layer that silently does nothing without internet access would make findings
# look less serious on exactly the networks that are most isolated. So the
# store is local, feeds are loaded explicitly, and a lookup never blocks on a
# network call.
#
# Confidence is carried on every match and never collapsed into a boolean.
# Third-party intelligence is frequently wrong — a shared hosting IP appears on
# blocklists for one tenant's behaviour — and a finding that says "matched a
# low-confidence community feed" is actionable in a way that "malicious" is not.
# ----------------------------------------------------------------------


class IndicatorType(str, Enum):
    FILE_HASH = "file_hash"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MUTEX = "mutex"
    REGISTRY_KEY = "registry_key"


class Confidence(str, Enum):
    """
    How much weight a match deserves.

    CONFIRMED is reserved for indicators an organization has verified itself —
    a hash from their own incident. Vendor and community feeds top out at HIGH,
    because no external feed justifies bypassing human review.
    """

    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


_CONFIDENCE_WEIGHT: dict[Confidence, float] = {
    Confidence.CONFIRMED: 1.0,
    Confidence.HIGH: 0.8,
    Confidence.MEDIUM: 0.55,
    Confidence.LOW: 0.3,
}

_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


@dataclass(frozen=True)
class Indicator:
    """One known-bad value."""

    value: str
    indicator_type: IndicatorType
    confidence: Confidence
    source: str
    description: str = ""
    # Techniques and malware families this indicator is associated with, so a
    # match can explain itself rather than only asserting badness.
    techniques: tuple[str, ...] = ()
    malware_family: Optional[str] = None
    first_seen: Optional[datetime] = None
    # Indicators rot. An IP that hosted a C2 six months ago is very likely
    # someone's legitimate service today, and matching on it produces a false
    # positive with a confident-sounding label attached.
    expires_at: Optional[datetime] = None
    tags: tuple[str, ...] = ()

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires < datetime.now(timezone.utc)

    @property
    def weight(self) -> float:
        return _CONFIDENCE_WEIGHT[self.confidence]


@dataclass
class IndicatorMatch:
    """A finding value that matched an indicator."""

    indicator: Indicator
    matched_value: str
    # Where in the finding the value was found — 'file_hash', 'remote_address'.
    matched_field: str

    def to_dict(self) -> dict[str, object]:
        return {
            "value": self.matched_value,
            "field": self.matched_field,
            "indicator_type": self.indicator.indicator_type.value,
            "confidence": self.indicator.confidence.value,
            "source": self.indicator.source,
            "description": self.indicator.description,
            "malware_family": self.indicator.malware_family,
            "techniques": list(self.indicator.techniques),
        }


def classify(value: str) -> Optional[IndicatorType]:
    """
    Infer what kind of indicator a raw value is.

    Order matters. A hash is checked before an address because both are opaque
    strings, and a bare number could be parsed as an integer IP by
    `ipaddress` — `ipaddress.ip_address("12345")` is a valid IPv4 — which would
    silently file a truncated hash as a network indicator.
    """
    candidate = (value or "").strip()
    if not candidate:
        return None

    if _SHA256.match(candidate) or _SHA1.match(candidate) or _MD5.match(candidate):
        return IndicatorType.FILE_HASH

    if candidate.lower().startswith(("http://", "https://", "ftp://")):
        return IndicatorType.URL
    if "@" in candidate and _DOMAIN.match(candidate.rsplit("@", 1)[-1]):
        return IndicatorType.EMAIL

    # Rejects bare integers and other non-dotted forms that ip_address accepts.
    if any(separator in candidate for separator in (".", ":")):
        try:
            parsed = ipaddress.ip_address(candidate)
            return (
                IndicatorType.IPV4
                if parsed.version == 4
                else IndicatorType.IPV6
            )
        except ValueError:
            pass

    if _DOMAIN.match(candidate):
        return IndicatorType.DOMAIN
    return None


def normalize(value: str, indicator_type: IndicatorType) -> str:
    """
    Canonicalize a value so equal things compare equal.

    Hashes and domains are case-insensitive; a trailing dot on a fully
    qualified domain is legal and means the same name. Without this, the same
    indicator loaded from two feeds becomes two entries, and a lookup matches
    whichever spelling the scanner happened to produce.
    """
    candidate = (value or "").strip()
    if indicator_type in (IndicatorType.FILE_HASH, IndicatorType.EMAIL):
        return candidate.lower()
    if indicator_type == IndicatorType.DOMAIN:
        return candidate.lower().rstrip(".")
    if indicator_type in (IndicatorType.IPV4, IndicatorType.IPV6):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            # Python refuses leading-zero octets ("203.000.113.007") because
            # they are ambiguously octal — a long-standing parser-confusion
            # vector. Not parsing them is correct; returning the raw string
            # means such an entry simply never matches, which `add` warns
            # about so a feed writing them is visible rather than silently
            # contributing nothing.
            return candidate
    return candidate


class IndicatorStore:
    """
    An in-memory indicator set with exact and network-range matching.

    A dict keyed by normalized value, plus a separate list of CIDR ranges.
    Ranges cannot be hashed into the same lookup — an address has to be tested
    against each network — so they are kept apart and only consulted when an
    exact match misses, which keeps the common case a single dict access.

    Not a database table on purpose: this is reference data reloaded from feeds
    wholesale, and a lookup happens per finding during ingestion. A round trip
    per candidate value would put the feed's size directly into scan latency.
    """

    def __init__(self) -> None:
        self._exact: dict[tuple[IndicatorType, str], Indicator] = {}
        self._networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Indicator]] = []
        self._domain_suffixes: list[tuple[str, Indicator]] = []
        self._sources: set[str] = set()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def add(self, indicator: Indicator) -> None:
        """
        Add one indicator, keeping the stronger of any duplicate.

        Two feeds naming the same value is common and is itself weak
        corroboration; the higher confidence wins so a vendor-confirmed hash is
        not downgraded by a community feed listing it as a guess.
        """
        if indicator.is_expired:
            logger.debug("Skipping expired indicator %s", indicator.value)
            return

        self._sources.add(indicator.source)

        if indicator.indicator_type in (IndicatorType.IPV4, IndicatorType.IPV6) and (
            "/" in indicator.value
        ):
            try:
                network = ipaddress.ip_network(indicator.value, strict=False)
            except ValueError:
                logger.warning("Ignoring malformed network indicator %r", indicator.value)
                return
            self._networks.append((network, indicator))
            return

        if indicator.indicator_type == IndicatorType.DOMAIN and indicator.value.startswith("*."):
            self._domain_suffixes.append((indicator.value[1:].lower(), indicator))
            return

        normalized = normalize(indicator.value, indicator.indicator_type)

        # An address-typed value that did not survive normalization is one
        # Python refused to parse — almost always leading-zero octets. It is
        # stored, but it can never match a scanner's canonical form, so the
        # feed is told rather than left to wonder why the indicator is inert.
        if indicator.indicator_type in (IndicatorType.IPV4, IndicatorType.IPV6):
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                logger.warning(
                    "Indicator %r from %s is not a canonical address and will "
                    "never match; rewrite it without leading zeros.",
                    indicator.value,
                    indicator.source,
                )

        key = (indicator.indicator_type, normalized)
        existing = self._exact.get(key)
        if existing is None or indicator.weight > existing.weight:
            self._exact[key] = indicator

    def load(self, indicators: Iterable[Indicator]) -> int:
        count = 0
        for indicator in indicators:
            self.add(indicator)
            count += 1
        return count

    def clear(self) -> None:
        self._exact.clear()
        self._networks.clear()
        self._domain_suffixes.clear()
        self._sources.clear()

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def lookup(self, value: str, field: str = "unknown") -> Optional[IndicatorMatch]:
        """Match one value, or None."""
        indicator_type = classify(value)
        if indicator_type is None:
            return None

        normalized = normalize(value, indicator_type)

        exact = self._exact.get((indicator_type, normalized))
        if exact is not None and not exact.is_expired:
            return IndicatorMatch(exact, normalized, field)

        if indicator_type in (IndicatorType.IPV4, IndicatorType.IPV6):
            match = self._match_network(normalized)
            if match is not None:
                return IndicatorMatch(match, normalized, field)

        if indicator_type == IndicatorType.DOMAIN:
            match = self._match_domain_suffix(normalized)
            if match is not None:
                return IndicatorMatch(match, normalized, field)

        return None

    def lookup_many(self, values: dict[str, str]) -> list[IndicatorMatch]:
        """Match a mapping of field name to value, skipping misses."""
        matches: list[IndicatorMatch] = []
        for field_name, value in values.items():
            if not value:
                continue
            found = self.lookup(str(value), field=field_name)
            if found is not None:
                matches.append(found)
        return matches

    def _match_network(self, address: str) -> Optional[Indicator]:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return None

        # The most specific network wins. A /32 naming one host is a stronger
        # statement than a /16 covering a whole hosting provider, and reporting
        # the broad one would attach the wrong description to the match.
        best: Optional[tuple[int, Indicator]] = None
        for network, indicator in self._networks:
            if indicator.is_expired or parsed.version != network.version:
                continue
            if parsed in network:
                if best is None or network.prefixlen > best[0]:
                    best = (network.prefixlen, indicator)
        return best[1] if best else None

    def _match_domain_suffix(self, domain: str) -> Optional[Indicator]:
        best: Optional[tuple[int, Indicator]] = None
        for suffix, indicator in self._domain_suffixes:
            if indicator.is_expired:
                continue
            if domain.endswith(suffix):
                if best is None or len(suffix) > best[0]:
                    best = (len(suffix), indicator)
        return best[1] if best else None

    # ------------------------------------------------------------------

    @property
    def size(self) -> int:
        return len(self._exact) + len(self._networks) + len(self._domain_suffixes)

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(sorted(self._sources))

    def stats(self) -> dict[str, object]:
        by_type: dict[str, int] = {}
        for (indicator_type, _), _ in self._exact.items():
            by_type[indicator_type.value] = by_type.get(indicator_type.value, 0) + 1
        return {
            "total": self.size,
            "exact": len(self._exact),
            "networks": len(self._networks),
            "domain_wildcards": len(self._domain_suffixes),
            "by_type": by_type,
            "sources": list(self.sources),
        }


# ----------------------------------------------------------------------
# Baseline indicators
#
# Deliberately tiny, and none of it is a real-world blocklist. Shipping a
# curated set of live malicious infrastructure would be stale within weeks and
# would invite treating this file as a threat feed, which it is not. These
# entries exist so the enrichment path is exercised out of the box; real
# deployments load feeds through `load_feed`.
# ----------------------------------------------------------------------

def baseline_indicators() -> tuple[Indicator, ...]:
    return (
        Indicator(
            value="0.0.0.0/8",
            indicator_type=IndicatorType.IPV4,
            confidence=Confidence.LOW,
            source="aieso-baseline",
            description=(
                "Unspecified address range. A connection recorded to it usually "
                "means a malformed socket table entry rather than an attack."
            ),
            tags=("bogon",),
        ),
        Indicator(
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            indicator_type=IndicatorType.FILE_HASH,
            confidence=Confidence.LOW,
            source="aieso-baseline",
            description=(
                "SHA-256 of an empty file. A scanner reporting this usually means "
                "the file could not be read, not that an empty file is malicious."
            ),
            tags=("hygiene",),
        ),
    )


def load_feed(
    store: IndicatorStore,
    entries: Iterable[dict[str, object]],
    source: str,
    default_confidence: Confidence = Confidence.MEDIUM,
) -> int:
    """
    Load indicators from a parsed feed.

    Takes already-parsed dictionaries rather than fetching or parsing a format
    itself — feed transports and schemas differ per vendor, and putting one
    vendor's shape in here would make it the only one that works. An entry that
    cannot be understood is skipped with a log line rather than failing the
    load, so one malformed row does not discard the rest of the feed.
    """
    loaded = 0
    for entry in entries:
        raw_value = str(entry.get("value") or "").strip()
        if not raw_value:
            continue

        declared = entry.get("type")
        indicator_type: Optional[IndicatorType] = None
        if declared:
            try:
                indicator_type = IndicatorType(str(declared))
            except ValueError:
                indicator_type = None
        if indicator_type is None:
            indicator_type = (
                IndicatorType.IPV4 if "/" in raw_value else classify(raw_value)
            )
        if indicator_type is None:
            logger.debug("Skipping unrecognizable indicator %r from %s", raw_value, source)
            continue

        try:
            confidence = Confidence(str(entry.get("confidence", default_confidence.value)))
        except ValueError:
            confidence = default_confidence

        store.add(
            Indicator(
                value=raw_value,
                indicator_type=indicator_type,
                confidence=confidence,
                source=source,
                description=str(entry.get("description") or ""),
                techniques=tuple(str(t) for t in (entry.get("techniques") or ())),
                malware_family=(
                    str(entry["malware_family"]) if entry.get("malware_family") else None
                ),
                tags=tuple(str(t) for t in (entry.get("tags") or ())),
            )
        )
        loaded += 1

    logger.info("Loaded %d indicator(s) from feed %r.", loaded, source)
    return loaded

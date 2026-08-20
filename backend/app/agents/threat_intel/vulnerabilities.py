from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import date
from typing import Iterable, Optional

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Vulnerability context.
#
# The one fact that changes what an analyst does is not the CVSS score — it is
# whether the vulnerability is *being exploited right now*. CISA's Known
# Exploited Vulnerabilities catalogue captures exactly that, and a KEV-listed
# CVE at CVSS 7.5 deserves attention ahead of a theoretical 9.8.
#
# So `is_known_exploited` is a first-class field rather than a tag, and the
# priority calculation weights it above the base score.
# ----------------------------------------------------------------------

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(frozen=True)
class Vulnerability:
    """What is known about one CVE."""

    cve_id: str
    title: str
    description: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    # CISA KEV listing. The strongest single signal available, because it means
    # exploitation has been observed rather than merely predicted.
    is_known_exploited: bool = False
    kev_due_date: Optional[date] = None
    has_public_exploit: bool = False
    patch_available: bool = True
    affected_products: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    published: Optional[date] = None
    source: str = "aieso-baseline"

    @property
    def severity(self) -> str:
        """
        CVSS v3 qualitative band.

        Derived rather than stored so it cannot disagree with the score it is
        supposed to describe.
        """
        if self.cvss_score is None:
            return "unknown"
        if self.cvss_score >= 9.0:
            return "critical"
        if self.cvss_score >= 7.0:
            return "high"
        if self.cvss_score >= 4.0:
            return "medium"
        if self.cvss_score > 0.0:
            return "low"
        return "informational"

    @property
    def remediation_priority(self) -> str:
        """
        What to do about it, which is not the same question as how bad it is.

        Active exploitation outranks the base score outright: a KEV-listed
        vulnerability is being used against real estates today, while a higher
        CVSS with no exploit may never be. Ordering by score alone is how teams
        end up patching the theoretical one first.
        """
        if self.is_known_exploited:
            return "immediate"
        if self.has_public_exploit and (self.cvss_score or 0) >= 7.0:
            return "urgent"
        if (self.cvss_score or 0) >= 9.0:
            return "urgent"
        if (self.cvss_score or 0) >= 7.0:
            return "scheduled"
        return "routine"

    def to_dict(self) -> dict[str, object]:
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "severity": self.severity,
            "is_known_exploited": self.is_known_exploited,
            "kev_due_date": self.kev_due_date.isoformat() if self.kev_due_date else None,
            "has_public_exploit": self.has_public_exploit,
            "patch_available": self.patch_available,
            "remediation_priority": self.remediation_priority,
            "affected_products": list(self.affected_products),
            "techniques": list(self.techniques),
            "source": self.source,
            # NVD is the canonical record and its URL form is stable, so the
            # reference is derived rather than stored per entry.
            "reference": f"https://nvd.nist.gov/vuln/detail/{self.cve_id}",
        }


def is_valid_cve_id(value: Optional[str]) -> bool:
    return bool(value) and bool(_CVE_ID.match(value.strip()))


def normalize_cve_id(value: str) -> str:
    return value.strip().upper()


def extract_cve_ids(text: Optional[str]) -> tuple[str, ...]:
    """
    Pull CVE identifiers out of free text.

    Scanners often name a CVE in a description without populating the field —
    a dependency advisory, a KB article title. Recovering it means the finding
    gets vulnerability context it would otherwise miss.
    """
    if not text:
        return ()
    found = re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)
    # Deduplicated while preserving order, so the first mentioned is first.
    seen: dict[str, None] = {}
    for item in found:
        seen.setdefault(normalize_cve_id(item), None)
    return tuple(seen)


class VulnerabilityCatalogue:
    """
    A local CVE lookup.

    Offline by design, like the indicator store: AI-ESO supports air-gapped
    deployment, and enrichment that silently degrades to nothing without
    internet access would make findings look less serious on exactly the
    networks that are most isolated.
    """

    def __init__(self) -> None:
        self._entries: dict[str, Vulnerability] = {}

    def add(self, vulnerability: Vulnerability) -> None:
        self._entries[normalize_cve_id(vulnerability.cve_id)] = vulnerability

    def load(self, vulnerabilities: Iterable[Vulnerability]) -> int:
        count = 0
        for vulnerability in vulnerabilities:
            self.add(vulnerability)
            count += 1
        return count

    def lookup(self, cve_id: Optional[str]) -> Optional[Vulnerability]:
        if not is_valid_cve_id(cve_id):
            return None
        return self._entries.get(normalize_cve_id(cve_id))  # type: ignore[arg-type]

    def lookup_many(self, cve_ids: Iterable[str]) -> list[Vulnerability]:
        found: list[Vulnerability] = []
        for cve_id in cve_ids:
            entry = self.lookup(cve_id)
            if entry is not None:
                found.append(entry)
        return found

    def known_exploited(self) -> list[Vulnerability]:
        return [entry for entry in self._entries.values() if entry.is_known_exploited]

    def clear(self) -> None:
        self._entries.clear()

    @property
    def size(self) -> int:
        return len(self._entries)

    def stats(self) -> dict[str, object]:
        return {
            "total": len(self._entries),
            "known_exploited": len(self.known_exploited()),
            "sources": sorted({entry.source for entry in self._entries.values()}),
        }


def baseline_vulnerabilities() -> tuple[Vulnerability, ...]:
    """
    A small set of well-known, long-published Windows vulnerabilities.

    Present so the enrichment path works out of the box and so the shape of a
    catalogue entry is demonstrated. This is emphatically *not* a vulnerability
    feed — it is a handful of historic entries that will not change. Real
    deployments load NVD and KEV through `load_catalogue`.
    """
    return (
        Vulnerability(
            cve_id="CVE-2017-0144",
            title="Windows SMBv1 remote code execution (EternalBlue)",
            description=(
                "SMBv1 mishandles crafted packets, allowing remote code execution. "
                "Used by WannaCry and NotPetya."
            ),
            cvss_score=8.1,
            cvss_vector="CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            is_known_exploited=True,
            has_public_exploit=True,
            affected_products=("Windows SMBv1",),
            techniques=("T1021.002", "T1486"),
            published=date(2017, 3, 16),
        ),
        Vulnerability(
            cve_id="CVE-2021-34527",
            title="Windows Print Spooler remote code execution (PrintNightmare)",
            description=(
                "The Print Spooler service allows remote code execution as SYSTEM, "
                "and local privilege escalation where the service is running."
            ),
            cvss_score=8.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            is_known_exploited=True,
            has_public_exploit=True,
            affected_products=("Windows Print Spooler",),
            techniques=("T1068",),
            published=date(2021, 7, 1),
        ),
        Vulnerability(
            cve_id="CVE-2020-1472",
            title="Netlogon elevation of privilege (Zerologon)",
            description=(
                "A flaw in the Netlogon secure channel lets an unauthenticated "
                "attacker take over a domain controller."
            ),
            cvss_score=10.0,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            is_known_exploited=True,
            has_public_exploit=True,
            affected_products=("Windows Netlogon",),
            techniques=("T1068", "T1078"),
            published=date(2020, 8, 11),
        ),
    )


def load_catalogue(
    catalogue: VulnerabilityCatalogue,
    entries: Iterable[dict[str, object]],
    source: str = "external",
) -> int:
    """
    Load vulnerabilities from parsed feed rows.

    Takes dictionaries rather than fetching NVD or KEV directly: their formats
    and transports differ, and hard-coding one would make it the only feed that
    works. A row that cannot be understood is skipped rather than failing the
    load, so one malformed entry does not discard the batch.
    """
    loaded = 0
    for entry in entries:
        cve_id = str(entry.get("cve_id") or entry.get("cveID") or "").strip()
        if not is_valid_cve_id(cve_id):
            logger.debug("Skipping catalogue row with invalid CVE id %r", cve_id)
            continue

        raw_score = entry.get("cvss_score")
        try:
            cvss_score = float(raw_score) if raw_score is not None else None
        except (TypeError, ValueError):
            cvss_score = None

        catalogue.add(
            Vulnerability(
                cve_id=normalize_cve_id(cve_id),
                title=str(entry.get("title") or entry.get("vulnerabilityName") or cve_id),
                description=str(entry.get("description") or entry.get("shortDescription") or ""),
                cvss_score=cvss_score,
                cvss_vector=(
                    str(entry["cvss_vector"]) if entry.get("cvss_vector") else None
                ),
                is_known_exploited=bool(entry.get("is_known_exploited", False)),
                has_public_exploit=bool(entry.get("has_public_exploit", False)),
                patch_available=bool(entry.get("patch_available", True)),
                affected_products=tuple(
                    str(p) for p in (entry.get("affected_products") or ())
                ),
                techniques=tuple(str(t) for t in (entry.get("techniques") or ())),
                source=source,
            )
        )
        loaded += 1

    logger.info("Loaded %d vulnerability record(s) from %r.", loaded, source)
    return loaded

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional

# ----------------------------------------------------------------------
# Asset identity resolution.
#
# Different agents name the same machine differently: the security agent sees a
# file path, the network agent an IP, threat intelligence a hostname. Without
# resolution these never correlate, and an incident that is one host looks like
# three unrelated problems.
#
# The hard constraint is the one that makes this useful rather than dangerous:
# **unrelated assets must never merge.** A correlation engine that fuses two
# different hosts because their names rhyme is worse than one that misses a
# link — it sends a responder to contain the wrong machine. So the rules here
# are deliberately conservative, and every cross-kind link requires *evidence*,
# never a guess.
#
# Two mechanisms, and only two:
#
#   1. **Normalization within a kind.** Two spellings of the same identifier
#      are the same identifier. "HOST-001" and "host-001" are one host;
#      "192.168.1.10" and "192.168.001.010" are one address; a FQDN and its
#      leftmost label are the same name. These are lossless facts about the
#      identifier itself, not inferences about the world.
#
#   2. **Co-occurrence union across kinds.** An IP and a hostname are only
#      declared the same asset when some finding presented them *together* —
#      that finding is the evidence. An IP is never auto-merged with a hostname
#      it merely appeared near.
# ----------------------------------------------------------------------


# Identifier kinds, in the order a canonical representative is preferred when a
# merged asset has several. A hostname reads better in a report than a MAC.
_KIND_PRIORITY = ("hostname", "ip", "device_id", "mac")

_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.IGNORECASE)
_BARE_MAC_RE = re.compile(r"^[0-9a-f]{12}$", re.IGNORECASE)
# A hostname label: letters, digits, hyphen; not all-numeric (that is an IP
# octet or an id, not a name).
_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_ip(value: str) -> Optional[str]:
    """
    Canonical string form of an IP address, or None if it is not one.

    `ipaddress` collapses the many legal spellings — zero-padded octets,
    compressed vs expanded IPv6, uppercase hex — to one, so v4 and v6 in any
    form reduce to a single comparable key.
    """
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def normalize_mac(value: str) -> Optional[str]:
    """Canonical `aa:bb:cc:dd:ee:ff`, or None if not a MAC."""
    candidate = value.strip().lower()
    if _MAC_RE.match(candidate):
        return candidate.replace("-", ":")
    if _BARE_MAC_RE.match(candidate):
        return ":".join(candidate[i : i + 2] for i in range(0, 12, 2))
    return None


def short_hostname(value: str) -> Optional[str]:
    """
    The canonical short name for a hostname or FQDN, or None if not a hostname.

    The leftmost label, lowercased: `HOST-001` and `host-001.corp.local` both
    reduce to `host-001`. This is the DNS relationship between a machine's short
    name and its fully-qualified name, and it is the one hostname rule safe to
    apply without co-occurrence evidence — the short name *is* the first label
    of the FQDN by definition.

    The documented trade-off: two FQDNs that share a leftmost label under
    different domains (`host001.a.com`, `host001.b.com`) resolve together. In an
    endpoint fleet, which is what this platform manages, a repeated short
    hostname is overwhelmingly the same machine seen via different suffixes.
    Where that assumption does not hold, the co-occurrence evidence from a real
    scan is what actually drives the merge, and this rule only ever adds an
    alias — it cannot split one asset into two.
    """
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        return None
    # Reject anything that parses as an IP: "10.0.0.1" has dots but is not a
    # hostname, and its first label "10" must not become a hostname key.
    if normalize_ip(candidate) is not None:
        return None
    first_label = candidate.split(".")[0]
    if not _HOSTNAME_RE.match(first_label):
        return None
    # An all-numeric label is an id or an octet, not a name.
    if first_label.isdigit():
        return None
    return first_label


def canonical_identifier(kind: str, value: str) -> Optional[tuple[str, str]]:
    """
    Reduce one (kind, value) to its canonical form, or None if unusable.

    The kind may be corrected: an agent that labels a value `ip` when it is
    actually a hostname gets it classified by what it *is*, not what it was
    called, because the classification is what later comparisons rely on.
    """
    text = (value or "").strip()
    if not text:
        return None

    if kind in ("ip", "remote_address", "address"):
        normalized = normalize_ip(text)
        if normalized is not None:
            return ("ip", normalized)
        # Mislabelled: an "ip" field carrying a hostname.
        host = short_hostname(text)
        return ("hostname", host) if host else None

    if kind == "mac":
        normalized = normalize_mac(text)
        return ("mac", normalized) if normalized else None

    if kind == "device_id":
        return ("device_id", text.strip().lower())

    if kind in ("hostname", "host", "fqdn", "domain"):
        host = short_hostname(text)
        if host is not None:
            return ("hostname", host)
        # A domain that is not a host-like name (e.g. "evil.example.test" used
        # as an IOC) stays an indicator, handled elsewhere.
        return None

    return None


@dataclass
class _Asset:
    identifiers: set[tuple[str, str]] = field(default_factory=set)


class AssetResolver:
    """
    A union-find over identifiers that co-occur.

    Feed it the identifier sets from each finding; identifiers seen together are
    unioned into one asset. Afterwards, `canonical` maps any identifier to a
    single representative shared by everything proven to be the same machine.
    """

    def __init__(self) -> None:
        self._parent: dict[tuple[str, str], tuple[str, str]] = {}

    def _find(self, node: tuple[str, str]) -> tuple[str, str]:
        # Path-compressing find. Iterative, so a long alias chain cannot blow
        # the stack on a large estate.
        root = node
        while self._parent.get(root, root) != root:
            root = self._parent[root]
        while self._parent.get(node, node) != root:
            self._parent[node], node = root, self._parent[node]
        return root

    def _add(self, node: tuple[str, str]) -> None:
        self._parent.setdefault(node, node)

    def observe(self, identifiers: set[tuple[str, str]]) -> None:
        """
        Record that these identifiers name the same asset.

        A single finding carrying both an IP and a hostname is the evidence
        that links those two kinds. One identifier on its own establishes no
        link — it is registered so it can be looked up, but unioned with
        nothing.
        """
        canon = [canonical_identifier(kind, value) for kind, value in identifiers]
        present = [c for c in canon if c is not None]
        for ident in present:
            self._add(ident)
        # Union every co-occurring pair to the first — they share one finding,
        # so they share one asset.
        for other in present[1:]:
            self._union(present[0], other)

    def _union(self, a: tuple[str, str], b: tuple[str, str]) -> None:
        self._add(a)
        self._add(b)
        root_a, root_b = self._find(a), self._find(b)
        if root_a != root_b:
            self._parent[root_b] = root_a

    def canonical(self, kind: str, value: str) -> Optional[tuple[str, str]]:
        """
        The representative identifier for whatever asset this names.

        Returns a stable, human-preferable representative (a hostname over a
        MAC), so two findings on the same merged asset produce the same key and
        a report names the asset the way a person would.
        """
        ident = canonical_identifier(kind, value)
        if ident is None:
            return None
        self._add(ident)
        members = self._members(self._find(ident))
        return self._representative(members)

    def _members(self, root: tuple[str, str]) -> list[tuple[str, str]]:
        return [node for node in self._parent if self._find(node) == root]

    @staticmethod
    def _representative(members: list[tuple[str, str]]) -> tuple[str, str]:
        def sort_key(ident: tuple[str, str]) -> tuple[int, str]:
            kind, value = ident
            priority = _KIND_PRIORITY.index(kind) if kind in _KIND_PRIORITY else len(
                _KIND_PRIORITY
            )
            return (priority, value)

        return min(members, key=sort_key)

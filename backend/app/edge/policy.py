from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional, Sequence

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# What the edge layer enforces, and where.
#
# One global limit is the wrong shape for this application: signing in, listing
# findings, launching a full endpoint scan, and asking the security assistant a
# question differ by orders of magnitude in what they cost the system. A single
# number generous enough for the dashboard is useless against credential
# stuffing, and one tight enough for the assistant makes the dashboard unusable.
# ----------------------------------------------------------------------


class RateLimitTier(str, Enum):
    """Cost classes, from cheapest to most expensive to serve."""

    EXEMPT = "exempt"          # liveness probes — never throttled
    READ = "read"              # list/detail queries
    MUTATION = "mutation"      # writes that touch the database
    AUTHENTICATION = "auth"    # credential verification — deliberately strict
    SCAN = "scan"              # dispatches agents across an endpoint
    ASSISTANT = "assistant"    # spends LLM tokens and real money
    EVALUATION = "evaluation"  # runs a whole agent suite
    ENDPOINT_AGENT = "endpoint_agent"  # device-plane telemetry, not human traffic
    SECRET = "secret"          # reveals or rotates stored credentials


@dataclass(frozen=True)
class RateLimitRule:
    """
    A bucket definition.

    `capacity` is the burst allowance; `per_seconds` is how long a full bucket
    takes to refill from empty. Expressing it this way rather than as a rate
    keeps the intent readable: "30 requests, refilling over a minute".
    """

    capacity: int
    per_seconds: float
    # Applied per client address as well as per identity. An authenticated
    # limit alone is defeated by creating accounts; an address-only limit is
    # defeated by NAT sharing legitimate users. Both, together, are workable.
    per_ip_capacity: Optional[int] = None

    def __post_init__(self) -> None:
        if self.capacity < 1:
            raise ValueError("Rate limit capacity must be at least 1.")
        if self.per_seconds <= 0:
            raise ValueError("Rate limit window must be positive.")

    @property
    def rate_per_second(self) -> float:
        return self.capacity / self.per_seconds

    @property
    def ip_capacity(self) -> int:
        return self.per_ip_capacity if self.per_ip_capacity is not None else self.capacity

    @property
    def ip_rate_per_second(self) -> float:
        return self.ip_capacity / self.per_seconds


# Defaults chosen from what each operation actually costs.
#
# AUTHENTICATION is the tightest: every attempt runs bcrypt at 12 rounds, so it
# is both the most expensive unauthenticated endpoint and the one an attacker
# most wants to hammer.
#
# Its per-IP allowance is deliberately set *above* the account lockout
# threshold in `app.api.v1.endpoints.auth` (five failures). Those two defences
# answer different attacks — the account lockout stops a distributed attempt
# that rotates source addresses, the edge limit stops a flood from one — and if
# the edge fired first, a single-source attack would be met with a bare 429 and
# the account would never lock. That would cost the audited `auth.login.failed`
# trail and the lockout record, which are what an investigation actually reads
# afterwards. Ten per minute leaves the account lockout as the first wall for a
# single address while still capping the bcrypt work an unauthenticated caller
# can force.
#
# ASSISTANT and SCAN are limited by real cost rather than by CPU — each spends
# tokens or dispatches four agents across a live endpoint.
DEFAULT_RULES: dict[RateLimitTier, RateLimitRule] = {
    RateLimitTier.EXEMPT: RateLimitRule(capacity=10_000, per_seconds=60.0),
    RateLimitTier.READ: RateLimitRule(capacity=300, per_seconds=60.0, per_ip_capacity=600),
    RateLimitTier.MUTATION: RateLimitRule(capacity=60, per_seconds=60.0, per_ip_capacity=120),
    RateLimitTier.AUTHENTICATION: RateLimitRule(capacity=15, per_seconds=60.0, per_ip_capacity=10),
    RateLimitTier.SCAN: RateLimitRule(capacity=10, per_seconds=300.0, per_ip_capacity=20),
    RateLimitTier.ASSISTANT: RateLimitRule(capacity=30, per_seconds=300.0, per_ip_capacity=60),
    RateLimitTier.EVALUATION: RateLimitRule(capacity=5, per_seconds=3600.0, per_ip_capacity=10),
    # Device telemetry, not human traffic. A thousand endpoints each
    # heartbeating once a minute is a thousand requests a minute from what may
    # be a single NATed office address, so the per-IP allowance has to be far
    # above anything a person would generate. The per-credential allowance is
    # the meaningful limit here: it is scoped to one device, so a single
    # misbehaving or compromised agent is throttled without taking its whole
    # site off the management plane with it.
    RateLimitTier.ENDPOINT_AGENT: RateLimitRule(
        capacity=120, per_seconds=60.0, per_ip_capacity=20_000
    ),
    # Revealing credentials. Limited by blast radius rather than by cost: the
    # request is cheap to serve, but a compromised administrator session that
    # can issue them without limit walks the entire vault out of the building
    # in under a minute. Twenty in five minutes is generous for the legitimate
    # pattern — a person retrieving a credential they need — and useless as an
    # enumeration channel. Key rotation shares the tier because a rotation loop
    # rewrites every envelope the organization holds.
    RateLimitTier.SECRET: RateLimitRule(capacity=20, per_seconds=300.0, per_ip_capacity=40),
}


@dataclass(frozen=True)
class RoutePattern:
    """A tier assignment for a path prefix, optionally narrowed by method."""

    pattern: re.Pattern[str]
    tier: RateLimitTier
    methods: Optional[frozenset[str]] = None

    def matches(self, method: str, path: str) -> bool:
        if self.methods is not None and method.upper() not in self.methods:
            return False
        return bool(self.pattern.search(path))


def _prefix(path_fragment: str) -> re.Pattern[str]:
    return re.compile(rf"^(?:/api/v\d+)?{re.escape(path_fragment)}")


# Evaluated in order; the first match wins. Specific routes precede general
# ones, so `/auth/login` is classified as AUTHENTICATION rather than falling
# through to the method-based default.
DEFAULT_ROUTE_PATTERNS: tuple[RoutePattern, ...] = (
    RoutePattern(_prefix("/health"), RateLimitTier.EXEMPT),
    RoutePattern(_prefix("/observability/health"), RateLimitTier.EXEMPT),
    RoutePattern(_prefix("/auth/login"), RateLimitTier.AUTHENTICATION),
    RoutePattern(_prefix("/auth/refresh"), RateLimitTier.AUTHENTICATION),
    RoutePattern(_prefix("/auth/change-password"), RateLimitTier.AUTHENTICATION),
    RoutePattern(_prefix("/auth/mfa"), RateLimitTier.AUTHENTICATION),
    # Enrolment is unauthenticated and mints a device identity, so it is
    # throttled like a login rather than like the telemetry that follows it.
    # Listed before the general /endpoint prefix so it is not shadowed by it.
    RoutePattern(_prefix("/endpoint/enroll"), RateLimitTier.AUTHENTICATION),
    RoutePattern(_prefix("/endpoint/credential"), RateLimitTier.AUTHENTICATION),
    RoutePattern(_prefix("/endpoint"), RateLimitTier.ENDPOINT_AGENT),
    RoutePattern(_prefix("/scans"), RateLimitTier.SCAN, frozenset({"POST"})),
    RoutePattern(_prefix("/agents"), RateLimitTier.SCAN, frozenset({"POST"})),
    RoutePattern(_prefix("/assistant"), RateLimitTier.ASSISTANT),
    RoutePattern(_prefix("/evaluation"), RateLimitTier.EVALUATION, frozenset({"POST"})),
    # Every state-changing or plaintext-producing vault call. Reveal and
    # document recovery are POSTs precisely so the identifier stays out of URLs
    # and logs, which also means they land here rather than in the READ tier a
    # GET would have taken.
    RoutePattern(
        _prefix("/vault"), RateLimitTier.SECRET, frozenset({"POST", "PUT", "DELETE"})
    ),
)

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class IPRuleSet:
    """
    Network allow and deny lists.

    Deny is evaluated before allow so a blocked address cannot be readmitted by
    a broader allow entry. An empty allow list means "allow everything not
    denied" rather than "allow nothing" — the opposite would make an
    unconfigured deployment reject its own traffic.
    """

    def __init__(
        self,
        allow: Iterable[str] = (),
        deny: Iterable[str] = (),
    ) -> None:
        self._allow = self._parse(allow, "allow")
        self._deny = self._parse(deny, "deny")

    @staticmethod
    def _parse(
        entries: Iterable[str], label: str
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in entries:
            candidate = entry.strip()
            if not candidate:
                continue
            try:
                # strict=False so a host address such as 10.0.0.5/24 is
                # accepted and read as its containing network, which is what
                # someone writing that almost always means.
                networks.append(ipaddress.ip_network(candidate, strict=False))
            except ValueError:
                logger.error(
                    "Ignoring malformed CIDR %r in the edge %s list.", candidate, label
                )
        return networks

    def is_denied(self, address: str) -> bool:
        parsed = self._parse_address(address)
        if parsed is None:
            return False
        return any(parsed in network for network in self._deny)

    def is_allowed(self, address: str) -> bool:
        if self.is_denied(address):
            return False
        if not self._allow:
            return True
        parsed = self._parse_address(address)
        if parsed is None:
            # An unparseable address cannot be shown to be inside the allow
            # list, and an allow list is an explicit decision to admit only
            # known networks — so it is refused rather than waved through.
            return False
        return any(parsed in network for network in self._allow)

    @staticmethod
    def _parse_address(
        address: str,
    ) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            return ipaddress.ip_address(address.strip())
        except ValueError:
            return None

    @property
    def has_rules(self) -> bool:
        return bool(self._allow or self._deny)

    def describe(self) -> dict[str, list[str]]:
        return {
            "allow": [str(network) for network in self._allow],
            "deny": [str(network) for network in self._deny],
        }


@dataclass
class EdgePolicy:
    """The complete set of edge decisions, resolved once at startup."""

    rules: dict[RateLimitTier, RateLimitRule] = field(
        default_factory=lambda: dict(DEFAULT_RULES)
    )
    route_patterns: Sequence[RoutePattern] = DEFAULT_ROUTE_PATTERNS
    ip_rules: IPRuleSet = field(default_factory=IPRuleSet)
    enabled: bool = True
    max_body_bytes: int = 10 * 1024 * 1024
    # Uploads to the document-protection endpoints are legitimately larger than
    # a JSON payload, so they get their own cap rather than raising the global
    # one for every route.
    max_upload_bytes: int = 100 * 1024 * 1024
    upload_path_fragments: tuple[str, ...] = ("/documents", "/upload", "/ingest")
    trusted_hosts: tuple[str, ...] = ()
    hsts_max_age_seconds: int = 63_072_000
    enable_hsts: bool = True

    def tier_for(self, method: str, path: str) -> RateLimitTier:
        for pattern in self.route_patterns:
            if pattern.matches(method, path):
                return pattern.tier
        return (
            RateLimitTier.MUTATION
            if method.upper() in _MUTATING_METHODS
            else RateLimitTier.READ
        )

    def rule_for(self, tier: RateLimitTier) -> RateLimitRule:
        return self.rules.get(tier, DEFAULT_RULES[RateLimitTier.READ])

    def body_limit_for(self, path: str) -> int:
        lowered = path.lower()
        if any(fragment in lowered for fragment in self.upload_path_fragments):
            return self.max_upload_bytes
        return self.max_body_bytes

    def security_headers(self, is_https: bool) -> dict[str, str]:
        """
        Response hardening headers.

        The CSP is restrictive because this API serves JSON to a packaged
        Electron renderer, not HTML to a browser — there is no legitimate
        reason for a response from it to load a script, frame, or font from
        anywhere. If the API is ever made to serve a UI directly, this needs
        revisiting rather than loosening in place.
        """
        headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Permissions-Policy": (
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                "magnetometer=(), microphone=(), payment=(), usb=()"
            ),
            "Content-Security-Policy": (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                "form-action 'none'"
            ),
            # Endpoint security data must not be retained by an intermediary.
            "Cache-Control": "no-store",
        }
        # Sent only over HTTPS: a browser ignores HSTS on a plaintext response,
        # and emitting it there just adds noise to every local development
        # request.
        if is_https and self.enable_hsts:
            headers["Strict-Transport-Security"] = (
                f"max-age={self.hsts_max_age_seconds}; includeSubDomains"
            )
        return headers

    def describe(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "tiers": {
                tier.value: {
                    "capacity": rule.capacity,
                    "per_seconds": rule.per_seconds,
                    "per_ip_capacity": rule.ip_capacity,
                }
                for tier, rule in self.rules.items()
            },
            "max_body_bytes": self.max_body_bytes,
            "max_upload_bytes": self.max_upload_bytes,
            "trusted_hosts": list(self.trusted_hosts),
            "ip_rules": self.ip_rules.describe(),
        }


_policy: Optional[EdgePolicy] = None


def build_edge_policy() -> EdgePolicy:
    from app.config import get_settings

    settings = get_settings()
    rules = dict(DEFAULT_RULES)

    # Configured overrides replace only the capacity, keeping each tier's
    # window. Exposing every bucket parameter as an environment variable would
    # be a large surface for something that is rarely tuned beyond "tighter" or
    # "looser".
    overrides: dict[RateLimitTier, Optional[int]] = {
        RateLimitTier.READ: settings.edge_rate_limit_read_per_minute,
        RateLimitTier.MUTATION: settings.edge_rate_limit_mutation_per_minute,
        RateLimitTier.AUTHENTICATION: settings.edge_rate_limit_auth_per_minute,
    }
    for tier, capacity in overrides.items():
        if capacity:
            base = rules[tier]
            rules[tier] = RateLimitRule(
                capacity=capacity,
                per_seconds=base.per_seconds,
                per_ip_capacity=base.per_ip_capacity,
            )

    return EdgePolicy(
        rules=rules,
        ip_rules=IPRuleSet(
            allow=settings.edge_ip_allowlist_entries,
            deny=settings.edge_ip_denylist_entries,
        ),
        enabled=settings.edge_security_enabled,
        max_body_bytes=settings.edge_max_body_bytes,
        max_upload_bytes=settings.edge_max_upload_bytes,
        trusted_hosts=tuple(settings.edge_trusted_host_entries),
        enable_hsts=settings.edge_enable_hsts,
    )


def get_edge_policy() -> EdgePolicy:
    global _policy
    if _policy is None:
        _policy = build_edge_policy()
    return _policy


def set_edge_policy(policy: EdgePolicy) -> None:
    global _policy
    _policy = policy


def reset_edge_policy() -> None:
    global _policy
    _policy = None

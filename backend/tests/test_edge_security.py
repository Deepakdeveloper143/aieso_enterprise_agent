from __future__ import annotations

import asyncio

import pytest

from app.edge.policy import (
    DEFAULT_RULES,
    EdgePolicy,
    IPRuleSet,
    RateLimitRule,
    RateLimitTier,
)
from app.edge.rate_limit import (
    InMemoryRateLimitBackend,
    RateLimiter,
    build_rate_limiter,
)


# ----------------------------------------------------------------------
# Tier classification
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "method,path,expected",
    [
        ("GET", "/api/v1/health", RateLimitTier.EXEMPT),
        ("GET", "/api/v1/health/live", RateLimitTier.EXEMPT),
        ("POST", "/api/v1/auth/login", RateLimitTier.AUTHENTICATION),
        ("POST", "/api/v1/auth/refresh", RateLimitTier.AUTHENTICATION),
        ("POST", "/api/v1/auth/mfa/verify", RateLimitTier.AUTHENTICATION),
        ("POST", "/api/v1/scans", RateLimitTier.SCAN),
        ("GET", "/api/v1/scans", RateLimitTier.READ),
        ("POST", "/api/v1/assistant/chat", RateLimitTier.ASSISTANT),
        ("POST", "/api/v1/evaluation/runs", RateLimitTier.EVALUATION),
        ("GET", "/api/v1/findings", RateLimitTier.READ),
        ("DELETE", "/api/v1/findings/abc", RateLimitTier.MUTATION),
        # Prefixes are matched with or without the version segment, so an
        # unversioned mount classifies identically.
        ("POST", "/auth/login", RateLimitTier.AUTHENTICATION),
    ],
)
def test_routes_are_classified_by_what_they_cost(method, path, expected):
    assert EdgePolicy().tier_for(method, path) is expected


def test_authentication_is_the_tightest_tier():
    """
    Every login attempt runs bcrypt at 12 rounds, making it both the most
    expensive unauthenticated endpoint and the one most worth hammering.
    """
    auth = DEFAULT_RULES[RateLimitTier.AUTHENTICATION]
    read = DEFAULT_RULES[RateLimitTier.READ]
    assert auth.ip_capacity < read.ip_capacity
    assert auth.ip_rate_per_second < read.ip_rate_per_second


def test_the_auth_tier_leaves_room_for_the_account_lockout_to_engage():
    """
    The edge limit and the per-account lockout answer different attacks. If the
    edge fired first, a single-source attempt would get a bare 429 and the
    account would never lock — costing the audited failure trail and the
    lockout record that an investigation actually reads.
    """
    from app.api.v1.endpoints.auth import MAX_FAILED_ATTEMPTS

    assert DEFAULT_RULES[RateLimitTier.AUTHENTICATION].ip_capacity > MAX_FAILED_ATTEMPTS


def test_upload_paths_get_a_larger_body_allowance():
    policy = EdgePolicy()
    assert policy.body_limit_for("/api/v1/findings") == policy.max_body_bytes
    assert policy.body_limit_for("/api/v1/quantum/documents") == policy.max_upload_bytes


def test_rule_rejects_a_nonsensical_definition():
    with pytest.raises(ValueError):
        RateLimitRule(capacity=0, per_seconds=60)
    with pytest.raises(ValueError):
        RateLimitRule(capacity=10, per_seconds=0)


# ----------------------------------------------------------------------
# Security headers
# ----------------------------------------------------------------------

def test_security_headers_are_restrictive_for_a_json_api():
    headers = EdgePolicy().security_headers(is_https=True)
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"


def test_hsts_is_only_sent_over_https():
    """A browser ignores HSTS on a plaintext response; sending it is noise."""
    assert "Strict-Transport-Security" in EdgePolicy().security_headers(True)
    assert "Strict-Transport-Security" not in EdgePolicy().security_headers(False)


# ----------------------------------------------------------------------
# Network rules
# ----------------------------------------------------------------------

def test_deny_is_evaluated_before_allow():
    """A blocked address must not be readmitted by a broader allow entry."""
    rules = IPRuleSet(allow=["10.0.0.0/8"], deny=["10.1.2.3/32"])
    assert rules.is_allowed("10.0.0.5") is True
    assert rules.is_allowed("10.1.2.3") is False


def test_an_empty_allowlist_permits_everything_not_denied():
    """The opposite default would make an unconfigured deployment refuse itself."""
    rules = IPRuleSet(deny=["203.0.113.0/24"])
    assert rules.is_allowed("8.8.8.8") is True
    assert rules.is_allowed("203.0.113.7") is False


def test_an_unparseable_address_is_refused_when_an_allowlist_exists():
    rules = IPRuleSet(allow=["10.0.0.0/8"])
    assert rules.is_allowed("unknown") is False
    # With no allowlist there is nothing to fail to match against.
    assert IPRuleSet().is_allowed("unknown") is True


def test_malformed_cidr_entries_are_dropped_rather_than_crashing_startup():
    rules = IPRuleSet(allow=["10.0.0.0/8", "not-a-cidr", ""])
    assert rules.describe()["allow"] == ["10.0.0.0/8"]


def test_host_addresses_are_accepted_as_their_containing_network():
    rules = IPRuleSet(allow=["10.0.0.5/24"])
    assert rules.is_allowed("10.0.0.200") is True


# ----------------------------------------------------------------------
# Token bucket
# ----------------------------------------------------------------------

async def test_bucket_allows_a_burst_then_refuses():
    limiter = RateLimiter(InMemoryRateLimitBackend())
    scopes = [("auth:ip", "1.2.3.4", 3, 3 / 60)]

    outcomes = [(await limiter.check(scopes)).allowed for _ in range(5)]
    assert outcomes == [True, True, True, False, False]


async def test_refusal_reports_a_usable_retry_after():
    limiter = RateLimiter(InMemoryRateLimitBackend())
    scopes = [("auth:ip", "1.2.3.4", 2, 2 / 60)]

    await limiter.check(scopes)
    await limiter.check(scopes)
    decision = await limiter.check(scopes)

    assert decision.allowed is False
    headers = decision.headers()
    assert headers["Retry-After"] == "30"
    assert headers["X-RateLimit-Limit"] == "2"
    assert headers["X-RateLimit-Remaining"] == "0"


async def test_allowed_requests_also_carry_limit_headers():
    """A client should be able to slow down before it is refused."""
    limiter = RateLimiter(InMemoryRateLimitBackend())
    decision = await limiter.check([("read:ip", "1.2.3.4", 10, 10 / 60)])
    assert decision.allowed is True
    assert "Retry-After" not in decision.headers()
    assert decision.headers()["X-RateLimit-Remaining"] == "9"


async def test_buckets_are_isolated_per_key():
    limiter = RateLimiter(InMemoryRateLimitBackend())
    rule = [("auth:ip", "1.1.1.1", 1, 1 / 60)]
    other = [("auth:ip", "2.2.2.2", 1, 1 / 60)]

    assert (await limiter.check(rule)).allowed is True
    assert (await limiter.check(rule)).allowed is False
    assert (await limiter.check(other)).allowed is True


async def test_the_first_refusal_wins_across_scopes():
    """
    A per-IP and a per-identity limit both apply; exhausting either is enough.
    """
    limiter = RateLimiter(InMemoryRateLimitBackend())
    scopes = [
        ("tier:ip", "1.2.3.4", 10, 10 / 60),
        ("tier:identity", "token-digest", 1, 1 / 60),
    ]

    assert (await limiter.check(scopes)).allowed is True
    refused = await limiter.check(scopes)
    assert refused.allowed is False
    assert refused.scope == "tier:identity"


async def test_a_passing_check_reports_the_tightest_remaining_allowance():
    limiter = RateLimiter(InMemoryRateLimitBackend())
    decision = await limiter.check(
        [
            ("tier:ip", "1.2.3.4", 100, 100 / 60),
            ("tier:identity", "token", 5, 5 / 60),
        ]
    )
    assert decision.allowed is True
    assert decision.remaining == 4


async def test_bucket_refills_over_time():
    backend = InMemoryRateLimitBackend()
    limiter = RateLimiter(backend)
    # One token per 50ms, so the wait below is short but unambiguous.
    scopes = [("read:ip", "1.2.3.4", 1, 20.0)]

    assert (await limiter.check(scopes)).allowed is True
    assert (await limiter.check(scopes)).allowed is False
    await asyncio.sleep(0.08)
    assert (await limiter.check(scopes)).allowed is True


async def test_storage_is_bounded_against_address_spraying():
    """
    The key space includes client addresses, whose cardinality an attacker
    controls. Without a cap the limiter becomes the exhaustion it prevents.
    """
    backend = InMemoryRateLimitBackend(max_entries=16)
    limiter = RateLimiter(backend)

    for index in range(200):
        await limiter.check([("read:ip", f"10.0.{index // 256}.{index % 256}", 5, 5 / 60)])

    assert backend.size <= 16


async def test_concurrent_consumption_never_exceeds_capacity():
    limiter = RateLimiter(InMemoryRateLimitBackend())
    scopes = [("read:ip", "1.2.3.4", 10, 10 / 60)]

    results = await asyncio.gather(*(limiter.check(scopes) for _ in range(40)))
    assert sum(1 for decision in results if decision.allowed) == 10


def test_a_missing_redis_package_degrades_to_process_local_limits():
    """Losing shared limits is bad; failing to start over it is worse."""
    limiter = build_rate_limiter(redis_url=None)
    assert isinstance(limiter.backend, InMemoryRateLimitBackend)


# ----------------------------------------------------------------------
# Device plane
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "method,path,expected",
    [
        # Enrolment is unauthenticated and mints a device identity, so it is
        # throttled like a login rather than like the telemetry that follows.
        ("POST", "/api/v1/endpoint/enroll", RateLimitTier.AUTHENTICATION),
        ("POST", "/api/v1/endpoint/credential/rotate", RateLimitTier.AUTHENTICATION),
        ("POST", "/api/v1/endpoint/heartbeat", RateLimitTier.ENDPOINT_AGENT),
        ("GET", "/api/v1/endpoint/tasks", RateLimitTier.ENDPOINT_AGENT),
        ("POST", "/api/v1/endpoint/events", RateLimitTier.ENDPOINT_AGENT),
    ],
)
def test_the_device_plane_is_classified_separately_from_human_traffic(
    method, path, expected
):
    assert EdgePolicy().tier_for(method, path) is expected


def test_the_device_tier_tolerates_a_whole_office_behind_one_address():
    """
    A thousand endpoints heartbeating once a minute through one NATed address
    is 1000 req/min from a single IP — far above anything a person generates.
    The per-credential allowance is the limit that actually bites, so one
    misbehaving agent is throttled without taking its whole site offline.
    """
    device = DEFAULT_RULES[RateLimitTier.ENDPOINT_AGENT]
    read = DEFAULT_RULES[RateLimitTier.READ]

    assert device.ip_capacity > read.ip_capacity * 10
    assert device.capacity < device.ip_capacity

"""
AI-ESO Edge Security Layer.

The outermost ring of the application, responsible for everything that should
happen *before* a request is allowed to reach routing, authentication, or the
database:

- `rate_limit`  — token-bucket throttling with pluggable storage.
- `policy`      — which limits apply to which route, and network-level rules.
- `middleware`  — the ASGI components that enforce the above, plus response
                  hardening headers and request-size caps.

The layer's job is to make cheap rejections cheap. An unauthenticated flood of
login attempts should cost a dictionary lookup, not a bcrypt verification and
a database round trip; an oversized upload should be refused on its
Content-Length rather than after being buffered in memory.

Nothing here makes an authorization decision — that remains the responsibility
of `app.core.permissions` and `app.api.deps`, which have the user context this
layer deliberately does not.
"""

from app.edge.policy import (
    DEFAULT_RULES,
    EdgePolicy,
    IPRuleSet,
    RateLimitRule,
    RateLimitTier,
    build_edge_policy,
    get_edge_policy,
    reset_edge_policy,
    set_edge_policy,
)
from app.edge.rate_limit import (
    InMemoryRateLimitBackend,
    RateLimitBackend,
    RateLimitDecision,
    RateLimiter,
    RateLimitError,
    RedisRateLimitBackend,
    build_rate_limiter,
    get_rate_limiter,
    reset_rate_limiter,
    set_rate_limiter,
)

__all__ = [
    "DEFAULT_RULES",
    "EdgePolicy",
    "IPRuleSet",
    "RateLimitRule",
    "RateLimitTier",
    "build_edge_policy",
    "get_edge_policy",
    "reset_edge_policy",
    "set_edge_policy",
    "InMemoryRateLimitBackend",
    "RateLimitBackend",
    "RateLimitDecision",
    "RateLimiter",
    "RateLimitError",
    "RedisRateLimitBackend",
    "build_rate_limiter",
    "get_rate_limiter",
    "reset_rate_limiter",
    "set_rate_limiter",
]

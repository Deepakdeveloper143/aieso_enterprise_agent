from __future__ import annotations

import asyncio
import logging
import math
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from app.exceptions import AIESOBaseError

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Token-bucket rate limiting.
#
# A token bucket rather than a fixed window: a fixed window lets a caller
# spend an entire quota in the last instant of one window and again in the
# first instant of the next, producing a burst of twice the intended rate
# exactly at the boundary. The bucket refills continuously, so the average is
# held while a genuine short burst — a dashboard loading eight panels at once
# — still succeeds.
# ----------------------------------------------------------------------


class RateLimitError(AIESOBaseError):
    """A rate limit was exceeded."""

    def __init__(self, retry_after_seconds: float, scope: str) -> None:
        super().__init__(
            f"Rate limit exceeded for {scope}. Retry in "
            f"{max(1, math.ceil(retry_after_seconds))} second(s).",
            code="RATE_LIMITED",
        )
        self.retry_after_seconds = retry_after_seconds
        self.scope = scope


@dataclass(frozen=True)
class RateLimitDecision:
    """The outcome of one limiter evaluation."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: float
    reset_after_seconds: float
    scope: str

    def headers(self) -> dict[str, str]:
        """
        RFC-style rate-limit headers.

        Returned on allowed requests as well as rejected ones so a
        well-behaved client can slow down before it is refused, rather than
        discovering the limit only by hitting it.
        """
        values = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining)),
            "X-RateLimit-Reset": str(max(0, math.ceil(self.reset_after_seconds))),
        }
        if not self.allowed:
            values["Retry-After"] = str(max(1, math.ceil(self.retry_after_seconds)))
        return values


@dataclass
class _Bucket:
    tokens: float
    last_refill: float

    def refill(self, now: float, capacity: float, rate_per_second: float) -> None:
        elapsed = now - self.last_refill
        if elapsed <= 0:
            return
        self.tokens = min(capacity, self.tokens + elapsed * rate_per_second)
        self.last_refill = now


class RateLimitBackend(ABC):
    """
    Storage for bucket state.

    Abstract because a single-process deployment wants an in-memory dict while
    a horizontally scaled one needs shared state — and a limiter that is
    per-process silently multiplies the effective limit by the replica count.
    """

    @abstractmethod
    async def consume(
        self,
        key: str,
        capacity: int,
        rate_per_second: float,
        cost: float,
        scope: str,
    ) -> RateLimitDecision:
        """Attempt to take `cost` tokens from `key`'s bucket."""

    @abstractmethod
    async def reset(self, key: Optional[str] = None) -> None:
        """Clear one bucket, or all of them when `key` is None."""

    async def close(self) -> None:  # pragma: no cover - default no-op
        return None


class InMemoryRateLimitBackend(RateLimitBackend):
    """
    Process-local bucket storage.

    Bounded by `max_entries`: the key space includes client IP addresses,
    which an attacker controls the cardinality of. Without a cap, a spray of
    spoofed forwarded-for values would turn the limiter itself into the memory
    exhaustion it exists to prevent. When the cap is reached, buckets that
    have refilled to full are evicted first — a full bucket carries no
    information, since recreating it yields the same state.
    """

    def __init__(self, max_entries: int = 100_000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1.")
        self._buckets: dict[str, _Bucket] = {}
        self._max_entries = max_entries
        self._lock = asyncio.Lock()

    async def consume(
        self,
        key: str,
        capacity: int,
        rate_per_second: float,
        cost: float,
        scope: str,
    ) -> RateLimitDecision:
        now = time.monotonic()
        async with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_entries:
                    self._evict(now, capacity, rate_per_second)
                bucket = _Bucket(tokens=float(capacity), last_refill=now)
                self._buckets[key] = bucket

            bucket.refill(now, float(capacity), rate_per_second)

            if bucket.tokens >= cost:
                bucket.tokens -= cost
                allowed = True
                retry_after = 0.0
            else:
                allowed = False
                deficit = cost - bucket.tokens
                retry_after = deficit / rate_per_second if rate_per_second > 0 else float("inf")

            remaining = int(bucket.tokens)
            reset_after = (
                (capacity - bucket.tokens) / rate_per_second if rate_per_second > 0 else 0.0
            )

        return RateLimitDecision(
            allowed=allowed,
            limit=capacity,
            remaining=remaining,
            retry_after_seconds=retry_after,
            reset_after_seconds=reset_after,
            scope=scope,
        )

    def _evict(self, now: float, capacity: int, rate_per_second: float) -> None:
        """
        Drop buckets that no longer carry state.

        Called with the lock held. If no bucket has fully refilled — every
        caller is actively throttled — the oldest tenth is dropped so the map
        cannot wedge; those callers get a fresh allowance, which is the safe
        failure direction for availability but is why the cap should be set
        generously.
        """
        full: list[str] = []
        for bucket_key, bucket in self._buckets.items():
            projected = min(
                float(capacity),
                bucket.tokens + (now - bucket.last_refill) * rate_per_second,
            )
            if projected >= capacity:
                full.append(bucket_key)

        if full:
            for bucket_key in full:
                self._buckets.pop(bucket_key, None)
            logger.debug("Rate limiter evicted %d refilled buckets.", len(full))
            return

        oldest = sorted(self._buckets.items(), key=lambda item: item[1].last_refill)
        drop_count = max(1, len(oldest) // 10)
        for bucket_key, _ in oldest[:drop_count]:
            self._buckets.pop(bucket_key, None)
        logger.warning(
            "Rate limiter at capacity with no idle buckets; dropped %d oldest entries.",
            drop_count,
        )

    async def reset(self, key: Optional[str] = None) -> None:
        async with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)

    @property
    def size(self) -> int:
        return len(self._buckets)


class RedisRateLimitBackend(RateLimitBackend):
    """
    Shared bucket storage for multi-replica deployments.

    The refill and take are performed in a Lua script so the read-modify-write
    is atomic on the server. Doing it with separate GET/SET calls would let
    two replicas both read the same token count and both decide they may
    proceed, which is precisely the race a shared limiter exists to remove.

    Falls back to the supplied in-memory backend when Redis is unreachable:
    losing the ability to throttle is bad, but refusing all traffic because
    the throttle store is down is worse. Every fallback is logged.
    """

    _SCRIPT = """
    local key = KEYS[1]
    local capacity = tonumber(ARGV[1])
    local rate = tonumber(ARGV[2])
    local cost = tonumber(ARGV[3])
    local now = tonumber(ARGV[4])
    local ttl = tonumber(ARGV[5])

    local state = redis.call('HMGET', key, 'tokens', 'ts')
    local tokens = tonumber(state[1])
    local ts = tonumber(state[2])

    if tokens == nil then
        tokens = capacity
        ts = now
    end

    local elapsed = now - ts
    if elapsed > 0 then
        tokens = math.min(capacity, tokens + elapsed * rate)
    end

    local allowed = 0
    if tokens >= cost then
        tokens = tokens - cost
        allowed = 1
    end

    redis.call('HMSET', key, 'tokens', tokens, 'ts', now)
    redis.call('EXPIRE', key, ttl)

    return {allowed, tostring(tokens)}
    """

    def __init__(self, redis_client: object, fallback: RateLimitBackend) -> None:
        self._redis = redis_client
        self._fallback = fallback
        self._script_sha: Optional[str] = None
        self._degraded = False

    async def consume(
        self,
        key: str,
        capacity: int,
        rate_per_second: float,
        cost: float,
        scope: str,
    ) -> RateLimitDecision:
        namespaced = f"aieso:rl:{key}"
        # Generous relative to the refill time so a bucket is not forgotten
        # while its owner is still being throttled.
        ttl = max(60, int((capacity / rate_per_second) * 2) if rate_per_second > 0 else 60)
        now = time.time()

        try:
            if self._script_sha is None:
                self._script_sha = await self._redis.script_load(self._SCRIPT)  # type: ignore[attr-defined]
            raw = await self._redis.evalsha(  # type: ignore[attr-defined]
                self._script_sha,
                1,
                namespaced,
                capacity,
                rate_per_second,
                cost,
                now,
                ttl,
            )
            self._degraded = False
        except Exception as exc:
            if not self._degraded:
                logger.error(
                    "Rate limit backend degraded to in-process storage — Redis error: %s",
                    exc,
                )
                self._degraded = True
            # Reset so a reconnected server re-registers the script.
            self._script_sha = None
            return await self._fallback.consume(key, capacity, rate_per_second, cost, scope)

        allowed = bool(int(raw[0]))
        tokens = float(raw[1])
        retry_after = (
            0.0
            if allowed
            else ((cost - tokens) / rate_per_second if rate_per_second > 0 else float("inf"))
        )
        reset_after = (
            (capacity - tokens) / rate_per_second if rate_per_second > 0 else 0.0
        )

        return RateLimitDecision(
            allowed=allowed,
            limit=capacity,
            remaining=int(tokens),
            retry_after_seconds=retry_after,
            reset_after_seconds=reset_after,
            scope=scope,
        )

    async def reset(self, key: Optional[str] = None) -> None:
        await self._fallback.reset(key)
        try:
            if key is None:
                cursor = 0
                while True:
                    cursor, keys = await self._redis.scan(  # type: ignore[attr-defined]
                        cursor, match="aieso:rl:*", count=500
                    )
                    if keys:
                        await self._redis.delete(*keys)  # type: ignore[attr-defined]
                    if cursor == 0:
                        break
            else:
                await self._redis.delete(f"aieso:rl:{key}")  # type: ignore[attr-defined]
        except Exception as exc:
            logger.warning("Could not reset Redis rate-limit state: %s", exc)

    @property
    def is_degraded(self) -> bool:
        return self._degraded


class RateLimiter:
    """
    Evaluates a request against one or more rules.

    Multiple scopes are checked in order and the *first* refusal wins, so a
    per-IP limit and a per-account limit both apply. Order matters for cost:
    the cheapest and broadest scope is evaluated first, so an address already
    being flooded is rejected without consulting the narrower rules.
    """

    def __init__(self, backend: RateLimitBackend) -> None:
        self._backend = backend

    @property
    def backend(self) -> RateLimitBackend:
        return self._backend

    async def check(
        self,
        scopes: list[tuple[str, str, int, float]],
        cost: float = 1.0,
    ) -> RateLimitDecision:
        """
        Evaluate `scopes` as (scope_name, key, capacity, rate_per_second).

        Returns the first refusal, or the decision with the least headroom
        when everything passes — reporting the tightest remaining allowance is
        what makes the response headers actionable.
        """
        if not scopes:
            return RateLimitDecision(
                allowed=True,
                limit=0,
                remaining=0,
                retry_after_seconds=0.0,
                reset_after_seconds=0.0,
                scope="none",
            )

        tightest: Optional[RateLimitDecision] = None
        for scope, key, capacity, rate in scopes:
            decision = await self._backend.consume(
                key=f"{scope}:{key}",
                capacity=capacity,
                rate_per_second=rate,
                cost=cost,
                scope=scope,
            )
            if not decision.allowed:
                return decision
            if tightest is None or decision.remaining < tightest.remaining:
                tightest = decision

        assert tightest is not None
        return tightest

    async def reset(self, key: Optional[str] = None) -> None:
        await self._backend.reset(key)


_limiter: Optional[RateLimiter] = None


def build_rate_limiter(
    redis_url: Optional[str] = None,
    max_entries: int = 100_000,
) -> RateLimiter:
    """
    Construct a limiter, preferring shared storage when Redis is configured.

    The Redis client is imported lazily and its absence is not fatal: `redis`
    is an optional dependency, and a single-node install should not fail to
    start because a package it does not need is missing.
    """
    memory = InMemoryRateLimitBackend(max_entries=max_entries)
    if not redis_url:
        return RateLimiter(memory)

    try:
        import redis.asyncio as redis_asyncio  # type: ignore[import-not-found]
    except ImportError:
        logger.warning(
            "REDIS_URL is set but the 'redis' package is not installed; "
            "rate limiting will be per-process only."
        )
        return RateLimiter(memory)

    try:
        client = redis_asyncio.from_url(redis_url, decode_responses=True)
    except Exception as exc:
        logger.warning("Could not create a Redis client (%s); using in-process limits.", exc)
        return RateLimiter(memory)

    logger.info("Rate limiting backed by Redis at %s", _safe_redis_target(redis_url))
    return RateLimiter(RedisRateLimitBackend(client, fallback=memory))


def _safe_redis_target(url: str) -> str:
    """Host and port only — a Redis URL may embed a password."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return f"{parsed.hostname or 'unknown'}:{parsed.port or 6379}"
    except Exception:  # pragma: no cover - diagnostics must not raise
        return "configured target"


def get_rate_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        from app.config import get_settings

        settings = get_settings()
        _limiter = build_rate_limiter(
            redis_url=settings.redis_url,
            max_entries=settings.edge_rate_limit_max_tracked_keys,
        )
    return _limiter


def set_rate_limiter(limiter: RateLimiter) -> None:
    """Install a limiter explicitly. Used by tests and by startup wiring."""
    global _limiter
    _limiter = limiter


def reset_rate_limiter() -> None:
    global _limiter
    _limiter = None

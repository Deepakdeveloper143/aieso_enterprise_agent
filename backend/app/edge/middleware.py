from __future__ import annotations

import hashlib
import logging
from typing import Callable, Optional

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.edge.policy import EdgePolicy, RateLimitTier, get_edge_policy
from app.edge.rate_limit import RateLimitDecision, RateLimiter, get_rate_limiter
from app.observability.middleware import client_ip, route_template
from app.observability.registry import get_instruments

logger = logging.getLogger(__name__)


def _reject(
    status_code: int,
    code: str,
    message: str,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    """
    A refusal in the same envelope every other AI-ESO error uses.

    Consistency matters here: the desktop client parses `error` and `message`
    from every failure, and an edge rejection shaped differently from an
    application error would surface to the user as an unhandled crash rather
    than a readable message.
    """
    return JSONResponse(
        status_code=status_code,
        content={"error": code, "message": message},
        headers=headers or {},
    )


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Applies response hardening headers to every response.

    Separate from the guard middleware and installed outside it so the headers
    are present on rejections and on unhandled errors too — the responses most
    likely to carry detail worth not leaking.
    """

    def __init__(self, app: ASGIApp, policy: Optional[EdgePolicy] = None) -> None:
        super().__init__(app)
        self._policy = policy or get_edge_policy()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        is_https = request.url.scheme == "https" or (
            request.headers.get("X-Forwarded-Proto", "").lower() == "https"
        )
        for header, value in self._policy.security_headers(is_https).items():
            # setdefault semantics: a route that deliberately set its own
            # Cache-Control (a signed download URL, say) keeps it.
            if header not in response.headers:
                response.headers[header] = value
        return response


class EdgeGuardMiddleware(BaseHTTPMiddleware):
    """
    Refuses traffic that should never reach routing.

    Checks run cheapest-first: a denied network costs a prefix comparison, an
    oversized body costs an integer parse, and only what survives both reaches
    the rate limiter's storage.
    """

    def __init__(
        self,
        app: ASGIApp,
        policy: Optional[EdgePolicy] = None,
        limiter: Optional[RateLimiter] = None,
    ) -> None:
        super().__init__(app)
        self._policy = policy or get_edge_policy()
        self._limiter = limiter
        self._instruments = get_instruments()

    @property
    def limiter(self) -> RateLimiter:
        # Resolved on first use rather than in __init__ so the limiter can be
        # replaced during startup (to install a Redis-backed one) after the
        # middleware stack has already been assembled.
        if self._limiter is None:
            self._limiter = get_rate_limiter()
        return self._limiter

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        policy = self._policy
        if not policy.enabled:
            return await call_next(request)

        instruments = self._instruments
        path = request.url.path
        method = request.method
        caller_ip = client_ip(request)

        # 1. Network rules -------------------------------------------------
        if not policy.ip_rules.is_allowed(caller_ip):
            instruments.edge_rejections.inc(reason="ip_blocked")
            logger.warning("Edge blocked request from %s to %s %s", caller_ip, method, path)
            # 403 rather than 404: the address is refused regardless of what it
            # asked for, and pretending the route does not exist would send an
            # operator debugging their own allowlist on a long detour.
            return _reject(
                403,
                "IP_NOT_PERMITTED",
                "Your network address is not permitted to reach this service.",
            )

        # 2. Host header ----------------------------------------------------
        if policy.trusted_hosts:
            host = (request.headers.get("host") or "").split(":")[0].lower()
            if host and not _host_matches(host, policy.trusted_hosts):
                instruments.edge_rejections.inc(reason="untrusted_host")
                logger.warning("Edge rejected untrusted Host header %r from %s", host, caller_ip)
                return _reject(
                    400, "UNTRUSTED_HOST", "The request Host header is not recognized."
                )

        # 3. Declared body size ---------------------------------------------
        limit = policy.body_limit_for(path)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared = int(content_length)
            except ValueError:
                instruments.edge_rejections.inc(reason="bad_content_length")
                return _reject(
                    400, "INVALID_CONTENT_LENGTH", "The Content-Length header is malformed."
                )
            if declared > limit:
                instruments.edge_rejections.inc(reason="body_too_large")
                logger.warning(
                    "Edge rejected %d-byte body for %s (limit %d)", declared, path, limit
                )
                return _reject(
                    413,
                    "REQUEST_TOO_LARGE",
                    f"The request body exceeds the {limit} byte limit for this endpoint.",
                )

        # 4. Rate limiting ---------------------------------------------------
        tier = policy.tier_for(method, path)
        if tier is not RateLimitTier.EXEMPT:
            decision = await self._evaluate_limits(request, tier, caller_ip)
            if not decision.allowed:
                instruments.edge_rejections.inc(reason=f"rate_limited_{tier.value}")
                logger.warning(
                    "Rate limit hit: %s %s from %s (scope=%s, retry in %.1fs)",
                    method,
                    path,
                    caller_ip,
                    decision.scope,
                    decision.retry_after_seconds,
                )
                return _reject(
                    429,
                    "RATE_LIMITED",
                    "Too many requests. Please slow down and retry shortly.",
                    headers=decision.headers(),
                )
            instruments.edge_rate_limit_remaining.set(decision.remaining, tier=tier.value)
            response = await call_next(request)
            for header, value in decision.headers().items():
                response.headers.setdefault(header, value)
            return response

        return await call_next(request)

    async def _evaluate_limits(
        self, request: Request, tier: RateLimitTier, caller_ip: str
    ) -> RateLimitDecision:
        rule = self._policy.rule_for(tier)
        route = route_template(request)

        scopes: list[tuple[str, str, int, float]] = [
            (f"{tier.value}:ip", f"{caller_ip}|{route}", rule.ip_capacity, rule.ip_rate_per_second)
        ]

        identity = _identity_key(request)
        if identity is not None:
            scopes.append(
                (f"{tier.value}:identity", identity, rule.capacity, rule.rate_per_second)
            )

        try:
            return await self.limiter.check(scopes)
        except Exception as exc:
            # A limiter that cannot decide must not become an outage. Failing
            # open is the deliberate choice: the alternative is that a storage
            # hiccup takes down a security product's own console during the
            # incident it is needed for. The event is logged at error level so
            # a sustained failure is visible rather than silent.
            logger.error("Rate limit evaluation failed (allowing request): %s", exc)
            return RateLimitDecision(
                allowed=True,
                limit=rule.capacity,
                remaining=rule.capacity,
                retry_after_seconds=0.0,
                reset_after_seconds=0.0,
                scope="degraded",
            )


def _identity_key(request: Request) -> Optional[str]:
    """
    A stable per-caller key derived from the bearer token.

    The token's `sub` claim is *not* used, because at this point the signature
    has not been verified — trusting an unverified claim would let a caller
    pick their own rate-limit bucket, and therefore evade the limit entirely
    by rotating it. The token digest has no such problem: it is stable for a
    real session and unforgeable in the only sense that matters here, since
    producing a new one requires actually authenticating.
    """
    header = request.headers.get("authorization")
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return hashlib.sha256(parts[1].strip().encode("utf-8")).hexdigest()[:32]


def _host_matches(host: str, trusted: tuple[str, ...]) -> bool:
    for entry in trusted:
        candidate = entry.strip().lower()
        if not candidate:
            continue
        if candidate == "*":
            return True
        if candidate.startswith("*."):
            # A wildcard covers subdomains and the bare domain, matching the
            # convention used by TLS certificates and reverse proxies.
            suffix = candidate[1:]
            if host.endswith(suffix) or host == candidate[2:]:
                return True
        elif host == candidate:
            return True
    return False

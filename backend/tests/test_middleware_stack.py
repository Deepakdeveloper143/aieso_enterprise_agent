from __future__ import annotations

from typing import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.database import get_db
from app.edge.policy import EdgePolicy, IPRuleSet, RateLimitRule, RateLimitTier
from app.edge.rate_limit import InMemoryRateLimitBackend, RateLimiter
from app.main import app
from app.observability.metrics import get_registry
from tests.factories import PASSWORD, seed_org, seed_user


@pytest_asyncio.fixture
async def client(db_session) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


def _edge_middleware():
    """
    The EdgeGuardMiddleware instance inside the running stack.

    Reached through the app rather than constructed fresh so a test exercises
    the middleware the application actually installed — a separately built one
    would pass even if the wiring in main.py were removed.
    """
    from app.edge.middleware import EdgeGuardMiddleware

    for middleware in app.user_middleware:
        if middleware.cls is EdgeGuardMiddleware:
            return middleware
    raise AssertionError("EdgeGuardMiddleware is not installed in the application.")


@pytest.fixture
def strict_edge(monkeypatch):
    """
    Install a tight policy and a fresh limiter for the duration of a test.

    Each test gets its own limiter so buckets do not leak between them; a
    shared one would make the order tests run in decide whether they pass.
    """
    from app.edge import middleware as edge_middleware
    from app.edge import policy as policy_module
    from app.edge import rate_limit as rate_limit_module

    policy = EdgePolicy(
        rules={
            **{tier: rule for tier, rule in policy_module.DEFAULT_RULES.items()},
            RateLimitTier.READ: RateLimitRule(
                capacity=3, per_seconds=60.0, per_ip_capacity=3
            ),
        },
        max_body_bytes=1_000,
    )
    limiter = RateLimiter(InMemoryRateLimitBackend())

    monkeypatch.setattr(policy_module, "_policy", policy)
    monkeypatch.setattr(rate_limit_module, "_limiter", limiter)

    installed = _edge_middleware()
    monkeypatch.setitem(installed.kwargs, "policy", policy)
    monkeypatch.setitem(installed.kwargs, "limiter", limiter)
    # Starlette builds the middleware stack lazily and caches it; clearing the
    # cache is what makes the swapped policy take effect for this test.
    monkeypatch.setattr(app, "middleware_stack", None)
    app.build_middleware_stack()
    yield policy
    monkeypatch.setattr(app, "middleware_stack", None)


# ----------------------------------------------------------------------
# Response hardening
# ----------------------------------------------------------------------

async def test_every_response_carries_the_hardening_headers(client):
    response = await client.get("/api/v1/health/live")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["referrer-policy"] == "no-referrer"


async def test_correlation_headers_are_returned_on_every_response(client):
    response = await client.get("/api/v1/health/live")
    assert response.headers["x-request-id"]
    assert response.headers["x-correlation-id"]


async def test_an_inbound_correlation_id_is_honoured_when_it_is_safe(client):
    response = await client.get(
        "/api/v1/health/live", headers={"X-Correlation-ID": "desktop-session-42"}
    )
    assert response.headers["x-correlation-id"] == "desktop-session-42"


async def test_a_hostile_correlation_id_is_replaced_rather_than_echoed(client):
    """It lands in the log stream, so a newline-bearing value would forge records."""
    response = await client.get(
        "/api/v1/health/live", headers={"X-Correlation-ID": "bad\nvalue injected"}
    )
    assert response.headers["x-correlation-id"] != "bad\nvalue injected"


async def test_hardening_headers_are_present_on_error_responses(client):
    """The responses most likely to carry detail worth not leaking."""
    response = await client.get("/api/v1/findings")
    assert response.status_code == 401
    assert response.headers["x-content-type-options"] == "nosniff"


# ----------------------------------------------------------------------
# Edge rejections
# ----------------------------------------------------------------------

async def test_an_oversized_body_is_refused_before_it_is_buffered(client, strict_edge):
    response = await client.post(
        "/api/v1/auth/login",
        content=b"x" * 5_000,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == "REQUEST_TOO_LARGE"


async def test_a_rate_limited_caller_gets_a_retry_after(client, strict_edge):
    statuses = [
        (await client.get("/api/v1/findings")).status_code for _ in range(6)
    ]

    assert 429 in statuses
    refused = await client.get("/api/v1/findings")
    assert refused.status_code == 429
    assert refused.json()["error"] == "RATE_LIMITED"
    assert int(refused.headers["retry-after"]) >= 1


async def test_health_probes_are_never_rate_limited(client, strict_edge):
    """A liveness probe that trips the limiter takes the process out of rotation."""
    statuses = [
        (await client.get("/api/v1/health/live")).status_code for _ in range(20)
    ]
    assert set(statuses) == {200}


async def test_a_denied_network_is_refused_with_a_clear_reason(
    client, strict_edge, monkeypatch
):
    monkeypatch.setattr(strict_edge, "ip_rules", IPRuleSet(deny=["0.0.0.0/0"]))

    response = await client.get("/api/v1/health/live")

    assert response.status_code == 403
    assert response.json()["error"] == "IP_NOT_PERMITTED"


async def test_an_untrusted_host_header_is_refused(client, strict_edge, monkeypatch):
    monkeypatch.setattr(strict_edge, "trusted_hosts", ("aieso.example.com",))

    refused = await client.get("/api/v1/health/live", headers={"Host": "evil.test"})
    assert refused.status_code == 400

    accepted = await client.get(
        "/api/v1/health/live", headers={"Host": "aieso.example.com"}
    )
    assert accepted.status_code == 200


async def test_edge_rejections_use_the_same_error_envelope_as_the_application(
    client, strict_edge
):
    """
    The desktop client parses `error` and `message` from every failure; a
    differently shaped rejection surfaces to the user as an unhandled crash.
    """
    for _ in range(6):
        response = await client.get("/api/v1/findings")

    body = response.json()
    assert set(body) >= {"error", "message"}
    assert isinstance(body["message"], str)


# ----------------------------------------------------------------------
# Metrics
# ----------------------------------------------------------------------

async def test_requests_are_recorded_against_a_route_template(client):
    registry = get_registry()
    before = registry.get("aieso_http_requests_total")
    assert before is not None

    await client.get("/api/v1/health/live")

    rendered = registry.render_prometheus()
    assert "aieso_http_requests_total" in rendered
    assert 'route="/api/v1/health/live"' in rendered


async def test_metric_labels_do_not_carry_per_request_identifiers(client):
    """
    A metric labelled by a resource id grows without bound and eventually takes
    the process down; per-entity detail belongs in the audit log.
    """
    await client.get("/api/v1/findings/4f9c8a1d-7e2b-40af-86c5-1b8d9a74f21e")

    rendered = get_registry().render_prometheus()
    assert "4f9c8a1d-7e2b-40af-86c5-1b8d9a74f21e" not in rendered


async def test_the_scrape_endpoint_requires_authentication_by_default(client):
    response = await client.get("/api/v1/observability/metrics")
    assert response.status_code == 401


async def test_an_authorized_role_can_scrape(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "manager@acme.test", "soc_manager")

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "manager@acme.test", "password": PASSWORD},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    response = await client.get(
        "/api/v1/observability/metrics",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")


async def test_an_analyst_may_not_scrape_metrics(client, db_session):
    org = await seed_org(db_session, "Acme", "acme")
    await seed_user(db_session, org, "analyst@acme.test", "analyst")

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@acme.test", "password": PASSWORD},
    )
    token = login.json()["access_token"]

    response = await client.get(
        "/api/v1/observability/metrics",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403


async def test_the_layer_health_probe_is_open_and_names_no_measurements(client):
    response = await client.get("/api/v1/observability/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] in ("ok", "degraded")
    assert set(body["layers"]) == {
        "metrics",
        "cost_tracking",
        "edge",
        "memory",
        "evaluation",
    }

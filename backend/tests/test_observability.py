from __future__ import annotations

import asyncio
import math

import pytest

from app.observability.context import (
    bind_context,
    clear_context,
    current_context,
    reset_context,
    request_context,
    structlog_context_processor,
)
from app.observability.logging import REDACTED, redaction_processor
from app.observability.metrics import (
    Counter,
    Gauge,
    Histogram,
    MetricError,
    MetricRegistry,
)
from app.observability.middleware import route_template, sanitize_correlation_id


@pytest.fixture(autouse=True)
def _clean_context():
    clear_context()
    yield
    clear_context()


# ----------------------------------------------------------------------
# Metric registry
# ----------------------------------------------------------------------

def test_counter_accumulates_per_label_set():
    counter = Counter("requests_total", "help", ("route",))
    counter.inc(route="/a")
    counter.inc(2, route="/a")
    counter.inc(route="/b")

    assert counter.value(route="/a") == 3
    assert counter.value(route="/b") == 1


def test_counter_refuses_to_decrease():
    counter = Counter("requests_total", "help")
    with pytest.raises(MetricError):
        counter.inc(-1)


def test_metric_rejects_an_inconsistent_label_set():
    """
    A metric recorded with mismatched labels produces two series that look like
    one, so the resulting graph is quietly wrong rather than visibly broken.
    """
    counter = Counter("requests_total", "help", ("route", "method"))

    with pytest.raises(MetricError, match="missing"):
        counter.inc(route="/a")
    with pytest.raises(MetricError, match="does not declare"):
        counter.inc(route="/a", method="GET", extra="x")


def test_histogram_buckets_are_cumulative_and_include_inf():
    histogram = Histogram("latency", "help", buckets=(10, 100))
    histogram.observe(5)
    histogram.observe(50)
    histogram.observe(5_000)

    rendered = "\n".join(histogram.render())
    assert 'le="10"} 1' in rendered
    assert 'le="100"} 2' in rendered
    assert 'le="+Inf"} 3' in rendered
    assert histogram.sample_count() == 3
    assert histogram.sample_sum() == 5055


def test_gauge_tracking_restores_on_exception():
    gauge = Gauge("in_flight", "help")

    with pytest.raises(RuntimeError):
        with gauge.tracking():
            assert gauge.value() == 1
            raise RuntimeError("boom")

    assert gauge.value() == 0


def test_registry_is_idempotent_on_name_but_strict_on_shape():
    registry = MetricRegistry()
    first = registry.counter("thing_total", "help", ("a",))
    second = registry.counter("thing_total", "help", ("a",))
    assert first is second

    with pytest.raises(MetricError, match="already registered as"):
        registry.gauge("thing_total", "help", ("a",))
    with pytest.raises(MetricError, match="already registered with labels"):
        registry.counter("thing_total", "help", ("b",))


def test_exposition_escapes_label_values():
    registry = MetricRegistry()
    counter = registry.counter("thing_total", "help", ("path",))
    counter.inc(path='we"ird\\value')

    rendered = registry.render_prometheus()
    assert 'path="we\\"ird\\\\value"' in rendered


def test_empty_metrics_render_nothing_at_all():
    """A bare HELP/TYPE header with no series tells a scraper nothing."""
    registry = MetricRegistry()
    registry.counter("unused_total", "help")
    assert registry.render_prometheus() == ""


def test_histogram_rejects_a_bucketless_definition():
    with pytest.raises(MetricError):
        Histogram("bad", "help", buckets=(math.inf,))


# ----------------------------------------------------------------------
# Correlation context
# ----------------------------------------------------------------------

def test_request_context_generates_a_correlation_id_when_absent():
    with request_context(organization_id="org-1") as context:
        assert context.correlation_id
        assert context.organization_id == "org-1"
    assert current_context().correlation_id is None


def test_bind_context_rejects_an_unknown_key():
    """A correlation value bound to a key nothing reads is worse than none."""
    with pytest.raises(KeyError, match="Unknown observability context key"):
        bind_context(not_a_real_key="x")


def test_bind_context_skips_none_rather_than_clearing():
    tokens = bind_context(request_id="req-1")
    bind_context(request_id=None, user_id="u-1")
    assert current_context().request_id == "req-1"
    assert current_context().user_id == "u-1"
    reset_context(tokens)


async def test_context_propagates_into_concurrently_dispatched_tasks():
    """
    The supervisor dispatches agents with asyncio.gather. If context did not
    flow into those tasks, nothing an agent logged could be tied back to the
    request that triggered it.
    """
    seen: list[str | None] = []

    async def child() -> None:
        seen.append(current_context().correlation_id)

    with request_context(correlation_id="trace-abc"):
        await asyncio.gather(child(), child(), child())

    assert seen == ["trace-abc"] * 3


def test_structlog_processor_merges_context_without_overriding_the_call_site():
    with request_context(correlation_id="trace-1", user_id="u-1"):
        event = structlog_context_processor(None, "info", {"user_id": "explicit"})

    assert event["correlation_id"] == "trace-1"
    # An explicit argument is more specific than ambient context.
    assert event["user_id"] == "explicit"


# ----------------------------------------------------------------------
# Log redaction
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "key",
    ["password", "Groq_API_Key", "authorization", "mfa_secret", "refresh_token"],
)
def test_sensitive_keys_are_redacted_whatever_their_case(key):
    assert redaction_processor(None, "info", {key: "value"})[key] == REDACTED


def test_credential_shaped_values_are_redacted_under_innocuous_keys():
    event = redaction_processor(
        None,
        "info",
        {
            "detail": "failed with Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
            "note": "key gsk_abcdefghijklmnopqrstuvwxyz012345 rejected",
        },
    )
    assert "abcdefghijklmnopqrstuvwxyz" not in event["detail"]
    assert "gsk_abcdefghijklmnopqrstuvwxyz012345" not in event["note"]


def test_redaction_reaches_into_nested_structures():
    event = redaction_processor(
        None,
        "info",
        {"context": {"user": {"email": "a@b.c", "password": "hunter2"}}},
    )
    assert event["context"]["user"]["password"] == REDACTED
    assert event["context"]["user"]["email"] == "a@b.c"


# ----------------------------------------------------------------------
# Route labelling
# ----------------------------------------------------------------------

class _FakeURL:
    def __init__(self, path: str) -> None:
        self.path = path


class _FakeRequest:
    def __init__(self, path: str, route=None) -> None:
        self.url = _FakeURL(path)
        self.scope = {"route": route} if route else {}


def test_route_template_normalizes_identifier_segments():
    """
    Without this, scanning random URLs creates one metric series per probe —
    the limiter's own memory becomes the denial of service.
    """
    request = _FakeRequest(
        "/api/v1/findings/4f9c8a1d-7e2b-40af-86c5-1b8d9a74f21e/detail"
    )
    assert route_template(request) == "/api/v1/findings/:id/detail"

    assert route_template(_FakeRequest("/api/v1/scans/12345")) == "/api/v1/scans/:id"


def test_route_template_prefers_the_matched_route_when_available():
    class _Route:
        path_format = "/api/v1/findings/{finding_id}"

    request = _FakeRequest("/api/v1/findings/abc", route=_Route())
    assert route_template(request) == "/api/v1/findings/{finding_id}"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("trace-abc.123", "trace-abc.123"),
        ("  spaced  ", "spaced"),
        ("has space", None),
        ("bad\nnewline", None),
        ("x" * 200, None),
        (None, None),
    ],
)
def test_inbound_correlation_ids_are_treated_as_untrusted(raw, expected):
    """
    A correlation id arrives from outside the trust boundary and lands in the
    log stream, so an unbounded or newline-bearing value would let a caller
    forge log records.
    """
    assert sanitize_correlation_id(raw) == expected

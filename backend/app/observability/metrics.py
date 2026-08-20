from __future__ import annotations

import math
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator, Optional, Sequence

from app.exceptions import AIESOBaseError

# ----------------------------------------------------------------------
# A metric registry with no third-party dependency.
#
# `prometheus-client` is listed in requirements.txt but is not installed in
# every environment this runs in, and metrics that vanish when an optional
# package is missing are worse than no metrics: the dashboard goes blank
# without anything failing loudly. The exposition format is a stable, small
# text protocol, so implementing it directly removes a runtime import from the
# hot path of every request and keeps this module importable anywhere —
# including inside agents that must not depend on the web stack.
# ----------------------------------------------------------------------


class MetricError(AIESOBaseError):
    """A metric was defined or recorded incorrectly."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="METRIC_ERROR")


# Durations across AI-ESO span three orders of magnitude — a permission check
# is sub-millisecond, an agent scan is minutes — so the default ladder is
# expressed in milliseconds and reaches 60s. Buckets are cumulative in the
# exposition, per the Prometheus format.
DEFAULT_DURATION_BUCKETS_MS: tuple[float, ...] = (
    1, 5, 10, 25, 50, 100, 250, 500,
    1_000, 2_500, 5_000, 10_000, 30_000, 60_000,
)

# Findings-per-scan, tokens-per-call, and payload sizes are counts rather than
# durations and need their own ladder.
DEFAULT_SIZE_BUCKETS: tuple[float, ...] = (
    1, 5, 10, 25, 50, 100, 250, 500, 1_000, 5_000, 10_000, 50_000, 100_000,
)

_VALID_NAME_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:"
)


def _validate_name(name: str) -> str:
    if not name:
        raise MetricError("Metric name must not be empty.")
    if name[0].isdigit():
        raise MetricError(f"Metric name {name!r} must not start with a digit.")
    invalid = set(name) - _VALID_NAME_CHARS
    if invalid:
        raise MetricError(
            f"Metric name {name!r} contains characters invalid in the "
            f"Prometheus exposition format: {''.join(sorted(invalid))}"
        )
    return name


def _escape_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _escape_label_value(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def _format_float(value: float) -> str:
    """Render a sample value the way the exposition format expects."""
    if value == math.inf:
        return "+Inf"
    if value == -math.inf:
        return "-Inf"
    if math.isnan(value):
        return "NaN"
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(value)


class _Metric:
    """Shared label handling and rendering scaffolding."""

    metric_type = "untyped"

    def __init__(
        self,
        name: str,
        documentation: str,
        labelnames: Sequence[str] = (),
    ) -> None:
        self.name = _validate_name(name)
        self.documentation = documentation
        self.labelnames: tuple[str, ...] = tuple(labelnames)
        for label in self.labelnames:
            _validate_name(label)
        self._lock = threading.Lock()

    def _key(self, labels: dict[str, object]) -> tuple[str, ...]:
        """
        Turn a label mapping into an ordered key.

        Both missing and unexpected labels raise rather than being tolerated:
        a metric recorded with an inconsistent label set produces two series
        that look like one, and the resulting graph is quietly wrong instead
        of visibly broken.
        """
        if not self.labelnames:
            if labels:
                raise MetricError(
                    f"Metric {self.name!r} declares no labels but received "
                    f"{sorted(labels)}."
                )
            return ()

        missing = [name for name in self.labelnames if name not in labels]
        if missing:
            raise MetricError(
                f"Metric {self.name!r} requires labels {list(self.labelnames)}; "
                f"missing {missing}."
            )
        extra = [name for name in labels if name not in self.labelnames]
        if extra:
            raise MetricError(
                f"Metric {self.name!r} does not declare labels {extra}."
            )
        return tuple(str(labels[name]) for name in self.labelnames)

    def _label_suffix(self, key: tuple[str, ...], extra: Optional[tuple[str, str]] = None) -> str:
        pairs = [
            f'{name}="{_escape_label_value(value)}"'
            for name, value in zip(self.labelnames, key)
        ]
        if extra is not None:
            pairs.append(f'{extra[0]}="{_escape_label_value(extra[1])}"')
        return "{" + ",".join(pairs) + "}" if pairs else ""

    def _header(self) -> list[str]:
        return [
            f"# HELP {self.name} {_escape_help(self.documentation)}",
            f"# TYPE {self.name} {self.metric_type}",
        ]

    def render(self) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError

    def reset(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


class Counter(_Metric):
    """A monotonically increasing total."""

    metric_type = "counter"

    def __init__(self, name: str, documentation: str, labelnames: Sequence[str] = ()) -> None:
        super().__init__(name, documentation, labelnames)
        self._values: dict[tuple[str, ...], float] = {}

    def inc(self, amount: float = 1.0, **labels: object) -> None:
        if amount < 0:
            raise MetricError(
                f"Counter {self.name!r} cannot decrease (received {amount})."
            )
        key = self._key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount

    def value(self, **labels: object) -> float:
        key = self._key(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def render(self) -> list[str]:
        with self._lock:
            snapshot = dict(self._values)
        if not snapshot:
            return []
        lines = self._header()
        for key, value in sorted(snapshot.items()):
            lines.append(f"{self.name}{self._label_suffix(key)} {_format_float(value)}")
        return lines

    def reset(self) -> None:
        with self._lock:
            self._values.clear()


class Gauge(_Metric):
    """A value that can rise and fall — queue depth, active tasks, budget used."""

    metric_type = "gauge"

    def __init__(self, name: str, documentation: str, labelnames: Sequence[str] = ()) -> None:
        super().__init__(name, documentation, labelnames)
        self._values: dict[tuple[str, ...], float] = {}

    def set(self, value: float, **labels: object) -> None:
        key = self._key(labels)
        with self._lock:
            self._values[key] = float(value)

    def inc(self, amount: float = 1.0, **labels: object) -> None:
        key = self._key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount

    def dec(self, amount: float = 1.0, **labels: object) -> None:
        self.inc(-amount, **labels)

    def value(self, **labels: object) -> float:
        key = self._key(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    @contextmanager
    def tracking(self, **labels: object) -> Iterator[None]:
        """Increment for the duration of a block — for in-flight counts."""
        self.inc(1.0, **labels)
        try:
            yield
        finally:
            self.dec(1.0, **labels)

    def render(self) -> list[str]:
        with self._lock:
            snapshot = dict(self._values)
        if not snapshot:
            return []
        lines = self._header()
        for key, value in sorted(snapshot.items()):
            lines.append(f"{self.name}{self._label_suffix(key)} {_format_float(value)}")
        return lines

    def reset(self) -> None:
        with self._lock:
            self._values.clear()


@dataclass
class _HistogramSeries:
    counts: list[int]
    total: float = 0.0
    observations: int = 0


class Histogram(_Metric):
    """
    A bucketed distribution.

    Averages hide the tail, and the tail is what an SLO is written against —
    a scan that is usually fast but occasionally times out has an
    unremarkable mean. Buckets keep the quantile recoverable.
    """

    metric_type = "histogram"

    def __init__(
        self,
        name: str,
        documentation: str,
        labelnames: Sequence[str] = (),
        buckets: Sequence[float] = DEFAULT_DURATION_BUCKETS_MS,
    ) -> None:
        super().__init__(name, documentation, labelnames)
        bounds = sorted(float(b) for b in buckets if b != math.inf)
        if not bounds:
            raise MetricError(f"Histogram {self.name!r} needs at least one finite bucket.")
        if len(set(bounds)) != len(bounds):
            raise MetricError(f"Histogram {self.name!r} has duplicate bucket bounds.")
        self.buckets: tuple[float, ...] = tuple(bounds) + (math.inf,)
        self._series: dict[tuple[str, ...], _HistogramSeries] = {}

    def observe(self, value: float, **labels: object) -> None:
        key = self._key(labels)
        with self._lock:
            series = self._series.get(key)
            if series is None:
                series = _HistogramSeries(counts=[0] * len(self.buckets))
                self._series[key] = series
            series.total += value
            series.observations += 1
            for index, bound in enumerate(self.buckets):
                if value <= bound:
                    series.counts[index] += 1

    @contextmanager
    def time_ms(self, **labels: object) -> Iterator[None]:
        """Observe the wall-clock duration of a block, in milliseconds."""
        started = time.perf_counter()
        try:
            yield
        finally:
            self.observe((time.perf_counter() - started) * 1000.0, **labels)

    def sample_count(self, **labels: object) -> int:
        key = self._key(labels)
        with self._lock:
            series = self._series.get(key)
            return series.observations if series else 0

    def sample_sum(self, **labels: object) -> float:
        key = self._key(labels)
        with self._lock:
            series = self._series.get(key)
            return series.total if series else 0.0

    def render(self) -> list[str]:
        with self._lock:
            snapshot = {
                key: (list(series.counts), series.total, series.observations)
                for key, series in self._series.items()
            }
        if not snapshot:
            return []
        lines = self._header()
        for key, (counts, total, observations) in sorted(snapshot.items()):
            for bound, count in zip(self.buckets, counts):
                le = "+Inf" if bound == math.inf else _format_float(bound)
                lines.append(
                    f"{self.name}_bucket{self._label_suffix(key, ('le', le))} {count}"
                )
            lines.append(f"{self.name}_sum{self._label_suffix(key)} {_format_float(total)}")
            lines.append(f"{self.name}_count{self._label_suffix(key)} {observations}")
        return lines

    def reset(self) -> None:
        with self._lock:
            self._series.clear()


class MetricRegistry:
    """
    The collection of instruments exposed by this process.

    Instrument creation is idempotent on name so a module imported twice, or a
    test that rebuilds the application, does not raise on a duplicate
    registration — but a name reused with a different type or label set does
    raise, because that would silently corrupt the series.
    """

    def __init__(self) -> None:
        self._metrics: dict[str, _Metric] = {}
        self._lock = threading.Lock()

    def _register(
        self,
        metric_class: type,
        name: str,
        documentation: str,
        labelnames: Sequence[str],
        **kwargs: object,
    ) -> _Metric:
        with self._lock:
            existing = self._metrics.get(name)
            if existing is not None:
                if not isinstance(existing, metric_class):
                    raise MetricError(
                        f"Metric {name!r} is already registered as "
                        f"{type(existing).__name__}, not {metric_class.__name__}."
                    )
                if existing.labelnames != tuple(labelnames):
                    raise MetricError(
                        f"Metric {name!r} is already registered with labels "
                        f"{list(existing.labelnames)}, not {list(labelnames)}."
                    )
                return existing
            metric = metric_class(name, documentation, labelnames, **kwargs)
            self._metrics[name] = metric
            return metric

    def counter(
        self, name: str, documentation: str, labelnames: Sequence[str] = ()
    ) -> Counter:
        metric = self._register(Counter, name, documentation, labelnames)
        assert isinstance(metric, Counter)
        return metric

    def gauge(
        self, name: str, documentation: str, labelnames: Sequence[str] = ()
    ) -> Gauge:
        metric = self._register(Gauge, name, documentation, labelnames)
        assert isinstance(metric, Gauge)
        return metric

    def histogram(
        self,
        name: str,
        documentation: str,
        labelnames: Sequence[str] = (),
        buckets: Sequence[float] = DEFAULT_DURATION_BUCKETS_MS,
    ) -> Histogram:
        metric = self._register(
            Histogram, name, documentation, labelnames, buckets=buckets
        )
        assert isinstance(metric, Histogram)
        return metric

    def get(self, name: str) -> Optional[_Metric]:
        with self._lock:
            return self._metrics.get(name)

    def render_prometheus(self) -> str:
        """
        The full exposition document.

        Instruments with no samples emit nothing at all, including their HELP
        and TYPE lines: a bare header with no series is valid but tells a
        scraper nothing, and it makes the output harder to read by eye.
        """
        with self._lock:
            metrics = list(self._metrics.values())
        blocks: list[str] = []
        for metric in sorted(metrics, key=lambda m: m.name):
            lines = metric.render()
            if lines:
                blocks.append("\n".join(lines))
        return "\n".join(blocks) + "\n" if blocks else ""

    def snapshot(self) -> dict[str, object]:
        """A JSON-friendly view, for the dashboard rather than a scraper."""
        with self._lock:
            metrics = list(self._metrics.values())
        result: dict[str, object] = {}
        for metric in sorted(metrics, key=lambda m: m.name):
            if isinstance(metric, (Counter, Gauge)):
                with metric._lock:  # noqa: SLF001 — same module, deliberate
                    series = {
                        "|".join(key) if key else "_": value
                        for key, value in metric._values.items()
                    }
                result[metric.name] = {"type": metric.metric_type, "series": series}
            elif isinstance(metric, Histogram):
                with metric._lock:  # noqa: SLF001
                    series = {
                        "|".join(key) if key else "_": {
                            "count": item.observations,
                            "sum": item.total,
                            "avg": (item.total / item.observations) if item.observations else 0.0,
                        }
                        for key, item in metric._series.items()
                    }
                result[metric.name] = {"type": metric.metric_type, "series": series}
        return result

    def reset(self) -> None:
        """Clear every sample. Used between tests, never in production."""
        with self._lock:
            metrics = list(self._metrics.values())
        for metric in metrics:
            metric.reset()


_registry: Optional[MetricRegistry] = None
_registry_lock = threading.Lock()


def get_registry() -> MetricRegistry:
    global _registry
    if _registry is None:
        with _registry_lock:
            if _registry is None:
                _registry = MetricRegistry()
    return _registry

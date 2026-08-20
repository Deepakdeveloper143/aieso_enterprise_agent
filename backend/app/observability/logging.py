from __future__ import annotations

import logging
import re
import sys
from typing import Any, Iterable

import structlog

from app.observability.context import structlog_context_processor

# ----------------------------------------------------------------------
# Structured logging configuration.
#
# Two properties matter for a security product's logs. First, every record
# carries the correlation identifiers, so one incident can be reconstructed
# across the edge layer, four concurrently running agents, and an approval
# decision made an hour later. Second, credentials never reach the log — a
# log aggregator is usually readable by a wider audience than the database,
# so a token that lands there has effectively been published.
# ----------------------------------------------------------------------

# Keys whose values are replaced wholesale, matched case-insensitively against
# the whole key. Substring matching is deliberate: `groq_api_key`,
# `api_key`, and `x-api-key` should all be caught.
_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth_header",
    "credential",
    "private_key",
    "session_key",
    "recovery_id",
    "mfa_secret",
    "otp",
    "cookie",
)

# Values that look like credentials even under an innocuous key — a bearer
# token quoted inside an error message, for instance.
_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE), "Bearer [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9._\-]{20,}"), "[redacted-jwt]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{16,}"), "[redacted-groq-key]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}"), "[redacted-api-key]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}"), "[redacted-github-token]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "[redacted-github-token]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[redacted-private-key]"),
)

REDACTED = "[redacted]"

_MAX_REDACTION_DEPTH = 6

# Marks the root handler this module installed, so a repeat call replaces its
# own without disturbing handlers belonging to anyone else.
_HANDLER_TAG = "_aieso_logging_handler"


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def _redact_value(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_REDACTION_DEPTH:
        return value
    if isinstance(value, str):
        redacted = value
        for pattern, replacement in _VALUE_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted
    if isinstance(value, dict):
        return {
            key: (REDACTED if _is_sensitive_key(str(key)) else _redact_value(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        rendered = [_redact_value(item, depth + 1) for item in value]
        return type(value)(rendered) if isinstance(value, tuple) else rendered
    return value


def redaction_processor(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """
    structlog processor that strips credentials from every record.

    Applied last in the chain, after the context processor, so values merged
    in from ambient context are covered too.
    """
    return {
        key: (REDACTED if _is_sensitive_key(str(key)) else _redact_value(value))
        for key, value in event_dict.items()
    }


def configure_logging(
    level: str = "INFO",
    json_output: bool = True,
    extra_processors: Iterable[Any] = (),
) -> None:
    """
    Configure structlog and the stdlib logging root together.

    Both are configured because AI-ESO uses `logging.getLogger` in most
    modules and `structlog.get_logger` in the audit engine; leaving the two
    unaligned produced a log stream that was half JSON and half printf, which
    no aggregator parses cleanly.
    """
    resolved_level = getattr(logging, level.upper(), logging.INFO)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog_context_processor,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        *extra_processors,
        redaction_processor,
    ]

    renderer: Any = (
        structlog.processors.JSONRenderer()
        if json_output
        else structlog.dev.ConsoleRenderer(colors=False)
    )

    structlog.configure(
        processors=[*shared_processors, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(resolved_level),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Route stdlib records through the same renderer so a `logging.info` in an
    # agent and a `structlog.info` in the audit engine produce the same shape.
    formatter = structlog.stdlib.ProcessorFormatter(
        processor=renderer,
        foreign_pre_chain=[
            structlog.contextvars.merge_contextvars,
            structlog_context_processor,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            redaction_processor,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    # Tagged so a repeat call can find the handler it installed last time.
    setattr(handler, _HANDLER_TAG, True)

    root = logging.getLogger()

    # Only handlers this function installed are removed. `configure_logging`
    # can be called more than once — startup, then a test — and appending would
    # duplicate every line per call. But clearing the root outright would also
    # discard handlers nobody here owns: pytest's capture handler, or a log
    # shipper installed by an application embedding this package. Removing
    # those silently is both surprising and, for the shipper, a loss of logs.
    for existing in list(root.handlers):
        if getattr(existing, _HANDLER_TAG, False):
            root.removeHandler(existing)

    root.addHandler(handler)
    root.setLevel(resolved_level)

    # uvicorn installs its own handlers; without this every request is logged
    # twice, once structured and once not.
    for noisy in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(noisy)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = True


def get_logger(name: str) -> Any:
    """A structlog logger bound to `name`."""
    return structlog.stdlib.get_logger(name)

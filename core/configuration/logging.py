"""Structured JSON logging with async-safe correlation IDs and secret redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import IO, Any

from opentelemetry import trace

_investigation_id_var: ContextVar[str | None] = ContextVar(
    "sentinel_investigation_id",
    default=None,
)
_workflow_id_var: ContextVar[str | None] = ContextVar("sentinel_workflow_id", default=None)
_agent_id_var: ContextVar[str | None] = ContextVar("sentinel_agent_id", default=None)
_trace_id_var: ContextVar[str | None] = ContextVar("sentinel_trace_id", default=None)

_STANDARD_LOG_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[=:]\s*[^\s,;\"']+"),
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    ),
)


def redact_secrets(text: str) -> str:
    """Scrub common credential patterns from log strings before emission."""
    sanitized = text
    sanitized = _SECRET_PATTERNS[0].sub(r"\1***REDACTED***", sanitized)
    sanitized = _SECRET_PATTERNS[1].sub("***REDACTED***", sanitized)
    sanitized = _SECRET_PATTERNS[2].sub(r"\1=***REDACTED***", sanitized)
    sanitized = _SECRET_PATTERNS[3].sub("***REDACTED_PRIVATE_KEY***", sanitized)
    return sanitized


_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "secret",
    "password",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "access_token",
    "refresh_token",
)


def _sanitize_value(value: Any) -> Any:
    """Recursively sanitize structured extra values for safe JSON emission."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(tok in key_lower for tok in _SENSITIVE_KEY_FRAGMENTS):
                result[str(k)] = "***REDACTED***"
            else:
                result[str(k)] = _sanitize_value(v)
        return result
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return value


def get_correlation_ids() -> dict[str, str | None]:
    """Return active correlation identifiers, falling back to active OTel span trace_id."""
    active_span = trace.get_current_span()
    span_ctx = active_span.get_span_context() if active_span is not None else None
    otel_trace_id: str | None = None
    otel_span_id: str | None = None
    if span_ctx is not None and span_ctx.is_valid:
        otel_trace_id = f"{span_ctx.trace_id:032x}"
        otel_span_id = f"{span_ctx.span_id:016x}"

    return {
        "investigation_id": _investigation_id_var.get(),
        "workflow_id": _workflow_id_var.get(),
        "agent_id": _agent_id_var.get(),
        "trace_id": _trace_id_var.get() or otel_trace_id,
        "span_id": otel_span_id,
    }


@contextmanager
def bind_correlation_context(
    *,
    investigation_id: str | None = None,
    workflow_id: str | None = None,
    agent_id: str | None = None,
    trace_id: str | None = None,
) -> Iterator[None]:
    """Bind correlation IDs for the current execution/async task scope."""
    tokens = []
    if investigation_id is not None:
        tokens.append((_investigation_id_var, _investigation_id_var.set(investigation_id)))
    if workflow_id is not None:
        tokens.append((_workflow_id_var, _workflow_id_var.set(workflow_id)))
    if agent_id is not None:
        tokens.append((_agent_id_var, _agent_id_var.set(agent_id)))
    if trace_id is not None:
        tokens.append((_trace_id_var, _trace_id_var.set(trace_id)))
    try:
        yield
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON log formatter with correlation IDs and secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        correlation = get_correlation_ids()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
            "investigation_id": correlation["investigation_id"],
            "workflow_id": correlation["workflow_id"],
            "agent_id": correlation["agent_id"],
            "trace_id": correlation["trace_id"],
            "span_id": correlation["span_id"],
        }

        raw_extras: dict[str, Any] = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_")
        }
        if raw_extras:
            payload["extra"] = _sanitize_value(raw_extras)

        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))

        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_logging(
    level: str = "INFO",
    *,
    stream: IO[str] | None = None,
    logger_name: str = "tp_sentinelos",
) -> logging.Logger:
    """Configure a structured JSON logger with automatic correlation context."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger = logging.getLogger(logger_name)
    logger.setLevel(numeric_level)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)

    stream_handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    stream_handler.setLevel(numeric_level)
    stream_handler.setFormatter(JsonLogFormatter())
    logger.addHandler(stream_handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the `tp_sentinelos` logging namespace."""
    if name.startswith("tp_sentinelos"):
        return logging.getLogger(name)
    return logging.getLogger(f"tp_sentinelos.{name}")

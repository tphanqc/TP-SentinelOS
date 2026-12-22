"""Pluggable async EventBus protocol, message envelope, and OTel trace helpers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

from opentelemetry.context import Context
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.event_bus.subjects import validate_subject
from core.schemas.evidence import ensure_utc_datetime

NATS_MSG_ID_HEADER = "Nats-Msg-Id"
DLQ_ORIGINAL_SUBJECT_HEADER = "X-Sentinel-Original-Subject"
DLQ_ATTEMPTS_HEADER = "X-Sentinel-Delivery-Attempts"
DLQ_REASON_HEADER = "X-Sentinel-Failure-Reason"

_PROPAGATOR = TraceContextTextMapPropagator()


def inject_trace_headers(headers: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of `headers` enriched with active W3C OpenTelemetry trace context."""
    carrier = dict(headers) if headers else {}
    if "traceparent" not in carrier:
        _PROPAGATOR.inject(carrier)
    return carrier


def extract_trace_context(headers: dict[str, str]) -> Context:
    """Extract W3C OpenTelemetry Context from incoming event bus headers."""
    return _PROPAGATOR.extract(carrier=headers)


class EventMessage(BaseModel):
    """Immutable message delivered over the TP-SentinelOS event bus."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=128)
    subject: str
    payload: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    published_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    delivery_attempt: int = Field(default=1, ge=1)

    @field_validator("subject")
    @classmethod
    def _validate_concrete_subject(cls, value: str) -> str:
        return validate_subject(value, allow_wildcards=False)

    @field_validator("published_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class DeliveryContext(Protocol):
    """Per-delivery acknowledgement handle passed to event bus subscribers."""

    @property
    def message(self) -> EventMessage:
        """The immutable EventMessage being processed."""
        ...

    @property
    def is_acked(self) -> bool:
        """True once the subscriber has acknowledged successful processing."""
        ...

    @property
    def is_naked(self) -> bool:
        """True if the subscriber explicitly negatively acknowledged delivery."""
        ...

    async def ack(self) -> None:
        """Acknowledge successful message processing."""
        ...

    async def nak(self, reason: str | None = None) -> None:
        """Negatively acknowledge delivery, scheduling redelivery or DLQ routing."""
        ...


MessageHandler = Callable[[DeliveryContext], Awaitable[None]]


class SubscriptionHandle(Protocol):
    """Handle allowing callers to cleanly cancel an active subscription."""

    @property
    def subject_pattern(self) -> str:
        """Wildcard or concrete subject pattern for this subscription."""
        ...

    async def unsubscribe(self) -> None:
        """Cancel this subscription and release consumer resources."""
        ...


class EventBus(Protocol):
    """Abstract async event bus supporting at-least-once delivery and trace propagation."""

    async def connect(self) -> None:
        """Establish underlying transport connectivity."""
        ...

    async def close(self) -> None:
        """Flush and close all subscriptions and underlying transport."""
        ...

    async def publish(
        self,
        subject: str,
        payload: dict[str, Any],
        *,
        message_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> EventMessage:
        """Publish an event with idempotency header and OpenTelemetry trace propagation."""
        ...

    async def subscribe(
        self,
        subject_pattern: str,
        handler: MessageHandler,
        *,
        durable_name: str | None = None,
        max_deliver: int = 3,
    ) -> SubscriptionHandle:
        """Register an async consumer supporting ack/nak redelivery and DLQ fallback."""
        ...

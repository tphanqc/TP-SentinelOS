"""Deterministic in-memory EventBus with deduplication, redelivery, and DLQ."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from core.event_bus.interface import (
    DLQ_ATTEMPTS_HEADER,
    DLQ_ORIGINAL_SUBJECT_HEADER,
    DLQ_REASON_HEADER,
    NATS_MSG_ID_HEADER,
    EventMessage,
    MessageHandler,
    inject_trace_headers,
)
from core.event_bus.subjects import (
    Subjects,
    dead_letter_subject,
    subject_matches,
    validate_subject,
)


class InMemoryDeliveryContext:
    """Concrete ack/nak delivery context for `InMemoryEventBus`."""

    def __init__(self, message: EventMessage) -> None:
        self._message = message
        self._acked = False
        self._naked = False
        self.nak_reason: str | None = None

    @property
    def message(self) -> EventMessage:
        return self._message

    @property
    def is_acked(self) -> bool:
        return self._acked

    @property
    def is_naked(self) -> bool:
        return self._naked

    async def ack(self) -> None:
        self._acked = True

    async def nak(self, reason: str | None = None) -> None:
        self._naked = True
        self.nak_reason = reason


@dataclass
class _SubscriptionEntry:
    sub_id: str
    subject_pattern: str
    handler: MessageHandler
    durable_name: str | None
    max_deliver: int
    active: bool = True


class InMemorySubscriptionHandle:
    """Handle returned by `InMemoryEventBus.subscribe()`."""

    def __init__(self, bus: InMemoryEventBus, entry: _SubscriptionEntry) -> None:
        self._bus = bus
        self._entry = entry

    @property
    def subject_pattern(self) -> str:
        return self._entry.subject_pattern

    async def unsubscribe(self) -> None:
        self._entry.active = False
        self._bus._remove_subscription(self._entry.sub_id)


class InMemoryEventBus:
    """Deterministic async EventBus for unit/integration testing and local lab runs.

    Supports:
    - Idempotent duplicate suppression keyed by `(subject, Nats-Msg-Id)`
    - At-least-once delivery with `ack()` / `nak()` / exception-triggered redelivery
    - Dead-letter routing (`sentinel.dlq.<subject>`) after `max_deliver` failures
    - Automatic W3C OpenTelemetry `traceparent` propagation
    """

    def __init__(
        self,
        *,
        dedup_window_seconds: float = 120.0,
        redelivery_delay_seconds: float = 0.0,
    ) -> None:
        if dedup_window_seconds <= 0:
            msg = "dedup_window_seconds must be positive"
            raise ValueError(msg)
        if redelivery_delay_seconds < 0:
            msg = "redelivery_delay_seconds cannot be negative"
            raise ValueError(msg)

        self._dedup_window_seconds = dedup_window_seconds
        self._redelivery_delay_seconds = redelivery_delay_seconds
        self._connected = False
        self._subscriptions: dict[str, _SubscriptionEntry] = {}
        self._seen_messages: dict[tuple[str, str], tuple[float, EventMessage]] = {}
        self.published_messages: list[EventMessage] = []
        self.dead_letters: list[EventMessage] = []

    @property
    def is_connected(self) -> bool:
        """Return True while the bus is active."""
        return self._connected

    async def connect(self) -> None:
        self._connected = True

    async def close(self) -> None:
        self._subscriptions.clear()
        self._connected = False

    def _remove_subscription(self, sub_id: str) -> None:
        self._subscriptions.pop(sub_id, None)

    def _prune_dedup_cache(self, now_mono: float) -> None:
        expired = [
            key
            for key, (ts, _msg) in self._seen_messages.items()
            if (now_mono - ts) > self._dedup_window_seconds
        ]
        for key in expired:
            del self._seen_messages[key]

    async def publish(
        self,
        subject: str,
        payload: dict[str, Any],
        *,
        message_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> EventMessage:
        clean_subject = validate_subject(subject, allow_wildcards=False)
        msg_id = message_id or (headers or {}).get(NATS_MSG_ID_HEADER) or str(uuid4())

        now_mono = time.monotonic()
        self._prune_dedup_cache(now_mono)
        dedup_key = (clean_subject, msg_id)
        if dedup_key in self._seen_messages:
            return self._seen_messages[dedup_key][1]

        merged_headers = inject_trace_headers(headers)
        merged_headers[NATS_MSG_ID_HEADER] = msg_id

        event_msg = EventMessage(
            message_id=msg_id,
            subject=clean_subject,
            payload=dict(payload),
            headers=merged_headers,
            delivery_attempt=1,
        )
        self._seen_messages[dedup_key] = (now_mono, event_msg)
        self.published_messages.append(event_msg)

        matching_subs = [
            sub
            for sub in list(self._subscriptions.values())
            if sub.active and subject_matches(sub.subject_pattern, clean_subject)
        ]
        for sub in matching_subs:
            await self._deliver_with_retries(sub, event_msg)

        return event_msg

    async def _deliver_with_retries(
        self,
        sub: _SubscriptionEntry,
        base_message: EventMessage,
    ) -> None:
        last_reason = "handler did not acknowledge delivery"

        for attempt in range(1, sub.max_deliver + 1):
            if not sub.active:
                return
            attempt_msg = base_message.model_copy(update={"delivery_attempt": attempt})
            ctx = InMemoryDeliveryContext(attempt_msg)
            try:
                await sub.handler(ctx)
            except Exception as exc:
                last_reason = f"{type(exc).__name__}: {exc}"
                ctx._naked = True
                ctx.nak_reason = last_reason

            if ctx.is_acked and not ctx.is_naked:
                return

            if ctx.nak_reason:
                last_reason = ctx.nak_reason

            if attempt < sub.max_deliver and self._redelivery_delay_seconds > 0:
                await asyncio.sleep(self._redelivery_delay_seconds)

        # Exhausted max_deliver attempts -> route to DLQ (prevent infinite DLQ recursion)
        if not base_message.subject.startswith(f"{Subjects.DLQ_PREFIX}."):
            await self._publish_dead_letter(base_message, sub.max_deliver, last_reason)

    async def _publish_dead_letter(
        self,
        failed_msg: EventMessage,
        attempts: int,
        reason: str,
    ) -> None:
        dlq_subject = dead_letter_subject(failed_msg.subject)
        dlq_headers = dict(failed_msg.headers)
        dlq_headers[DLQ_ORIGINAL_SUBJECT_HEADER] = failed_msg.subject
        dlq_headers[DLQ_ATTEMPTS_HEADER] = str(attempts)
        dlq_headers[DLQ_REASON_HEADER] = reason
        dlq_msg_id = f"dlq:{failed_msg.message_id}"
        dlq_headers[NATS_MSG_ID_HEADER] = dlq_msg_id

        dlq_event = await self.publish(
            dlq_subject,
            failed_msg.payload,
            message_id=dlq_msg_id,
            headers=dlq_headers,
        )
        self.dead_letters.append(dlq_event)

    async def subscribe(
        self,
        subject_pattern: str,
        handler: MessageHandler,
        *,
        durable_name: str | None = None,
        max_deliver: int = 3,
    ) -> InMemorySubscriptionHandle:
        clean_pattern = validate_subject(subject_pattern, allow_wildcards=True)
        if max_deliver < 1:
            msg = "max_deliver must be at least 1"
            raise ValueError(msg)

        entry = _SubscriptionEntry(
            sub_id=str(uuid4()),
            subject_pattern=clean_pattern,
            handler=handler,
            durable_name=durable_name,
            max_deliver=max_deliver,
        )
        self._subscriptions[entry.sub_id] = entry
        return InMemorySubscriptionHandle(self, entry)
